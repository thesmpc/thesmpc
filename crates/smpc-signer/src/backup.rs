//! Setup of a new storage, and encrypted backup files. REQ-BKP-001 to 012

use crate::{
    node::sign_receipt,
    storage,
    store::{GenerationData, KeyGroup, Store, Vault, get_meta, get_secret, put_secret, secret, set_meta},
};
use rusqlite::{Transaction, params};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use smpc_crypto::{
    Hash, Secret32, aead,
    encoding::{from_hex, to_hex},
    envelope::Envelope,
    identity::IdentityKey,
    kdf::SALT_LEN,
    random_secret,
};
use smpc_proto::{
    Hex, HexArray,
    files::write_file,
    generation::State,
    log,
    tls::TlsIdentity,
    wire::{self, EnvelopeWire},
};
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"THESMPC-v1.1-backup\n";

/// Secret bytes as hexadecimal text. This exists only inside the encrypted file.
struct SecretHex(SecretSlice<u8>);

impl Serialize for SecretHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Zeroizing::new(to_hex(self.0.expose_secret())))
    }
}

impl<'de> Deserialize<'de> for SecretHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = Zeroizing::new(String::deserialize(deserializer)?);
        from_hex(&text).map(|bytes| Self(SecretSlice::from(bytes))).map_err(D::Error::custom)
    }
}

/// The plain content of a backup. It has no approver, no limit, and no pin, so an old file cannot bring back
/// a revoked approver. REQ-BKP-008
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    created: u64,
    identity: SecretHex,
    tls_certificate: Hex,
    tls_key: SecretHex,
    groups: Vec<GroupContent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupContent {
    key_id: String,
    suite_id: String,
    t: u16,
    n: u16,
    participant: u16,
    policy_hash: HexArray<64>,
    pq_key: Option<SecretHex>,
    generations: Vec<GenerationContent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationContent {
    id: HexArray<64>,
    base: HexArray<64>,
    session_id: HexArray<32>,
    epoch: u64,
    state: u8,
    group_key: Hex,
    verifying_shares: String,
    share: Option<SecretHex>,
    records: Vec<EnvelopeWire>,
}

/// What a backup contains, for the message to the operator.
pub struct Summary {
    /// The key of the file as hexadecimal text. It is shown once.
    pub key: Zeroizing<String>,
    /// Each key group with its newest epoch.
    pub groups: Vec<(String, Vec<u64>)>,
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Creates the storage of a new node with new keys.
pub fn setup(
    directory: &Path,
    name: &str,
    master: Secret32,
    salt: Option<&[u8; SALT_LEN]>,
) -> Result<(IdentityKey, TlsIdentity), String> {
    let identity = IdentityKey::generate().map_err(text)?;
    let tls = TlsIdentity::generate(name)?;
    Store::create(directory, master, salt, |tx, vault| {
        put_node(tx, vault, &identity, &tls.certificate, tls.key.secret_der())
    })?;
    Ok((identity, tls))
}

fn put_node(
    tx: &Transaction<'_>,
    vault: &Vault,
    identity: &IdentityKey,
    certificate: &[u8],
    tls_key: &[u8],
) -> Result<(), String> {
    let (ed25519, ml_dsa_65) = identity.seeds();
    let mut seeds = Zeroizing::new([0; 64]);
    let (first, second) = seeds.split_at_mut(32);
    first.copy_from_slice(ed25519.expose_secret());
    second.copy_from_slice(ml_dsa_65.expose_secret());
    put_secret(tx, vault, secret::IDENTITY, seeds.as_slice())?;
    put_secret(tx, vault, secret::TLS_KEY, tls_key)?;
    set_meta(tx, "tls-certificate", certificate).map_err(text)
}

/// Loads the identity key of the node.
pub fn identity(store: &Store) -> Result<IdentityKey, String> {
    identity_from(store.secret(secret::IDENTITY)?.expose_secret())
}

fn identity_from(seeds: &[u8]) -> Result<IdentityKey, String> {
    let (ed25519, ml_dsa_65) = seeds.split_at_checked(32).ok_or("the identity key is damaged")?;
    IdentityKey::from_seeds(ed25519, ml_dsa_65).map_err(text)
}

/// Loads the active TLS certificate and its key.
pub fn tls_identity(store: &Store) -> Result<TlsIdentity, String> {
    let certificate = store.meta("tls-certificate")?.ok_or("the storage has no TLS certificate")?;
    TlsIdentity::from_der(&certificate, store.secret(secret::TLS_KEY)?.expose_secret())
}

/// Writes one encrypted file, and then marks its content as backed up.
///
/// The write lock covers everything from the first read, so the file contains one state of the storage. Another
/// command cannot change the shares or the certificate in between. REQ-BKP-014. If the process stops after the file
/// exists, the node only reports that it still needs a backup.
pub fn create(store: &mut Store, output: &Path) -> Result<Summary, String> {
    let tx = store.begin().map_err(text)?;
    let certificate = get_meta(tx.db(), "tls-certificate").map_err(text)?;
    let tls_certificate = Hex(certificate.ok_or("the storage has no TLS certificate")?);
    let tls_key = SecretHex(get_secret(tx.db(), tx.vault, secret::TLS_KEY)?);
    let node_seeds = SecretHex(get_secret(tx.db(), tx.vault, secret::IDENTITY)?);
    let identity = identity_from(node_seeds.0.expose_secret())?;
    let mut groups = Vec::new();
    let mut summary = Vec::new();
    for key_id in tx.key_ids().map_err(text)? {
        let group = tx.group(&key_id).map_err(text)?.ok_or("a key group disappeared")?;
        let mut list = tx.generations(&key_id).map_err(text)?;
        let backup = list.backup();
        let mut generations = Vec::new();
        for held in backup.list() {
            generations.push(read_generation(&tx, &group, &held.id, held.state).map_err(text)?);
        }
        if backup.list().is_empty() {
            continue;
        }
        list.record_backup(&backup);
        tx.update_generations(&key_id, &list).map_err(text)?;
        let ids: Vec<Hash> = backup.list().iter().map(|held| held.id).collect();
        tx.put_receipt(&key_id, &sign_receipt(&identity, &group, &ids).map_err(text)?).map_err(text)?;
        let pq_key =
            if group.suite.has_pq() { Some(SecretHex(tx.pq_seed(&key_id).map_err(text)?)) } else { None };
        let mut epochs: Vec<_> = backup.list().iter().map(|held| held.epoch).collect();
        epochs.sort_unstable_by(|a, b| b.cmp(a));
        summary.push((key_id.clone(), epochs));
        groups.push(GroupContent {
            key_id,
            suite_id: group.suite.id().to_owned(),
            t: group.t,
            n: group.n,
            participant: group.participant,
            policy_hash: HexArray(group.policy_hash),
            pq_key,
            generations,
        });
    }
    let content = Content { created: log::now(), identity: node_seeds, tls_certificate, tls_key, groups };
    let plain = Zeroizing::new(serde_json::to_vec(&content).map_err(text)?);
    let key = random_secret().map_err(text)?;
    let sealed = aead::seal(&key, MAGIC, &plain).map_err(text)?;
    write_file(output, &[MAGIC, &sealed].concat())?;
    tx.commit().map_err(text)?;
    Ok(Summary { key: Zeroizing::new(to_hex(key.expose_secret())), groups: summary })
}

fn read_generation(
    tx: &crate::store::Tx<'_>,
    group: &KeyGroup,
    id: &Hash,
    state: State,
) -> Result<GenerationContent, smpc_proto::ApiError> {
    use smpc_crypto::envelope::Kind;
    let data = tx.generation(&group.key_id, id)?;
    let share = if group.suite.has_frost() { Some(SecretHex(tx.share(&group.key_id, id)?)) } else { None };
    let mut records = tx.records(&group.key_id, id, Kind::Confirmation)?;
    records.extend(tx.records(&group.key_id, id, Kind::Activation)?);
    Ok(GenerationContent {
        id: HexArray(data.id),
        base: HexArray(data.base),
        session_id: HexArray(data.session),
        epoch: data.epoch,
        state: state.number(),
        group_key: Hex(data.group_key),
        verifying_shares: data.verifying_shares,
        share,
        records,
    })
}

/// Creates the storage from a backup file. Any wrong byte or a wrong key leaves nothing behind. REQ-BKP-012
pub fn restore(
    directory: &Path,
    input: &Path,
    key: &Secret32,
    master: Secret32,
    salt: Option<&[u8; SALT_LEN]>,
) -> Result<Vec<String>, String> {
    let file = std::fs::read(input).map_err(|error| format!("{}: {error}", input.display()))?;
    let sealed = file.strip_prefix(MAGIC).ok_or("this is not a THESMPC backup file")?;
    let plain = aead::open(key, MAGIC, sealed).map_err(|_| "the backup key or the backup file is wrong")?;
    let content: Content =
        serde_json::from_slice(plain.expose_secret()).map_err(|_| "the backup file is damaged")?;
    let identity = identity_from(content.identity.0.expose_secret())?;
    // REQ-BKP-015: a node with a certificate that does not fit its key could not start.
    let tls = TlsIdentity::from_der(&content.tls_certificate.0, content.tls_key.0.expose_secret())?;
    Store::create(directory, master, salt, |tx, vault| {
        put_node(tx, vault, &identity, &tls.certificate, tls.key.secret_der())?;
        set_meta(tx, "restored_at", &log::now().to_be_bytes()).map_err(text)?;
        put_groups(tx, vault, &identity, &content.groups).map_err(text)
    })?;
    Ok(content.groups.into_iter().map(|group| group.key_id).collect())
}

fn put_groups(
    tx: &Transaction<'_>,
    vault: &Vault,
    identity: &IdentityKey,
    groups: &[GroupContent],
) -> Result<(), smpc_proto::ApiError> {
    let tx = crate::store::View { tx: &**tx, vault };
    for content in groups {
        let group = KeyGroup {
            key_id: content.key_id.clone(),
            suite: wire::suite(&content.suite_id)?,
            t: content.t,
            n: content.n,
            participant: content.participant,
            policy_hash: content.policy_hash.0,
        };
        tx.put_group(&group, content.pq_key.as_ref().map(|key| key.0.expose_secret()))?;
        for held in &content.generations {
            let state = State::from_number(held.state).ok_or(smpc_proto::ErrorCode::Internal)?;
            let data = GenerationData {
                id: held.id.0,
                base: held.base.0,
                session: held.session_id.0,
                epoch: held.epoch,
                group_key: held.group_key.0.clone(),
                verifying_shares: held.verifying_shares.clone(),
            };
            let share = held.share.as_ref().map(|share| share.0.expose_secret());
            tx.put_generation(&group.key_id, &data, state, true, share)?;
            let records = held.records.iter().map(Envelope::try_from).collect::<Result<Vec<_>, _>>();
            tx.put_records(&group.key_id, &data.id, &records.map_err(crate::internal)?)?;
            tx.tx
                .execute(
                    "INSERT INTO key_sessions(session_id, key_id, generation) VALUES (?1, ?2, ?3)",
                    params![data.session, group.key_id, data.id],
                )
                .map_err(storage)?;
        }
        let ids: Vec<Hash> = content.generations.iter().map(|held| held.id.0).collect();
        tx.put_receipt(&group.key_id, &sign_receipt(identity, &group, &ids)?)?;
    }
    Ok(())
}
