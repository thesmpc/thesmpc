//! The signer roster of a key group, and the proof that all of them agree on one group key.

use crate::{
    Hex,
    wire::{self, KeyRecord},
};
use smpc_crypto::{
    CryptoError, Hash, SessionId, Suite,
    encoding::valid_key_id,
    envelope::{ALL, Envelope, Kind, StateBody},
    group::{self, GroupPublic},
    identity::IdentityPublic,
};
use std::collections::BTreeMap;

/// One signer node of a key group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub identity: IdentityPublic,
}

/// The fields of a key group that never change. Participant `i` is member `i - 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub key_id: String,
    pub suite: Suite,
    pub t: u16,
    pub n: u16,
    members: Vec<Member>,
    policy_hash: Hash,
}

/// What `n` equal statements say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    pub session: SessionId,
    pub base: Hash,
    pub state: StateBody,
}

impl Group {
    /// Checks the format of the `key_id`, the size, and that no two members share a name or a key.
    pub fn new(
        key_id: &str,
        suite: Suite,
        t: u16,
        members: Vec<(String, IdentityPublic)>,
    ) -> Result<Self, CryptoError> {
        let n = u16::try_from(members.len()).map_err(|_| CryptoError::Protocol("too many signer nodes"))?;
        group::check_size(t, n)?;
        if !valid_key_id(key_id) {
            return Err(CryptoError::Encoding("invalid key_id"));
        }
        for (at, (name, key)) in members.iter().enumerate() {
            let same = |(other_name, other): &(String, IdentityPublic)| {
                other_name == name || other.ed25519 == key.ed25519 || other.ml_dsa_65 == key.ml_dsa_65
            };
            if name.is_empty() || members.iter().skip(at + 1).any(same) {
                return Err(CryptoError::Protocol("two signer nodes have the same name or key"));
            }
        }
        let roster: Vec<_> = members.iter().map(|(_, key)| key.clone()).collect();
        let policy_hash = group::policy_hash(key_id, suite, t, &roster);
        let members = members.into_iter().map(|(name, identity)| Member { name, identity }).collect();
        Ok(Self { key_id: key_id.to_owned(), suite, t, n, members, policy_hash })
    }

    #[must_use]
    pub const fn policy_hash(&self) -> &Hash {
        &self.policy_hash
    }

    #[must_use]
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    #[must_use]
    pub fn member(&self, id: u16) -> Option<&Member> {
        self.members.get(usize::from(id).checked_sub(1)?)
    }

    /// Finds the participant ID of an identity.
    #[must_use]
    pub fn participant(&self, identity: &IdentityPublic) -> Option<u16> {
        (1..).zip(&self.members).find(|(_, member)| member.identity == *identity).map(|(id, _)| id)
    }

    /// Checks that a member of this group sent the envelope for this group, and checks both signatures.
    pub fn check(&self, kind: Kind, envelope: &Envelope) -> Result<(), CryptoError> {
        let header = &envelope.header;
        if header.kind != kind
            || header.key_id != self.key_id
            || header.suite != Some(self.suite)
            || header.policy_hash != self.policy_hash
        {
            return Err(CryptoError::Protocol("the envelope belongs to another key group or step"));
        }
        let member = self.member(header.sender).ok_or(CryptoError::Protocol("unknown sender"))?;
        envelope.verify(&member.identity)
    }

    /// Checks that all `n` members signed the same confirmation or activation. REQ-DKG-032, REQ-REFR-018
    pub fn agreement(&self, kind: Kind, list: &[Envelope]) -> Result<Agreement, CryptoError> {
        if !list.iter().map(|envelope| envelope.header.sender).eq(1..=self.n) {
            return Err(CryptoError::Protocol("the statements do not come from all signer nodes in order"));
        }
        let first = list.first().ok_or(CryptoError::Internal)?;
        for envelope in list {
            let (header, expected) = (&envelope.header, &first.header);
            if header.receiver != ALL
                || header.session != expected.session
                || header.base != expected.base
                || envelope.body != first.body
            {
                return Err(CryptoError::Protocol("the signer nodes do not agree"));
            }
            self.check(kind, envelope)?;
        }
        let state = StateBody::decode(&first.body)?;
        Ok(Agreement { session: first.header.session, base: first.header.base, state })
    }

    /// Verifies a key record without trust in its sender. REQ-TOOL-008
    ///
    /// The confirmations alone prove nothing: a coordinator could still replace a `PENDING` key group.
    pub fn verify_record(&self, record: &KeyRecord) -> Result<GroupPublic, CryptoError> {
        let differs = CryptoError::Protocol("the key record does not match the policy");
        if record.key_id != self.key_id
            || record.suite_id != self.suite.id()
            || (record.t, record.n) != (self.t, self.n)
            || record.policy_hash.0 != self.policy_hash
        {
            return Err(differs);
        }
        let confirmed = self.agreement(Kind::Confirmation, &wire::envelopes(&record.confirmations)?)?;
        let activated = self.agreement(Kind::Activation, &wire::envelopes(&record.activations)?)?;
        if confirmed != activated {
            return Err(CryptoError::Protocol("the signer nodes did not activate this key record"));
        }
        self.confirmed(
            record.key_epoch,
            &record.generation.0,
            &record.group_key,
            &record.verifying_shares,
            &confirmed,
        )
    }

    /// Checks public data against the state that all signer nodes confirmed.
    pub fn confirmed(
        &self,
        epoch: u64,
        generation: &Hash,
        group_key: &Hex,
        verifying_shares: &BTreeMap<u16, Hex>,
        agreement: &Agreement,
    ) -> Result<GroupPublic, CryptoError> {
        let public = wire::public_data(self.suite, (self.t, self.n), group_key, verifying_shares)?;
        let expected = StateBody {
            epoch,
            group_key: public.group_key_hash(),
            package: public.package_hash(),
            transcript: *generation,
        };
        if agreement.state == expected {
            Ok(public)
        } else {
            Err(CryptoError::Protocol("the signer nodes did not sign this key record"))
        }
    }
}
