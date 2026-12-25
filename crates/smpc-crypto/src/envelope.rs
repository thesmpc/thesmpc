//! The signed form of every protocol package, and the bodies that it can carry.

use crate::{
    CryptoError, HASH_LEN, Hash, SessionId, Suite,
    encoding::{Reader, Writer},
    identity::{DualSignature, IdentityKey, IdentityPublic},
    seal::{self, KemPublic},
    sha512,
};

const ENVELOPE_TAG: &[u8] = b"THESMPC-v1.1-envelope";
const TRANSCRIPT_TAG: &[u8] = b"THESMPC-v1.1-transcript";
/// The receiver number of a package for all participants.
pub const ALL: u16 = 0;
/// The base generation of an initialization session.
pub const NO_BASE: Hash = [0; HASH_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Round1,
    Share,
    Confirmation,
    Activation,
    Complaint,
    Receipt,
    Status,
    AuditHead,
}

impl Kind {
    const ALL: [Self; 8] = [
        Self::Round1,
        Self::Share,
        Self::Confirmation,
        Self::Activation,
        Self::Complaint,
        Self::Receipt,
        Self::Status,
        Self::AuditHead,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Round1 => "round1",
            Self::Share => "share",
            Self::Confirmation => "confirmation",
            Self::Activation => "activation",
            Self::Complaint => "complaint",
            Self::Receipt => "receipt",
            Self::Status => "status",
            Self::AuditHead => "audit-head",
        }
    }
}

/// The fields that every envelope signs before its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub session: SessionId,
    pub key_id: String,
    /// Absent only for a package that belongs to no key group.
    pub suite: Option<Suite>,
    pub policy_hash: Hash,
    pub sender: u16,
    pub receiver: u16,
    pub base: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub header: Header,
    pub body: Vec<u8>,
    pub signature: DualSignature,
}

impl Header {
    fn encode(&self, body: &[u8]) -> Vec<u8> {
        Writer::new(ENVELOPE_TAG)
            .lp(self.kind.name().as_bytes())
            .raw(&self.session)
            .lp(self.key_id.as_bytes())
            .lp(self.suite.map_or("", Suite::id).as_bytes())
            .raw(&self.policy_hash)
            .u16(self.sender)
            .u16(self.receiver)
            .raw(&self.base)
            .lp(body)
            .finish()
    }
}

impl Envelope {
    pub fn sign(header: Header, body: Vec<u8>, key: &IdentityKey) -> Result<Self, CryptoError> {
        let signature = key.sign(&header.encode(&body))?;
        Ok(Self { header, body, signature })
    }

    /// Returns the bytes that both signatures cover.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        self.header.encode(&self.body)
    }

    /// Decodes the signed bytes. This does not verify the signatures.
    pub fn decode(signed: &[u8], signature: DualSignature) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(signed);
        reader.tag(ENVELOPE_TAG)?;
        let name = reader.text()?;
        let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name);
        let header = Header {
            kind: kind.ok_or(CryptoError::Encoding("unknown envelope type"))?,
            session: reader.array()?,
            key_id: reader.text()?.to_owned(),
            suite: match reader.text()? {
                "" => None,
                id => Some(id.parse()?),
            },
            policy_hash: reader.array()?,
            sender: reader.u16()?,
            receiver: reader.u16()?,
            base: reader.array()?,
        };
        let body = reader.lp()?.to_vec();
        reader.finish()?;
        Ok(Self { header, body, signature })
    }

    pub fn verify(&self, key: &IdentityPublic) -> Result<(), CryptoError> {
        key.verify(&self.signed_bytes(), &self.signature)
    }
}

/// Hashes the Round 1 envelopes of one session. The caller supplies them in ascending order.
pub fn transcript_hash<'a>(envelopes: impl IntoIterator<Item = &'a Envelope>) -> Result<Hash, CryptoError> {
    let mut writer = Writer::new(TRANSCRIPT_TAG);
    let mut last = 0;
    for envelope in envelopes {
        if envelope.header.kind != Kind::Round1 || envelope.header.sender <= last {
            return Err(CryptoError::Protocol("the Round 1 set is not in ascending order"));
        }
        last = envelope.header.sender;
        writer = writer.lp(&envelope.signed_bytes());
    }
    Ok(sha512(&writer.finish()))
}

/// The public Round 1 data of one participant. An absent part has no bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Round1Body {
    pub commitments: Vec<[u8; 32]>,
    pub proof: Option<[u8; 64]>,
    pub kem: Option<KemPublic>,
    pub pq_public: Option<Vec<u8>>,
}

impl Round1Body {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (x25519, ml_kem): (&[u8], &[u8]) =
            self.kem.as_ref().map_or((&[], &[]), |kem| (&kem.x25519, &kem.ml_kem_768));
        Writer::default()
            .lp(self.commitments.as_flattened())
            .lp(self.proof.as_ref().map_or(&[], |proof| proof.as_slice()))
            .lp(x25519)
            .lp(ml_kem)
            .lp(self.pq_public.as_deref().unwrap_or_default())
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let (commitments, rest) = reader.lp()?.as_chunks::<32>();
        if !rest.is_empty() {
            return Err(CryptoError::Encoding("wrong length of the commitments"));
        }
        let proof = match reader.lp()? {
            [] => None,
            proof => Some(proof.try_into().map_err(|_| CryptoError::Encoding("wrong length of the proof"))?),
        };
        let kem = match (reader.lp()?, reader.lp()?) {
            ([], []) => None,
            (x25519, ml_kem) if ml_kem.len() == seal::ML_KEM_PUBLIC_LEN => Some(KemPublic {
                x25519: x25519
                    .try_into()
                    .map_err(|_| CryptoError::Encoding("wrong length of the X25519 key"))?,
                ml_kem_768: ml_kem.to_vec(),
            }),
            _ => return Err(CryptoError::Encoding("wrong length of the KEM key")),
        };
        let pq_public = Some(reader.lp()?.to_vec()).filter(|key| !key.is_empty());
        reader.finish()?;
        Ok(Self { commitments: commitments.to_vec(), proof, kem, pq_public })
    }
}

/// The body of a confirmation and of an activation statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateBody {
    pub epoch: u64,
    pub group_key: Hash,
    pub package: Hash,
    pub transcript: Hash,
}

impl StateBody {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Writer::default()
            .u64(self.epoch)
            .raw(&self.group_key)
            .raw(&self.package)
            .raw(&self.transcript)
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let body = Self {
            epoch: reader.u64()?,
            group_key: reader.array()?,
            package: reader.array()?,
            transcript: reader.array()?,
        };
        reader.finish()?;
        Ok(body)
    }
}

/// A statement that one share envelope does not match the commitments of its sender.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComplaintBody {
    pub accused: u16,
    pub evidence: Hash,
}

impl ComplaintBody {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Writer::default().u16(self.accused).raw(&self.evidence).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let body = Self { accused: reader.u16()?, evidence: reader.array()? };
        reader.finish()?;
        Ok(body)
    }
}

/// The share generations in the newest backup of one signer node, in ascending order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReceiptBody(pub Vec<Hash>);

impl ReceiptBody {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u16::try_from(self.0.len()).unwrap_or(u16::MAX);
        Writer::default().u16(count).raw(self.0.as_flattened()).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let list = (0..reader.u16()?).map(|_| reader.array()).collect::<Result<Vec<Hash>, _>>()?;
        reader.finish()?;
        if !list.is_sorted_by(|left, right| left < right) {
            return Err(CryptoError::Encoding("the generations are not in ascending order"));
        }
        Ok(Self(list))
    }
}

/// One held share generation in a signed key status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldGeneration {
    pub id: Hash,
    pub epoch: u64,
    /// 1 is `PENDING`, 2 is `ACTIVE`, 3 is `RETIRED`.
    pub state: u8,
    pub backed_up: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusBody {
    pub nonce: [u8; 32],
    pub approvals: Hash,
    pub held: Vec<HeldGeneration>,
}

impl StatusBody {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = u16::try_from(self.held.len()).unwrap_or(u16::MAX);
        let writer = Writer::default().raw(&self.nonce).raw(&self.approvals).u16(count);
        self.held
            .iter()
            .fold(writer, |writer, held| {
                writer.raw(&held.id).u64(held.epoch).raw(&[held.state, u8::from(held.backed_up)])
            })
            .finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let (nonce, approvals, count) = (reader.array()?, reader.array()?, reader.u16()?);
        let held = (0..count)
            .map(|_| {
                let (id, epoch) = (reader.array()?, reader.u64()?);
                match (reader.u8()?, reader.u8()?) {
                    (state @ 1..=3, flag @ 0..=1) => {
                        Ok(HeldGeneration { id, epoch, state, backed_up: flag == 1 })
                    }
                    _ => Err(CryptoError::Encoding("unknown generation state")),
                }
            })
            .collect::<Result<_, _>>()?;
        reader.finish()?;
        Ok(Self { nonce, approvals, held })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditHeadBody {
    pub nonce: [u8; 32],
    pub count: u64,
    pub head: Hash,
}

impl AuditHeadBody {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        Writer::default().raw(&self.nonce).u64(self.count).raw(&self.head).finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let mut reader = Reader::new(bytes);
        let body = Self { nonce: reader.array()?, count: reader.u64()?, head: reader.array()? };
        reader.finish()?;
        Ok(body)
    }
}
