use std::fmt;

/// A failed cryptographic operation. No variant carries secret data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The input does not follow its canonical encoding.
    Encoding(&'static str),
    /// A key or a point is not acceptable.
    Key(&'static str),
    /// A signature does not verify.
    Signature,
    /// A ciphertext does not decrypt under the given key and associated data.
    Decrypt,
    /// A protocol rule does not hold.
    Protocol(&'static str),
    /// The Round 1 package of this participant is not acceptable.
    BadCommitment(u16),
    /// The share from this participant does not match its commitments.
    BadShare(u16),
    /// The signature shares of these participants are invalid.
    Cheaters(Vec<u16>),
    /// The random generator or the library failed.
    Internal,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding(what) => write!(f, "invalid encoding: {what}"),
            Self::Key(what) => write!(f, "invalid key: {what}"),
            Self::Signature => f.write_str("the signature does not verify"),
            Self::Decrypt => f.write_str("the ciphertext does not decrypt"),
            Self::Protocol(what) => write!(f, "protocol error: {what}"),
            Self::BadCommitment(id) => write!(f, "participant {id} sent an invalid Round 1 package"),
            Self::BadShare(id) => write!(f, "participant {id} sent an invalid share"),
            Self::Cheaters(ids) => write!(f, "invalid signature shares from participants {ids:?}"),
            Self::Internal => f.write_str("internal cryptographic failure"),
        }
    }
}

impl std::error::Error for CryptoError {}
