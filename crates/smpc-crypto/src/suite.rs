use crate::CryptoError;
use std::{fmt, str::FromStr};

/// The three signing suites of version 1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Suite {
    Frost,
    PqQuorum,
    Hybrid,
}

impl Suite {
    pub const ALL: [Self; 3] = [Self::Frost, Self::PqQuorum, Self::Hybrid];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Frost => "FROST-ED25519-SHA512-v1",
            Self::PqQuorum => "PQ-QUORUM-MLDSA65-v1",
            Self::Hybrid => "HYBRID-FROST-ED25519-MLDSA65-v1",
        }
    }

    #[must_use]
    pub const fn has_frost(self) -> bool {
        matches!(self, Self::Frost | Self::Hybrid)
    }

    #[must_use]
    pub const fn has_pq(self) -> bool {
        matches!(self, Self::PqQuorum | Self::Hybrid)
    }
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for Suite {
    type Err = CryptoError;

    fn from_str(text: &str) -> Result<Self, CryptoError> {
        Self::ALL
            .into_iter()
            .find(|suite| suite.id() == text)
            .ok_or(CryptoError::Encoding("unknown suite_id"))
    }
}
