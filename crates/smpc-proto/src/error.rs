use crate::HexArray;
use serde::{Deserialize, Serialize};
use smpc_crypto::SessionId;
use std::fmt;

macro_rules! codes {
    ($($variant:ident $name:literal $status:literal,)*) => {
        /// Every error code of the wire contract. `SPEC.md` Section 12 names the cause of each one.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        pub enum ErrorCode {
            $(#[serde(rename = $name)] $variant,)*
        }

        impl ErrorCode {
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            #[must_use]
            pub const fn status(self) -> u16 {
                match self { $(Self::$variant => $status,)* }
            }
        }
    };
}

codes! {
    InvalidParams "ERR_INVALID_PARAMS" 400,
    UnknownSuite "ERR_UNKNOWN_SUITE" 400,
    PayloadTooLarge "ERR_PAYLOAD_TOO_LARGE" 413,
    TokenInvalid "ERR_AUTH_TOKEN_INVALID" 403,
    TokenReplayed "ERR_AUTH_TOKEN_REPLAYED" 409,
    TokenClassical "ERR_AUTH_TOKEN_CLASSICAL_DISALLOWED" 403,
    RateLimit "ERR_RATE_LIMIT_EXCEEDED" 429,
    NonceState "ERR_NONCE_STATE_INVALID" 409,
    NoncePool "ERR_NONCE_POOL_EXHAUSTED" 503,
    StorageSync "ERR_STORAGE_SYNC_FAILED" 500,
    RefreshActive "ERR_REFRESH_ACTIVE" 409,
    RefreshUnsupported "ERR_REFRESH_UNSUPPORTED" 400,
    RefreshAborted "ERR_REFRESH_ABORTED" 502,
    BackupRequired "ERR_BACKUP_REQUIRED" 409,
    SessionTimeout "ERR_SESSION_TIMEOUT" 504,
    SessionLimit "ERR_SESSION_LIMIT" 429,
    Cheater "ERR_CHEATER_DETECTED" 502,
    ClientForbidden "ERR_CLIENT_FORBIDDEN" 403,
    ApprovalsInsufficient "ERR_APPROVALS_INSUFFICIENT" 403,
    PolicyMismatch "ERR_POLICY_MISMATCH" 409,
    KeyNotFound "ERR_KEY_NOT_FOUND" 404,
    KeyExists "ERR_KEY_EXISTS" 409,
    KeyNotActive "ERR_KEY_NOT_ACTIVE" 409,
    EpochMismatch "ERR_EPOCH_MISMATCH" 409,
    SignatureNotFound "ERR_SIGNATURE_NOT_FOUND" 404,
    SignersUnavailable "ERR_SIGNERS_UNAVAILABLE" 503,
    DkgAborted "ERR_DKG_ABORTED" 502,
    Internal "ERR_INTERNAL" 500,
}

/// The body of every error response. It carries no detail that could contain a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    #[serde(rename = "error_code")]
    pub code: ErrorCode,
    pub session_id: Option<HexArray<32>>,
    /// A participant whose fault the evidence proves.
    pub offending_participant: Option<u16>,
    /// The accuser and the accused of a complaint. One of them is at fault.
    pub disputed_participants: Vec<u16>,
    /// True if Round 2 started, so that each token counts as used.
    pub token_consumed: bool,
}

impl ApiError {
    #[must_use]
    pub const fn new(code: ErrorCode) -> Self {
        Self {
            code,
            session_id: None,
            offending_participant: None,
            disputed_participants: Vec::new(),
            token_consumed: false,
        }
    }

    #[must_use]
    pub const fn session(mut self, session: &SessionId) -> Self {
        self.session_id = Some(HexArray(*session));
        self
    }

    #[must_use]
    pub const fn offender(mut self, participant: Option<u16>) -> Self {
        self.offending_participant = participant;
        self
    }
}

impl From<ErrorCode> for ApiError {
    fn from(code: ErrorCode) -> Self {
        Self::new(code)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.name())?;
        if let Some(participant) = self.offending_participant {
            write!(f, " (participant {participant})")?;
        }
        if let [accuser, accused] = self.disputed_participants.as_slice() {
            write!(f, " (participant {accuser} accuses participant {accused})")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}
