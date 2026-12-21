//! Platform-independent CTAP2 protocol engine for `pass2key`.

pub mod cbor;
mod cred_mgmt;
pub mod error;
pub mod get_info;
pub mod vault_authenticator;

use tracing::{debug, warn};

pub use error::CtapStatus;
pub use get_info::{AuthenticatorInfo, AuthenticatorOptions};
pub use vault_authenticator::{
    AccountCandidate, ConsentDecision, ConsentOperation, ConsentRequest, UserPresencePrompt,
    VaultAuthenticator,
};

/// CTAP2 command identifiers (FIDO CTAP 2.1 Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtapCommand {
    /// `authenticatorMakeCredential`
    MakeCredential = 0x01,
    /// `authenticatorGetAssertion`
    GetAssertion = 0x02,
    /// `authenticatorGetInfo`
    GetInfo = 0x04,
    /// `authenticatorClientPIN`
    ClientPin = 0x06,
    /// `authenticatorReset`
    Reset = 0x07,
    /// `authenticatorGetNextAssertion`
    GetNextAssertion = 0x08,
    /// `authenticatorCredentialManagement`
    CredentialManagement = 0x0A,
    /// `authenticatorSelection`
    Selection = 0x0B,
}

impl TryFrom<u8> for CtapCommand {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::MakeCredential),
            0x02 => Ok(Self::GetAssertion),
            0x04 => Ok(Self::GetInfo),
            0x06 => Ok(Self::ClientPin),
            0x07 => Ok(Self::Reset),
            0x08 => Ok(Self::GetNextAssertion),
            0x0A => Ok(Self::CredentialManagement),
            0x0B => Ok(Self::Selection),
            _ => Err(()),
        }
    }
}

/// Transport-independent handler for `CTAPHID_CBOR` request payloads.
///
/// The input `request` is `[cmd_byte, cbor_params...]`.
/// The returned `Vec<u8>` is `[status_byte, optional_cbor_response...]`.
pub trait CtapHandler {
    /// Handle a single CTAP2 CBOR command and return the wire response.
    fn handle_cbor(&mut self, request: &[u8]) -> Vec<u8>;
}

/// Phase 1 CTAP2 authenticator implementing truthful `authenticatorGetInfo`.
///
/// All unimplemented commands return `CTAP1_ERR_INVALID_COMMAND` rather than
/// advertising unsupported capabilities or returning stubbed credential data.
#[derive(Debug, Clone)]
pub struct Phase1Authenticator {
    info: AuthenticatorInfo,
}

impl Default for Phase1Authenticator {
    fn default() -> Self {
        Self::new(AuthenticatorInfo::phase1())
    }
}

impl Phase1Authenticator {
    /// Create a new Phase 1 authenticator with the supplied `AuthenticatorInfo`.
    #[must_use]
    pub const fn new(info: AuthenticatorInfo) -> Self {
        Self { info }
    }

    /// Access the authenticator's advertised metadata.
    #[must_use]
    pub const fn info(&self) -> &AuthenticatorInfo {
        &self.info
    }
}

impl CtapHandler for Phase1Authenticator {
    fn handle_cbor(&mut self, request: &[u8]) -> Vec<u8> {
        let Some((&cmd_byte, params)) = request.split_first() else {
            warn!("received empty CTAP2 CBOR request");
            return vec![CtapStatus::InvalidLength.as_u8()];
        };

        match CtapCommand::try_from(cmd_byte) {
            Ok(CtapCommand::GetInfo) => {
                if !params.is_empty() {
                    warn!(
                        extra_bytes = params.len(),
                        "authenticatorGetInfo received unexpected parameters"
                    );
                    return vec![CtapStatus::InvalidLength.as_u8()];
                }

                match self.info.encode() {
                    Ok(cbor) => {
                        debug!(
                            response_len = cbor.len() + 1,
                            "responding to authenticatorGetInfo"
                        );
                        let mut response = Vec::with_capacity(1 + cbor.len());
                        response.push(CtapStatus::Ok.as_u8());
                        response.extend_from_slice(&cbor);
                        response
                    }
                    Err(err) => {
                        warn!(error = %err, "failed to encode authenticatorGetInfo response");
                        vec![CtapStatus::Other.as_u8()]
                    }
                }
            }
            Ok(unimplemented_cmd) => {
                debug!(
                    command = ?unimplemented_cmd,
                    "rejecting unimplemented Phase 1 CTAP2 command"
                );
                vec![CtapStatus::InvalidCommand.as_u8()]
            }
            Err(()) => {
                warn!(
                    cmd = format_args!("0x{cmd_byte:02x}"),
                    "unknown CTAP2 command"
                );
                vec![CtapStatus::InvalidCommand.as_u8()]
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::decode_cbor;

    #[test]
    fn handles_get_info_request() {
        let mut auth = Phase1Authenticator::default();
        let resp = auth.handle_cbor(&[CtapCommand::GetInfo as u8]);
        assert_eq!(resp[0], CtapStatus::Ok.as_u8());
        let val = decode_cbor(&resp[1..]).expect("valid CBOR response");
        assert!(val.as_map().is_some());
    }

    #[test]
    fn rejects_empty_request_and_unexpected_get_info_params() {
        let mut auth = Phase1Authenticator::default();
        assert_eq!(
            auth.handle_cbor(&[]),
            vec![CtapStatus::InvalidLength.as_u8()]
        );
        assert_eq!(
            auth.handle_cbor(&[CtapCommand::GetInfo as u8, 0x00]),
            vec![CtapStatus::InvalidLength.as_u8()]
        );
    }

    #[test]
    fn rejects_unimplemented_and_unknown_commands_truthfully() {
        let mut auth = Phase1Authenticator::default();
        assert_eq!(
            auth.handle_cbor(&[CtapCommand::MakeCredential as u8]),
            vec![CtapStatus::InvalidCommand.as_u8()]
        );
        assert_eq!(
            auth.handle_cbor(&[CtapCommand::GetAssertion as u8]),
            vec![CtapStatus::InvalidCommand.as_u8()]
        );
        assert_eq!(
            auth.handle_cbor(&[0xFF]),
            vec![CtapStatus::InvalidCommand.as_u8()]
        );
    }
}
