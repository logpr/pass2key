//! Vault-backed CTAP2 authenticator implementing:
//! - `authenticatorGetInfo` (`0x04`)
//! - `authenticatorMakeCredential` (`0x01`)
//! - `authenticatorGetAssertion` (`0x02`)
//! - `authenticatorGetNextAssertion` (`0x08`)
//! - `authenticatorClientPIN` (`0x06`, PIN/UV Auth Protocols 1 & 2)
//!
//! Enforces strict Relying Party isolation, explicit User Presence confirmation
//! (never auto-approving), User Verification via CTAP2 PIN (`FLAG_UV`),
//! truthful `"none"` attestation, ES256 signatures, and persistent `signCount`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ciborium::Value;
use pass2key_core::PASS2KEY_AAGUID;
use pass2key_crypto::{
    CryptoError, Ed25519KeyPair, Es256KeyPair, PinKeyAgreement, PinProtocol, PinSharedSecret,
    hmac_sha256, random_bytes, sha256, verify_hmac,
};
use pass2key_vault::{
    CredentialAlgorithm, PinVerifyOutcome, StoredCredential, UnlockedVault, now_unix,
};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::cbor::{decode_cbor, encode_canonical};
use crate::cred_mgmt::CredMgmtState;
use crate::{AuthenticatorInfo, CtapCommand, CtapHandler, CtapStatus};

const COSE_ALG_ES256: i128 = -7;
const COSE_ALG_EDDSA: i128 = -8;
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

const NEXT_ASSERTION_TIMEOUT: Duration = Duration::from_secs(30);
const PIN_TOKEN_TTL: Duration = Duration::from_secs(300);
const MAX_CONSECUTIVE_BAD_PINS: u8 = 3;

/// Type of WebAuthn operation requiring explicit user presence confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentOperation {
    /// Creating a new passkey (`authenticatorMakeCredential`).
    MakeCredential,
    /// Signing into a site (`authenticatorGetAssertion`).
    GetAssertion,
    /// User presence check for an already-registered credential in `excludeList`.
    ExcludeListCheck,
    /// CTAP 2.1 `authenticatorSelection` (`0x0B`) — user confirms selecting this authenticator.
    Selection,
    /// CTAP 2.1 `authenticatorReset` (`0x07`) — factory-reset vault (wipes all passkeys & PIN).
    Reset,
}

/// Account choice displayed when multiple credentials match a Relying Party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCandidate {
    /// Index in the matching credential list.
    pub index: usize,
    /// Account username (e.g. email or handle).
    pub user_name: Option<String>,
    /// Optional display name.
    pub user_display_name: Option<String>,
}

/// Human-readable details displayed to the user before approving any CTAP2 operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRequest {
    /// Requested CTAP2 operation.
    pub operation: ConsentOperation,
    /// Relying Party identifier (domain, e.g. `github.com`).
    pub rp_id: String,
    /// Optional Relying Party display name.
    pub rp_name: Option<String>,
    /// Optional user account name.
    pub user_name: Option<String>,
    /// Optional user display name.
    pub user_display_name: Option<String>,
    /// Whether the credential is discoverable (resident).
    pub discoverable: bool,
    /// Available matching accounts (non-empty for multi-account `GetAssertion`).
    pub candidates: Vec<AccountCandidate>,
}

/// Outcome of an explicit User Presence confirmation prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    /// User explicitly approved the operation (default / first account).
    Approved,
    /// User explicitly approved and chose a specific candidate account index.
    ApprovedAccount(usize),
    /// User explicitly denied the operation.
    Denied,
    /// Prompt timed out without user response.
    TimedOut,
    /// Request was cancelled via `CTAPHID_CANCEL`.
    Cancelled,
}

/// Pluggable user presence confirmation interface.
pub trait UserPresencePrompt: Send {
    /// Prompt the user for explicit consent, checking `cancel` periodically.
    fn confirm(&mut self, request: &ConsentRequest, cancel: &AtomicBool) -> ConsentDecision;
}

#[derive(Debug)]
struct PendingAssertions {
    client_data_hash: [u8; 32],
    flags: u8,
    hmac_secret_ctx: Option<HmacSecretContext>,
    remaining: VecDeque<StoredCredential>,
    expires_at: Instant,
}

#[derive(Debug)]
struct HmacSecretContext {
    shared: PinSharedSecret,
    salts: Zeroizing<Vec<u8>>,
}

struct ActivePinToken {
    token: Zeroizing<[u8; 32]>,
    protocol: PinProtocol,
    permissions: u8,
    rp_id: Option<String>,
    expires_at: Instant,
}

/// Vault-backed CTAP2 authenticator with PIN/UV support.
pub struct VaultAuthenticator<P: UserPresencePrompt> {
    pub(crate) vault: Arc<Mutex<Option<UnlockedVault>>>,
    prompt: P,
    pending_assertions: Option<PendingAssertions>,
    pub(crate) cred_mgmt: CredMgmtState,
    cancel_flag: Arc<AtomicBool>,
    key_agreement: PinKeyAgreement,
    pin_token: Option<ActivePinToken>,
    consecutive_bad_pins: u8,
}

impl<P: UserPresencePrompt> std::fmt::Debug for VaultAuthenticator<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultAuthenticator").finish_non_exhaustive()
    }
}

impl<P: UserPresencePrompt> VaultAuthenticator<P> {
    /// Create a new vault-backed CTAP2 authenticator sharing `vault` and `cancel_flag`.
    #[must_use]
    pub fn new(
        vault: Arc<Mutex<Option<UnlockedVault>>>,
        prompt: P,
        cancel_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            vault,
            prompt,
            pending_assertions: None,
            cred_mgmt: CredMgmtState::default(),
            cancel_flag,
            key_agreement: PinKeyAgreement::generate(),
            pin_token: None,
            consecutive_bad_pins: 0,
        }
    }

    fn vault_has_pin(&self) -> bool {
        self.vault
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(UnlockedVault::has_pin))
            .unwrap_or(false)
    }

    pub(crate) fn verify_pin_uv_message(
        &self,
        pin_uv_auth_param: Option<&[u8]>,
        pin_uv_auth_protocol: Option<u8>,
        message: &[u8],
        required_permission: u8,
        rp_id: Option<&str>,
    ) -> Result<bool, CtapStatus> {
        let Some(param) = pin_uv_auth_param else {
            return Ok(false);
        };
        if param.is_empty() {
            // Empty pinUvAuthParam is a CTAP2 spec probe requesting UP-only error when PIN is set.
            return if self.vault_has_pin() {
                Err(CtapStatus::PinInvalid)
            } else {
                Err(CtapStatus::PinNotSet)
            };
        }
        let Some(active) = self.pin_token.as_ref() else {
            return Err(CtapStatus::PinAuthInvalid);
        };
        if Instant::now() > active.expires_at {
            return Err(CtapStatus::PinTokenExpired);
        }
        let proto = match pin_uv_auth_protocol {
            Some(p) => PinProtocol::try_from(p).map_err(|()| CtapStatus::InvalidParameter)?,
            None => active.protocol,
        };
        if proto != active.protocol {
            return Err(CtapStatus::InvalidParameter);
        }
        if active.permissions != 0 && (active.permissions & required_permission) == 0 {
            return Err(CtapStatus::PinAuthInvalid);
        }
        if let (Some(bound_rp), Some(req_rp)) = (active.rp_id.as_deref(), rp_id)
            && bound_rp != req_rp
        {
            return Err(CtapStatus::PinAuthInvalid);
        }
        if !verify_hmac(proto, active.token.as_slice(), message, param) {
            return Err(CtapStatus::PinAuthInvalid);
        }
        Ok(true)
    }

    fn verify_pin_uv_param(
        &self,
        pin_uv_auth_param: Option<&[u8]>,
        pin_uv_auth_protocol: Option<u8>,
        client_data_hash: &[u8; 32],
        required_permission: u8,
        rp_id: &str,
    ) -> Result<bool, CtapStatus> {
        self.verify_pin_uv_message(
            pin_uv_auth_param,
            pin_uv_auth_protocol,
            client_data_hash,
            required_permission,
            Some(rp_id),
        )
    }

    fn handle_get_info(&self, params: &[u8]) -> Vec<u8> {
        if !params.is_empty() {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }
        let info = AuthenticatorInfo::with_client_pin(self.vault_has_pin());
        match info.encode() {
            Ok(cbor) => ok_with_cbor(&cbor),
            Err(err) => {
                warn!(error = %err, "failed to encode authenticatorGetInfo");
                vec![CtapStatus::Other.as_u8()]
            }
        }
    }

    fn handle_make_credential(&mut self, params: &[u8]) -> Vec<u8> {
        self.pending_assertions = None;
        let req = match parse_make_credential_request(params) {
            Ok(req) => req,
            Err(status) => return vec![status.as_u8()],
        };

        if req.uv == Some(true) {
            return vec![CtapStatus::UnsupportedOption.as_u8()];
        }

        let uv_verified = match self.verify_pin_uv_param(
            req.pin_uv_auth_param.as_deref(),
            req.pin_uv_auth_protocol,
            &req.client_data_hash,
            0x01, // MC permission
            &req.rp_id,
        ) {
            Ok(v) => v,
            Err(status) => return vec![status.as_u8()],
        };

        // Per CTAP2 spec, when a PIN is configured, MakeCredential requires valid pinUvAuthParam.
        if self.vault_has_pin() && !uv_verified {
            return vec![CtapStatus::PinRequired.as_u8()];
        }

        let rp_id_hash = sha256(req.rp_id.as_bytes());
        let excluded_match = match self.has_excluded_credential(&rp_id_hash, &req.exclude_ids) {
            Ok(v) => v,
            Err(st) => return vec![st.as_u8()],
        };

        if excluded_match {
            let consent = ConsentRequest {
                operation: ConsentOperation::ExcludeListCheck,
                rp_id: req.rp_id.clone(),
                rp_name: req.rp_name.clone(),
                user_name: req.user_name.clone(),
                user_display_name: req.user_display_name.clone(),
                discoverable: req.rk,
                candidates: Vec::new(),
            };
            return match self.ask_user_presence(&consent) {
                Ok(_) => vec![CtapStatus::CredentialExcluded.as_u8()],
                Err(status) => vec![status.as_u8()],
            };
        }

        let consent = ConsentRequest {
            operation: ConsentOperation::MakeCredential,
            rp_id: req.rp_id.clone(),
            rp_name: req.rp_name.clone(),
            user_name: req.user_name.clone(),
            user_display_name: req.user_display_name.clone(),
            discoverable: req.rk,
            candidates: Vec::new(),
        };
        if let Err(status) = self.ask_user_presence(&consent) {
            return vec![status.as_u8()];
        }

        let keypair = GeneratedKey::generate(req.algorithm);
        let Ok(cose_pub_key) = keypair.cose_public_key_cbor() else {
            return vec![CtapStatus::Other.as_u8()];
        };
        let cred_id = random_bytes::<32>().to_vec();
        let hmac_secret = req.hmac_secret.then(random_bytes::<32>);

        if let Err(st) = self.persist_new_credential(
            cred_id.clone(),
            rp_id_hash,
            &keypair,
            hmac_secret,
            req.rp_id,
            req.rp_name,
            req.user_id,
            req.user_name,
            req.user_display_name,
            req.rk,
        ) {
            return vec![st.as_u8()];
        }

        let resp = encode_make_credential_response(
            &rp_id_hash,
            &req.client_data_hash,
            &cred_id,
            &keypair,
            &cose_pub_key,
            uv_verified,
            req.rk,
            req.cred_protect,
            req.hmac_secret,
        );
        info!(
            algorithm = req.algorithm.label(),
            discoverable = req.rk,
            uv = uv_verified,
            cred_protect = ?req.cred_protect,
            hmac_secret = req.hmac_secret,
            status = resp.first().copied().unwrap_or(0xFF),
            "MakeCredential completed (packed self-attestation)"
        );
        resp
    }

    fn has_excluded_credential(
        &self,
        rp_id_hash: &[u8; 32],
        exclude_ids: &[Vec<u8>],
    ) -> Result<bool, CtapStatus> {
        let guard = self.vault.lock().map_err(|_| CtapStatus::Other)?;
        let vault = guard.as_ref().ok_or(CtapStatus::NotAllowed)?;
        Ok(exclude_ids
            .iter()
            .any(|id| vault.contains_credential(rp_id_hash, id)))
    }

    fn find_vault_matches(
        &self,
        rp_id_hash: &[u8; 32],
        allow_ids: Option<&[Vec<u8>]>,
    ) -> Result<Vec<StoredCredential>, CtapStatus> {
        let guard = self.vault.lock().map_err(|_| CtapStatus::Other)?;
        let vault = guard.as_ref().ok_or(CtapStatus::NotAllowed)?;
        Ok(vault.find_credentials(rp_id_hash, allow_ids))
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_new_credential(
        &self,
        id: Vec<u8>,
        rp_id_hash: [u8; 32],
        keypair: &GeneratedKey,
        hmac_secret: Option<[u8; 32]>,
        rp_id: String,
        rp_name: Option<String>,
        user_id: Vec<u8>,
        user_name: Option<String>,
        user_display_name: Option<String>,
        discoverable: bool,
    ) -> Result<(), CtapStatus> {
        let stored = StoredCredential {
            id,
            rp_id,
            rp_name,
            rp_id_hash,
            user_id,
            user_name,
            user_display_name,
            note: None,
            algorithm: keypair.algorithm(),
            private_key: *keypair.private_bytes(),
            hmac_secret,
            discoverable,
            sign_count: 0,
            created_at_unix: now_unix(),
            last_used_at_unix: None,
        };
        let mut guard = self.vault.lock().map_err(|_| CtapStatus::Other)?;
        let vault = guard.as_mut().ok_or(CtapStatus::NotAllowed)?;
        vault.add_credential(stored).map_err(|err| {
            warn!(error = %err, "failed to persist newly created credential");
            CtapStatus::Other
        })
    }

    fn handle_get_assertion(&mut self, params: &[u8]) -> Vec<u8> {
        self.pending_assertions = None;
        let req = match parse_get_assertion_request(params) {
            Ok(req) => req,
            Err(status) => return vec![status.as_u8()],
        };

        if req.uv == Some(true) {
            return vec![CtapStatus::UnsupportedOption.as_u8()];
        }

        let uv_verified = match self.verify_pin_uv_param(
            req.pin_uv_auth_param.as_deref(),
            req.pin_uv_auth_protocol,
            &req.client_data_hash,
            0x02, // GA permission
            &req.rp_id,
        ) {
            Ok(v) => v,
            Err(status) => return vec![status.as_u8()],
        };

        let hmac_secret_ctx = match req.hmac_secret_input {
            Some(input) => match self.decrypt_hmac_secret_input(&input) {
                Ok(ctx) => Some(ctx),
                Err(st) => return vec![st.as_u8()],
            },
            None => None,
        };

        let rp_id_hash = sha256(req.rp_id.as_bytes());
        let mut matches = match self.find_vault_matches(&rp_id_hash, req.allow_ids.as_deref()) {
            Ok(m) => m,
            Err(st) => return vec![st.as_u8()],
        };

        if matches.is_empty() {
            info!(
                rp_id = %req.rp_id,
                has_allow_list = req.allow_ids.is_some(),
                up = ?req.up,
                "GetAssertion: no matching credentials"
            );
            return vec![CtapStatus::NoCredentials.as_u8()];
        }

        let require_up = req.up.unwrap_or(true);
        let mut chosen_idx: Option<usize> = None;
        let mut flags = if uv_verified { FLAG_UV } else { 0 };

        if require_up {
            let consent = build_assertion_consent(&req.rp_id, &matches);
            match self.ask_user_presence(&consent) {
                Ok(idx) => {
                    chosen_idx = idx;
                    flags |= FLAG_UP;
                }
                Err(status) => return vec![status.as_u8()],
            }
        }

        // If the user explicitly selected a specific account in the consent UI,
        // sign only with that account (no multi-account picker needed in browser).
        if let Some(idx) = chosen_idx
            && idx < matches.len()
        {
            let selected = matches.swap_remove(idx);
            return self.build_assertion_response(
                &selected,
                &req.client_data_hash,
                flags,
                hmac_secret_ctx.as_ref(),
                None,
                req.allow_ids.is_none() || selected.discoverable,
            );
        }

        let mut queue = VecDeque::from(matches);
        let total_matches = queue.len();
        let Some(first) = queue.pop_front() else {
            return vec![CtapStatus::NoCredentials.as_u8()];
        };

        let resp = self.build_assertion_response(
            &first,
            &req.client_data_hash,
            flags,
            hmac_secret_ctx.as_ref(),
            (total_matches > 1).then_some(total_matches),
            req.allow_ids.is_none(),
        );

        if resp.first().copied() == Some(CtapStatus::Ok.as_u8()) && !queue.is_empty() {
            self.pending_assertions = Some(PendingAssertions {
                client_data_hash: req.client_data_hash,
                flags,
                hmac_secret_ctx,
                remaining: queue,
                expires_at: Instant::now() + NEXT_ASSERTION_TIMEOUT,
            });
        }

        info!(
            rp_id = %req.rp_id,
            up = require_up,
            uv = uv_verified,
            matches = total_matches,
            status = resp.first().copied().unwrap_or(0xFF),
            "GetAssertion completed"
        );
        resp
    }

    fn handle_reset(&mut self, params: &[u8]) -> Vec<u8> {
        if !params.is_empty() {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }
        let consent = ConsentRequest {
            operation: ConsentOperation::Reset,
            rp_id: "pass2key".to_owned(),
            rp_name: Some("Fabrika Ayarlarına Sıfırlama (TÜM PASSKEY + PIN SİLİNİR)".to_owned()),
            user_name: None,
            user_display_name: None,
            discoverable: false,
            candidates: Vec::new(),
        };
        if let Err(status) = self.ask_user_presence(&consent) {
            return vec![status.as_u8()];
        }
        {
            let Ok(mut guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_mut() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            if let Err(err) = vault.reset_vault() {
                warn!(error = %err, "authenticatorReset failed to wipe vault");
                return vec![CtapStatus::Other.as_u8()];
            }
        }
        self.pending_assertions = None;
        self.cred_mgmt.clear();
        self.pin_token = None;
        self.consecutive_bad_pins = 0;
        self.key_agreement = PinKeyAgreement::generate();
        info!("authenticatorReset (0x07) completed: vault wiped");
        vec![CtapStatus::Ok.as_u8()]
    }

    fn decrypt_hmac_secret_input(
        &self,
        input: &HmacSecretInput,
    ) -> Result<HmacSecretContext, CtapStatus> {
        let shared = self
            .key_agreement
            .derive_shared_secret(&input.peer_x, &input.peer_y, input.protocol)
            .map_err(|_| CtapStatus::InvalidParameter)?;
        if !shared.verify(&input.salt_enc, &input.salt_auth) {
            return Err(CtapStatus::PinAuthInvalid);
        }
        let salts = shared
            .decrypt(&input.salt_enc)
            .map_err(|_| CtapStatus::PinAuthInvalid)?;
        if salts.len() != 32 && salts.len() != 64 {
            return Err(CtapStatus::InvalidLength);
        }
        Ok(HmacSecretContext { shared, salts })
    }

    fn handle_selection(&mut self, params: &[u8]) -> Vec<u8> {
        if !params.is_empty() {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }
        let consent = ConsentRequest {
            operation: ConsentOperation::Selection,
            rp_id: "pass2key".to_owned(),
            rp_name: Some("USB Güvenlik Anahtarı Seçimi".to_owned()),
            user_name: None,
            user_display_name: None,
            discoverable: false,
            candidates: Vec::new(),
        };
        match self.ask_user_presence(&consent) {
            Ok(_) => {
                info!("authenticatorSelection (0x0B) confirmed");
                vec![CtapStatus::Ok.as_u8()]
            }
            Err(status) => vec![status.as_u8()],
        }
    }

    fn handle_get_next_assertion(&mut self, params: &[u8]) -> Vec<u8> {
        if !params.is_empty() {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }

        let Some(mut pending) = self.pending_assertions.take() else {
            return vec![CtapStatus::NotAllowed.as_u8()];
        };
        if Instant::now() > pending.expires_at {
            return vec![CtapStatus::NotAllowed.as_u8()];
        }
        let Some(next_cred) = pending.remaining.pop_front() else {
            return vec![CtapStatus::NotAllowed.as_u8()];
        };

        let resp = self.build_assertion_response(
            &next_cred,
            &pending.client_data_hash,
            pending.flags,
            pending.hmac_secret_ctx.as_ref(),
            None,
            true,
        );

        if !pending.remaining.is_empty() {
            self.pending_assertions = Some(pending);
        }
        resp
    }

    fn handle_client_pin(&mut self, params: &[u8]) -> Vec<u8> {
        let Ok(val) = decode_cbor(params) else {
            return vec![CtapStatus::InvalidCbor.as_u8()];
        };
        let Some(map) = val.as_map() else {
            return vec![CtapStatus::CborUnexpectedType.as_u8()];
        };

        let Some(proto_num) = map_get_int(map, 1)
            .and_then(Value::as_integer)
            .and_then(|i| u8::try_from(i128::from(i)).ok())
        else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Ok(proto) = PinProtocol::try_from(proto_num) else {
            return vec![CtapStatus::InvalidParameter.as_u8()];
        };

        let Some(subcmd) = map_get_int(map, 2)
            .and_then(Value::as_integer)
            .and_then(|i| u8::try_from(i128::from(i)).ok())
        else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };

        match subcmd {
            0x01 => self.client_pin_get_retries(),
            0x02 => self.client_pin_get_key_agreement(),
            0x03 => self.client_pin_set_pin(proto, map),
            0x04 => self.client_pin_change_pin(proto, map),
            0x05 => self.client_pin_get_token(proto, map, false),
            0x09 => self.client_pin_get_token(proto, map, true),
            _ => vec![CtapStatus::InvalidParameter.as_u8()],
        }
    }

    fn client_pin_get_retries(&self) -> Vec<u8> {
        let retries = {
            let Ok(guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_ref() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            vault.pin_retries()
        };
        let map = Value::Map(vec![(
            Value::Integer(0x03.into()),
            Value::Integer(retries.into()),
        )]);
        encode_canonical(&map)
            .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
    }

    fn client_pin_get_key_agreement(&self) -> Vec<u8> {
        let Ok(cose_val) = self.key_agreement.public_cose_value() else {
            return vec![CtapStatus::Other.as_u8()];
        };
        let map = Value::Map(vec![(Value::Integer(0x01.into()), cose_val)]);
        encode_canonical(&map)
            .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
    }

    fn derive_client_shared_secret(
        &self,
        proto: PinProtocol,
        map: &[(Value, Value)],
    ) -> Result<pass2key_crypto::PinSharedSecret, CtapStatus> {
        let key_map = map_get_int(map, 3)
            .ok_or(CtapStatus::MissingParameter)?
            .as_map()
            .ok_or(CtapStatus::CborUnexpectedType)?;
        let x_bytes = map_get_int(key_map, -2)
            .and_then(Value::as_bytes)
            .ok_or(CtapStatus::MissingParameter)?;
        let y_bytes = map_get_int(key_map, -3)
            .and_then(Value::as_bytes)
            .ok_or(CtapStatus::MissingParameter)?;
        let peer_x: [u8; 32] = x_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CtapStatus::InvalidParameter)?;
        let peer_y: [u8; 32] = y_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CtapStatus::InvalidParameter)?;

        self.key_agreement
            .derive_shared_secret(&peer_x, &peer_y, proto)
            .map_err(|_| CtapStatus::InvalidParameter)
    }

    fn client_pin_set_pin(&mut self, proto: PinProtocol, map: &[(Value, Value)]) -> Vec<u8> {
        if self.vault_has_pin() {
            return vec![CtapStatus::PinAuthInvalid.as_u8()];
        }
        let shared = match self.derive_client_shared_secret(proto, map) {
            Ok(s) => s,
            Err(st) => return vec![st.as_u8()],
        };
        let Some(pin_auth) = map_get_int(map, 4).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(new_pin_enc) = map_get_int(map, 5).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        if !shared.verify(new_pin_enc, pin_auth) {
            return vec![CtapStatus::PinAuthInvalid.as_u8()];
        }
        let Ok(decrypted) = shared.decrypt(new_pin_enc) else {
            return vec![CtapStatus::PinAuthInvalid.as_u8()];
        };
        let pin = trim_pin_padding(&decrypted);
        if pin.len() < 4 || pin.len() > 63 || std::str::from_utf8(pin).is_err() {
            return vec![CtapStatus::PinPolicyViolation.as_u8()];
        }

        let Ok(mut guard) = self.vault.lock() else {
            return vec![CtapStatus::Other.as_u8()];
        };
        let Some(vault) = guard.as_mut() else {
            return vec![CtapStatus::NotAllowed.as_u8()];
        };
        if vault.set_pin(pin).is_err() {
            return vec![CtapStatus::Other.as_u8()];
        }
        vec![CtapStatus::Ok.as_u8()]
    }

    fn client_pin_change_pin(&mut self, proto: PinProtocol, map: &[(Value, Value)]) -> Vec<u8> {
        if self.consecutive_bad_pins >= MAX_CONSECUTIVE_BAD_PINS {
            return vec![CtapStatus::PinAuthBlocked.as_u8()];
        }
        let shared = match self.derive_client_shared_secret(proto, map) {
            Ok(s) => s,
            Err(st) => return vec![st.as_u8()],
        };
        let Some(pin_auth) = map_get_int(map, 4).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(new_pin_enc) = map_get_int(map, 5).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(pin_hash_enc) = map_get_int(map, 6).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };

        let mut auth_msg = Vec::with_capacity(new_pin_enc.len() + pin_hash_enc.len());
        auth_msg.extend_from_slice(new_pin_enc);
        auth_msg.extend_from_slice(pin_hash_enc);
        if !shared.verify(&auth_msg, pin_auth) {
            return vec![CtapStatus::PinAuthInvalid.as_u8()];
        }

        let Ok(dec_hash) = shared.decrypt(pin_hash_enc) else {
            return vec![CtapStatus::PinInvalid.as_u8()];
        };
        if dec_hash.len() < 16 {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }
        let candidate_hash: [u8; 16] = dec_hash[..16].try_into().unwrap_or([0u8; 16]);
        if let Err(st) = self.verify_stored_pin_hash(&candidate_hash) {
            return vec![st.as_u8()];
        }

        let Ok(dec_new) = shared.decrypt(new_pin_enc) else {
            return vec![CtapStatus::PinPolicyViolation.as_u8()];
        };
        let new_pin = trim_pin_padding(&dec_new);
        if new_pin.len() < 4 || new_pin.len() > 63 || std::str::from_utf8(new_pin).is_err() {
            return vec![CtapStatus::PinPolicyViolation.as_u8()];
        }

        let Ok(mut guard) = self.vault.lock() else {
            return vec![CtapStatus::Other.as_u8()];
        };
        let Some(vault) = guard.as_mut() else {
            return vec![CtapStatus::NotAllowed.as_u8()];
        };
        if vault.set_pin(new_pin).is_err() {
            return vec![CtapStatus::Other.as_u8()];
        }
        self.pin_token = None;
        self.key_agreement = PinKeyAgreement::generate();
        vec![CtapStatus::Ok.as_u8()]
    }

    fn client_pin_get_token(
        &mut self,
        proto: PinProtocol,
        map: &[(Value, Value)],
        with_permissions: bool,
    ) -> Vec<u8> {
        if self.consecutive_bad_pins >= MAX_CONSECUTIVE_BAD_PINS {
            return vec![CtapStatus::PinAuthBlocked.as_u8()];
        }
        let shared = match self.derive_client_shared_secret(proto, map) {
            Ok(s) => s,
            Err(st) => return vec![st.as_u8()],
        };
        let Some(pin_hash_enc) = map_get_int(map, 6).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };

        let permissions = if with_permissions {
            let Some(p) = map_get_int(map, 9)
                .and_then(Value::as_integer)
                .and_then(|i| u8::try_from(i128::from(i)).ok())
            else {
                return vec![CtapStatus::MissingParameter.as_u8()];
            };
            if p == 0 {
                return vec![CtapStatus::InvalidParameter.as_u8()];
            }
            p
        } else {
            0x07 // Legacy getPINToken grants MC | GA | CM
        };
        let rp_id = map_get_int(map, 10)
            .and_then(Value::as_text)
            .map(ToOwned::to_owned);

        let Ok(dec_hash) = shared.decrypt(pin_hash_enc) else {
            return vec![CtapStatus::PinInvalid.as_u8()];
        };
        if dec_hash.len() < 16 {
            return vec![CtapStatus::InvalidLength.as_u8()];
        }
        let candidate_hash: [u8; 16] = dec_hash[..16].try_into().unwrap_or([0u8; 16]);
        if let Err(st) = self.verify_stored_pin_hash(&candidate_hash) {
            return vec![st.as_u8()];
        }

        let token = Zeroizing::new(random_bytes::<32>());
        let Ok(encrypted_token) = shared.encrypt(token.as_slice()) else {
            return vec![CtapStatus::Other.as_u8()];
        };

        self.pin_token = Some(ActivePinToken {
            token,
            protocol: proto,
            permissions,
            rp_id,
            expires_at: Instant::now() + PIN_TOKEN_TTL,
        });

        let resp_map = Value::Map(vec![(
            Value::Integer(0x02.into()),
            Value::Bytes(encrypted_token),
        )]);
        encode_canonical(&resp_map)
            .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
    }

    fn verify_stored_pin_hash(&mut self, candidate_hash: &[u8; 16]) -> Result<(), CtapStatus> {
        let outcome = {
            let Ok(mut guard) = self.vault.lock() else {
                return Err(CtapStatus::Other);
            };
            let Some(vault) = guard.as_mut() else {
                return Err(CtapStatus::NotAllowed);
            };
            vault
                .verify_pin_hash(candidate_hash)
                .map_err(|_| CtapStatus::Other)?
        };
        match outcome {
            PinVerifyOutcome::Valid => {
                self.consecutive_bad_pins = 0;
                Ok(())
            }
            PinVerifyOutcome::NotSet => Err(CtapStatus::PinNotSet),
            PinVerifyOutcome::Blocked => Err(CtapStatus::PinBlocked),
            PinVerifyOutcome::Invalid { .. } => {
                self.consecutive_bad_pins = self.consecutive_bad_pins.saturating_add(1);
                self.key_agreement = PinKeyAgreement::generate();
                if self.consecutive_bad_pins >= MAX_CONSECUTIVE_BAD_PINS {
                    Err(CtapStatus::PinAuthBlocked)
                } else {
                    Err(CtapStatus::PinInvalid)
                }
            }
        }
    }

    fn build_assertion_response(
        &self,
        cred: &StoredCredential,
        client_data_hash: &[u8; 32],
        flags: u8,
        hmac_secret_ctx: Option<&HmacSecretContext>,
        number_of_credentials: Option<usize>,
        include_user: bool,
    ) -> Vec<u8> {
        let sign_count = {
            let Ok(mut guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_mut() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            if (flags & FLAG_UP) != 0 {
                match vault.increment_sign_count(&cred.id) {
                    Ok(c) => c,
                    Err(err) => {
                        warn!(error = %err, "failed to increment signCount in vault");
                        return vec![CtapStatus::Other.as_u8()];
                    }
                }
            } else {
                vault
                    .current_sign_count(&cred.id)
                    .unwrap_or(cred.sign_count)
            }
        };

        let ext_cbor = match compute_hmac_secret_ext_cbor(cred, flags, hmac_secret_ctx) {
            Ok(ext) => ext,
            Err(st) => return vec![st.as_u8()],
        };

        let effective_flags = flags | if ext_cbor.is_some() { FLAG_ED } else { 0 };
        let mut auth_data = Vec::with_capacity(37 + ext_cbor.as_ref().map_or(0, Vec::len));
        auth_data.extend_from_slice(&cred.rp_id_hash);
        auth_data.push(effective_flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        if let Some(ref ext) = ext_cbor {
            auth_data.extend_from_slice(ext);
        }

        let mut to_sign = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        to_sign.extend_from_slice(&auth_data);
        to_sign.extend_from_slice(client_data_hash);

        let Ok(signature) = sign_with_stored_credential(cred, &to_sign) else {
            return vec![CtapStatus::Other.as_u8()];
        };

        let credential_descriptor = Value::Map(vec![
            (Value::Text("id".to_owned()), Value::Bytes(cred.id.clone())),
            (
                Value::Text("type".to_owned()),
                Value::Text("public-key".to_owned()),
            ),
        ]);

        let mut map = vec![
            (Value::Integer(0x01.into()), credential_descriptor),
            (Value::Integer(0x02.into()), Value::Bytes(auth_data)),
            (Value::Integer(0x03.into()), Value::Bytes(signature)),
        ];

        if include_user || cred.discoverable {
            let mut user_map = vec![(
                Value::Text("id".to_owned()),
                Value::Bytes(cred.user_id.clone()),
            )];
            if let Some(ref name) = cred.user_name {
                user_map.push((Value::Text("name".to_owned()), Value::Text(name.clone())));
            }
            if let Some(ref display) = cred.user_display_name {
                user_map.push((
                    Value::Text("displayName".to_owned()),
                    Value::Text(display.clone()),
                ));
            }
            map.push((Value::Integer(0x04.into()), Value::Map(user_map)));
        }

        if let Some(count) = number_of_credentials
            && let Ok(count_u64) = u64::try_from(count)
        {
            map.push((
                Value::Integer(0x05.into()),
                Value::Integer(count_u64.into()),
            ));
        }

        match encode_canonical(&Value::Map(map)) {
            Ok(cbor) => {
                debug!(
                    sign_count,
                    up = (flags & FLAG_UP) != 0,
                    uv = (flags & FLAG_UV) != 0,
                    "signed passkey assertion"
                );
                ok_with_cbor(&cbor)
            }
            Err(err) => {
                warn!(error = %err, "failed to encode GetAssertion response");
                vec![CtapStatus::Other.as_u8()]
            }
        }
    }

    fn ask_user_presence(&mut self, request: &ConsentRequest) -> Result<Option<usize>, CtapStatus> {
        if self.cancel_flag.load(Ordering::SeqCst) {
            return Err(CtapStatus::KeepAliveCancel);
        }
        match self.prompt.confirm(request, &self.cancel_flag) {
            ConsentDecision::Approved => Ok(None),
            ConsentDecision::ApprovedAccount(idx) => Ok(Some(idx)),
            ConsentDecision::Denied => Err(CtapStatus::OperationDenied),
            ConsentDecision::TimedOut => Err(CtapStatus::UserActionTimeout),
            ConsentDecision::Cancelled => Err(CtapStatus::KeepAliveCancel),
        }
    }
}

impl<P: UserPresencePrompt> CtapHandler for VaultAuthenticator<P> {
    fn handle_cbor(&mut self, request: &[u8]) -> Vec<u8> {
        let Some((&cmd_byte, params)) = request.split_first() else {
            return vec![CtapStatus::InvalidLength.as_u8()];
        };

        match CtapCommand::try_from(cmd_byte) {
            Ok(CtapCommand::GetInfo) => self.handle_get_info(params),
            Ok(CtapCommand::MakeCredential) => self.handle_make_credential(params),
            Ok(CtapCommand::GetAssertion) => self.handle_get_assertion(params),
            Ok(CtapCommand::GetNextAssertion) => self.handle_get_next_assertion(params),
            Ok(CtapCommand::ClientPin) => self.handle_client_pin(params),
            Ok(CtapCommand::Reset) => self.handle_reset(params),
            Ok(CtapCommand::CredentialManagement) => self.handle_credential_management(params),
            Ok(CtapCommand::Selection) => self.handle_selection(params),
            Err(()) => {
                info!(
                    cmd = format_args!("0x{cmd_byte:02x}"),
                    "unsupported CTAP2 command"
                );
                vec![CtapStatus::InvalidCommand.as_u8()]
            }
        }
    }
}

fn build_assertion_consent(rp_id: &str, matches: &[StoredCredential]) -> ConsentRequest {
    let candidates = matches
        .iter()
        .enumerate()
        .map(|(index, c)| AccountCandidate {
            index,
            user_name: c.user_name.clone(),
            user_display_name: c.user_display_name.clone(),
        })
        .collect();
    let primary = &matches[0];
    ConsentRequest {
        operation: ConsentOperation::GetAssertion,
        rp_id: rp_id.to_owned(),
        rp_name: primary.rp_name.clone(),
        user_name: primary.user_name.clone(),
        user_display_name: primary.user_display_name.clone(),
        discoverable: primary.discoverable,
        candidates,
    }
}

fn trim_pin_padding(padded: &[u8]) -> &[u8] {
    let end = padded.iter().position(|&b| b == 0).unwrap_or(padded.len());
    &padded[..end]
}

enum GeneratedKey {
    Es256(Es256KeyPair),
    Ed25519(Ed25519KeyPair),
}

impl GeneratedKey {
    fn generate(algorithm: CredentialAlgorithm) -> Self {
        match algorithm {
            CredentialAlgorithm::Es256 => Self::Es256(Es256KeyPair::generate()),
            CredentialAlgorithm::Ed25519 => Self::Ed25519(Ed25519KeyPair::generate()),
        }
    }

    const fn algorithm(&self) -> CredentialAlgorithm {
        match self {
            Self::Es256(_) => CredentialAlgorithm::Es256,
            Self::Ed25519(_) => CredentialAlgorithm::Ed25519,
        }
    }

    fn private_bytes(&self) -> Zeroizing<[u8; 32]> {
        match self {
            Self::Es256(kp) => kp.private_bytes(),
            Self::Ed25519(kp) => kp.private_bytes(),
        }
    }

    fn cose_public_key_cbor(&self) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::Es256(kp) => kp.cose_public_key_cbor(),
            Self::Ed25519(kp) => kp.cose_public_key_cbor(),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::Es256(kp) => kp.sign_der(message),
            Self::Ed25519(kp) => Ok(kp.sign(message)),
        }
    }
}

fn compute_hmac_secret_ext_cbor(
    cred: &StoredCredential,
    flags: u8,
    hmac_secret_ctx: Option<&HmacSecretContext>,
) -> Result<Option<Vec<u8>>, CtapStatus> {
    let (Some(ctx), Some(secret)) = (hmac_secret_ctx, cred.hmac_secret) else {
        return Ok(None);
    };
    let domain: &[u8] = if (flags & FLAG_UV) != 0 {
        b"pass2key-hmac-secret-uv"
    } else {
        b"pass2key-hmac-secret-no-uv"
    };
    let cred_random = Zeroizing::new(hmac_sha256(&secret, domain));
    let mut out_plain = Zeroizing::new(Vec::with_capacity(ctx.salts.len()));
    out_plain.extend_from_slice(&hmac_sha256(&cred_random, &ctx.salts[..32]));
    if ctx.salts.len() == 64 {
        out_plain.extend_from_slice(&hmac_sha256(&cred_random, &ctx.salts[32..64]));
    }
    let encrypted = ctx
        .shared
        .encrypt(&out_plain)
        .map_err(|_| CtapStatus::Other)?;
    let ext_map = Value::Map(vec![(
        Value::Text("hmac-secret".to_owned()),
        Value::Bytes(encrypted),
    )]);
    encode_canonical(&ext_map)
        .map(Some)
        .map_err(|_| CtapStatus::Other)
}

fn select_credential_algorithm(cred_params: &[Value]) -> Result<CredentialAlgorithm, CtapStatus> {
    cred_params
        .iter()
        .find_map(|entry| {
            let m = entry.as_map()?;
            if map_get_text(m, "type").and_then(Value::as_text) != Some("public-key") {
                return None;
            }
            match map_get_text(m, "alg")
                .and_then(Value::as_integer)
                .map(i128::from)
            {
                Some(COSE_ALG_ES256) => Some(CredentialAlgorithm::Es256),
                Some(COSE_ALG_EDDSA) => Some(CredentialAlgorithm::Ed25519),
                _ => None,
            }
        })
        .ok_or(CtapStatus::UnsupportedAlgorithm)
}

fn sign_with_stored_credential(
    cred: &StoredCredential,
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match cred.algorithm {
        CredentialAlgorithm::Es256 => {
            let kp = Es256KeyPair::from_private_bytes(&cred.private_key)?;
            kp.sign_der(message)
        }
        CredentialAlgorithm::Ed25519 => {
            let kp = Ed25519KeyPair::from_private_bytes(&cred.private_key);
            Ok(kp.sign(message))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_make_credential_response(
    rp_id_hash: &[u8; 32],
    client_data_hash: &[u8; 32],
    cred_id: &[u8],
    keypair: &GeneratedKey,
    cose_pub_key: &[u8],
    uv_verified: bool,
    discoverable: bool,
    cred_protect: Option<u8>,
    hmac_secret: bool,
) -> Vec<u8> {
    let mut ext_entries = Vec::new();
    if let Some(level) = cred_protect {
        ext_entries.push((
            Value::Text("credProtect".to_owned()),
            Value::Integer(level.into()),
        ));
    }
    if hmac_secret {
        ext_entries.push((Value::Text("hmac-secret".to_owned()), Value::Bool(true)));
    }
    let ext_cbor = if ext_entries.is_empty() {
        None
    } else {
        match encode_canonical(&Value::Map(ext_entries)) {
            Ok(b) => Some(b),
            Err(_) => return vec![CtapStatus::Other.as_u8()],
        }
    };

    let flags = FLAG_UP
        | FLAG_AT
        | if uv_verified { FLAG_UV } else { 0 }
        | if ext_cbor.is_some() { FLAG_ED } else { 0 };
    let auth_data = build_make_cred_auth_data(
        rp_id_hash,
        flags,
        cred_id,
        cose_pub_key,
        ext_cbor.as_deref(),
    );

    // Truthful W3C WebAuthn §8.2 `packed` self-attestation (no `x5c` certificate):
    // signs `authData || clientDataHash` with the newly created credential's own key.
    // Browsers automatically strip this to `none` when an RP requests `attestation: "none"`,
    // while RPs requesting `direct` attestation (e.g. Google Accounts, `fido2-cred -V`)
    // can cryptographically verify key possession.
    let mut to_sign = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    to_sign.extend_from_slice(&auth_data);
    to_sign.extend_from_slice(client_data_hash);
    let Ok(att_sig) = keypair.sign(&to_sign) else {
        return vec![CtapStatus::Other.as_u8()];
    };

    let att_stmt = Value::Map(vec![
        (
            Value::Text("alg".to_owned()),
            Value::Integer(keypair.algorithm().cose_alg().into()),
        ),
        (Value::Text("sig".to_owned()), Value::Bytes(att_sig)),
    ]);

    let response_map = Value::Map(vec![
        (
            Value::Integer(0x01.into()),
            Value::Text("packed".to_owned()),
        ),
        (Value::Integer(0x02.into()), Value::Bytes(auth_data)),
        (Value::Integer(0x03.into()), att_stmt),
    ]);

    match encode_canonical(&response_map) {
        Ok(cbor) => {
            debug!(
                algorithm = keypair.algorithm().label(),
                discoverable,
                uv = uv_verified,
                cred_protect,
                hmac_secret,
                "encoded packed self-attestation MakeCredential response"
            );
            ok_with_cbor(&cbor)
        }
        Err(err) => {
            warn!(error = %err, "failed to encode MakeCredential response");
            vec![CtapStatus::Other.as_u8()]
        }
    }
}

fn parse_make_cred_extensions(map: &[(Value, Value)]) -> Result<(Option<u8>, bool), CtapStatus> {
    let Some(ext_val) = map_get_int(map, 6) else {
        return Ok((None, false));
    };
    let ext_map = ext_val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
    let cred_protect = if let Some(cp_val) = map_get_text(ext_map, "credProtect") {
        let level = cp_val
            .as_integer()
            .and_then(|i| u8::try_from(i128::from(i)).ok())
            .ok_or(CtapStatus::InvalidParameter)?;
        if !(1..=3).contains(&level) {
            return Err(CtapStatus::InvalidParameter);
        }
        Some(level)
    } else {
        None
    };
    let hmac_secret = if let Some(hs_val) = map_get_text(ext_map, "hmac-secret") {
        hs_val.as_bool().ok_or(CtapStatus::CborUnexpectedType)?
    } else {
        false
    };
    Ok((cred_protect, hmac_secret))
}

struct HmacSecretInput {
    peer_x: [u8; 32],
    peer_y: [u8; 32],
    salt_enc: Vec<u8>,
    salt_auth: Vec<u8>,
    protocol: PinProtocol,
}

fn parse_hmac_secret_assertion_extension(
    map: &[(Value, Value)],
) -> Result<Option<HmacSecretInput>, CtapStatus> {
    let Some(ext_val) = map_get_int(map, 4) else {
        return Ok(None);
    };
    let ext_map = ext_val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
    let Some(hs_val) = map_get_text(ext_map, "hmac-secret") else {
        return Ok(None);
    };
    let hs_map = hs_val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
    let key_map = map_get_int(hs_map, 1)
        .ok_or(CtapStatus::MissingParameter)?
        .as_map()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let peer_x: [u8; 32] = map_get_int(key_map, -2)
        .and_then(Value::as_bytes)
        .ok_or(CtapStatus::MissingParameter)?
        .as_slice()
        .try_into()
        .map_err(|_| CtapStatus::InvalidParameter)?;
    let peer_y: [u8; 32] = map_get_int(key_map, -3)
        .and_then(Value::as_bytes)
        .ok_or(CtapStatus::MissingParameter)?
        .as_slice()
        .try_into()
        .map_err(|_| CtapStatus::InvalidParameter)?;
    let salt_enc = map_get_int(hs_map, 2)
        .ok_or(CtapStatus::MissingParameter)?
        .as_bytes()
        .ok_or(CtapStatus::CborUnexpectedType)?
        .clone();
    let salt_auth = map_get_int(hs_map, 3)
        .ok_or(CtapStatus::MissingParameter)?
        .as_bytes()
        .ok_or(CtapStatus::CborUnexpectedType)?
        .clone();
    let protocol = match map_get_int(hs_map, 4) {
        Some(v) => {
            let p = v
                .as_integer()
                .and_then(|i| u8::try_from(i128::from(i)).ok())
                .ok_or(CtapStatus::InvalidParameter)?;
            PinProtocol::try_from(p).map_err(|()| CtapStatus::InvalidParameter)?
        }
        None => PinProtocol::V1,
    };
    Ok(Some(HmacSecretInput {
        peer_x,
        peer_y,
        salt_enc,
        salt_auth,
        protocol,
    }))
}

fn build_make_cred_auth_data(
    rp_id_hash: &[u8; 32],
    flags: u8,
    cred_id: &[u8],
    cose_pub_key: &[u8],
    extensions_cbor: Option<&[u8]>,
) -> Vec<u8> {
    let ext_len = extensions_cbor.map_or(0, <[u8]>::len);
    let mut auth_data = Vec::with_capacity(37 + 18 + cred_id.len() + cose_pub_key.len() + ext_len);
    auth_data.extend_from_slice(rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&PASS2KEY_AAGUID);
    let cred_len = u16::try_from(cred_id.len()).unwrap_or(0);
    auth_data.extend_from_slice(&cred_len.to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(cose_pub_key);
    if let Some(ext) = extensions_cbor {
        auth_data.extend_from_slice(ext);
    }
    auth_data
}

pub(crate) fn ok_with_cbor(cbor: &[u8]) -> Vec<u8> {
    let mut response = Vec::with_capacity(1 + cbor.len());
    response.push(CtapStatus::Ok.as_u8());
    response.extend_from_slice(cbor);
    response
}

struct ParsedMakeCredential {
    client_data_hash: [u8; 32],
    rp_id: String,
    rp_name: Option<String>,
    user_id: Vec<u8>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    algorithm: CredentialAlgorithm,
    exclude_ids: Vec<Vec<u8>>,
    cred_protect: Option<u8>,
    hmac_secret: bool,
    rk: bool,
    uv: Option<bool>,
    pin_uv_auth_param: Option<Vec<u8>>,
    pin_uv_auth_protocol: Option<u8>,
}

struct ParsedGetAssertion {
    rp_id: String,
    client_data_hash: [u8; 32],
    allow_ids: Option<Vec<Vec<u8>>>,
    hmac_secret_input: Option<HmacSecretInput>,
    up: Option<bool>,
    uv: Option<bool>,
    pin_uv_auth_param: Option<Vec<u8>>,
    pin_uv_auth_protocol: Option<u8>,
}

fn parse_make_credential_request(params: &[u8]) -> Result<ParsedMakeCredential, CtapStatus> {
    let val = decode_cbor(params).map_err(|_| CtapStatus::InvalidCbor)?;
    let map = val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;

    let cdh = map_get_int(map, 1)
        .ok_or(CtapStatus::MissingParameter)?
        .as_bytes()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let client_data_hash: [u8; 32] = cdh
        .as_slice()
        .try_into()
        .map_err(|_| CtapStatus::InvalidLength)?;

    let rp_map = map_get_int(map, 2)
        .ok_or(CtapStatus::MissingParameter)?
        .as_map()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let rp_id = map_get_text(rp_map, "id")
        .ok_or(CtapStatus::MissingParameter)?
        .as_text()
        .ok_or(CtapStatus::CborUnexpectedType)?
        .to_owned();
    if rp_id.is_empty() {
        return Err(CtapStatus::InvalidParameter);
    }
    let rp_name = map_get_text(rp_map, "name")
        .and_then(Value::as_text)
        .map(ToOwned::to_owned);

    let user_map = map_get_int(map, 3)
        .ok_or(CtapStatus::MissingParameter)?
        .as_map()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let user_id = map_get_text(user_map, "id")
        .ok_or(CtapStatus::MissingParameter)?
        .as_bytes()
        .ok_or(CtapStatus::CborUnexpectedType)?
        .clone();
    let user_name = map_get_text(user_map, "name")
        .and_then(Value::as_text)
        .map(ToOwned::to_owned);
    let user_display_name = map_get_text(user_map, "displayName")
        .and_then(Value::as_text)
        .map(ToOwned::to_owned);

    let cred_params = map_get_int(map, 4)
        .ok_or(CtapStatus::MissingParameter)?
        .as_array()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let algorithm = select_credential_algorithm(cred_params)?;

    let exclude_ids = match map_get_int(map, 5) {
        Some(v) => parse_credential_descriptor_list(v)?,
        None => Vec::new(),
    };

    let (cred_protect, hmac_secret) = parse_make_cred_extensions(map)?;

    let mut rk = false;
    let mut uv = None;
    if let Some(opts_val) = map_get_int(map, 7) {
        let opts = opts_val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
        for (k, v) in opts {
            let key = k.as_text().ok_or(CtapStatus::CborUnexpectedType)?;
            let flag = v.as_bool().ok_or(CtapStatus::CborUnexpectedType)?;
            match key {
                "rk" => rk = flag,
                "uv" => uv = Some(flag),
                "up" => return Err(CtapStatus::InvalidOption),
                _ => return Err(CtapStatus::UnsupportedOption),
            }
        }
    }

    let pin_uv_auth_param = map_get_int(map, 8).and_then(Value::as_bytes).cloned();
    let pin_uv_auth_protocol = map_get_int(map, 9)
        .and_then(Value::as_integer)
        .and_then(|i| u8::try_from(i128::from(i)).ok());

    Ok(ParsedMakeCredential {
        client_data_hash,
        rp_id,
        rp_name,
        user_id,
        user_name,
        user_display_name,
        algorithm,
        exclude_ids,
        cred_protect,
        hmac_secret,
        rk,
        uv,
        pin_uv_auth_param,
        pin_uv_auth_protocol,
    })
}

fn parse_get_assertion_request(params: &[u8]) -> Result<ParsedGetAssertion, CtapStatus> {
    let val = decode_cbor(params).map_err(|_| CtapStatus::InvalidCbor)?;
    let map = val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;

    let rp_id = map_get_int(map, 1)
        .ok_or(CtapStatus::MissingParameter)?
        .as_text()
        .ok_or(CtapStatus::CborUnexpectedType)?
        .to_owned();
    if rp_id.is_empty() {
        return Err(CtapStatus::InvalidParameter);
    }

    let cdh = map_get_int(map, 2)
        .ok_or(CtapStatus::MissingParameter)?
        .as_bytes()
        .ok_or(CtapStatus::CborUnexpectedType)?;
    let client_data_hash: [u8; 32] = cdh
        .as_slice()
        .try_into()
        .map_err(|_| CtapStatus::InvalidLength)?;

    let allow_ids = match map_get_int(map, 3) {
        Some(v) => {
            let list = parse_credential_descriptor_list(v)?;
            if list.is_empty() { None } else { Some(list) }
        }
        None => None,
    };

    let hmac_secret_input = parse_hmac_secret_assertion_extension(map)?;

    let mut up = None;
    let mut uv = None;
    if let Some(opts_val) = map_get_int(map, 5) {
        let opts = opts_val.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
        for (k, v) in opts {
            let key = k.as_text().ok_or(CtapStatus::CborUnexpectedType)?;
            let flag = v.as_bool().ok_or(CtapStatus::CborUnexpectedType)?;
            match key {
                "up" => up = Some(flag),
                "uv" => uv = Some(flag),
                _ => return Err(CtapStatus::UnsupportedOption),
            }
        }
    }

    let pin_uv_auth_param = map_get_int(map, 6).and_then(Value::as_bytes).cloned();
    let pin_uv_auth_protocol = map_get_int(map, 7)
        .and_then(Value::as_integer)
        .and_then(|i| u8::try_from(i128::from(i)).ok());

    Ok(ParsedGetAssertion {
        rp_id,
        client_data_hash,
        allow_ids,
        hmac_secret_input,
        up,
        uv,
        pin_uv_auth_param,
        pin_uv_auth_protocol,
    })
}

fn parse_credential_descriptor_list(value: &Value) -> Result<Vec<Vec<u8>>, CtapStatus> {
    let arr = value.as_array().ok_or(CtapStatus::CborUnexpectedType)?;
    let mut ids = Vec::with_capacity(arr.len());
    for entry in arr {
        let m = entry.as_map().ok_or(CtapStatus::CborUnexpectedType)?;
        let id = map_get_text(m, "id")
            .ok_or(CtapStatus::MissingParameter)?
            .as_bytes()
            .ok_or(CtapStatus::CborUnexpectedType)?
            .clone();
        ids.push(id);
    }
    Ok(ids)
}

pub(crate) fn map_get_int(map: &[(Value, Value)], target: i128) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| k.as_integer().map(i128::from) == Some(target))
        .map(|(_, v)| v)
}

pub(crate) fn map_get_text<'a>(map: &'a [(Value, Value)], target: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(target))
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use pass2key_crypto::{Es256KeyPair, KdfParams, authenticate_hmac, hash_pin_left16};

    use super::*;

    struct FixedPrompt(ConsentDecision);

    impl UserPresencePrompt for FixedPrompt {
        fn confirm(&mut self, _request: &ConsentRequest, _cancel: &AtomicBool) -> ConsentDecision {
            self.0
        }
    }

    fn temp_vault() -> (std::path::PathBuf, Arc<Mutex<Option<UnlockedVault>>>) {
        let dir = std::env::temp_dir().join(format!(
            "pass2key-ctap-test-{:016x}",
            u64::from_le_bytes(random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let vault = UnlockedVault::init(
            &dir,
            b"test-master-password",
            Some("CTAP Test".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init vault");
        (dir, Arc::new(Mutex::new(Some(vault))))
    }

    fn make_cred_payload(
        rp_id: &str,
        user_name: &str,
        rk: bool,
        pin_auth: Option<(u8, Vec<u8>)>,
    ) -> Vec<u8> {
        let mut entries = vec![
            (Value::Integer(1.into()), Value::Bytes(vec![0xAA; 32])),
            (
                Value::Integer(2.into()),
                Value::Map(vec![(
                    Value::Text("id".to_owned()),
                    Value::Text(rp_id.to_owned()),
                )]),
            ),
            (
                Value::Integer(3.into()),
                Value::Map(vec![
                    (
                        Value::Text("id".to_owned()),
                        Value::Bytes(user_name.as_bytes().to_vec()),
                    ),
                    (
                        Value::Text("name".to_owned()),
                        Value::Text(user_name.to_owned()),
                    ),
                ]),
            ),
            (
                Value::Integer(4.into()),
                Value::Array(vec![Value::Map(vec![
                    (
                        Value::Text("type".to_owned()),
                        Value::Text("public-key".to_owned()),
                    ),
                    (Value::Text("alg".to_owned()), Value::Integer((-7).into())),
                ])]),
            ),
            (
                Value::Integer(7.into()),
                Value::Map(vec![(Value::Text("rk".to_owned()), Value::Bool(rk))]),
            ),
        ];
        if let Some((proto, param)) = pin_auth {
            entries.push((Value::Integer(8.into()), Value::Bytes(param)));
            entries.push((Value::Integer(9.into()), Value::Integer(proto.into())));
        }
        let mut req = vec![CtapCommand::MakeCredential as u8];
        req.extend_from_slice(&encode_canonical(&Value::Map(entries)).expect("encode"));
        req
    }

    fn get_assertion_payload(rp_id: &str, cdh: [u8; 32], allow: Option<Vec<Vec<u8>>>) -> Vec<u8> {
        let mut entries = vec![
            (Value::Integer(1.into()), Value::Text(rp_id.to_owned())),
            (Value::Integer(2.into()), Value::Bytes(cdh.to_vec())),
        ];
        if let Some(ids) = allow {
            let list = ids
                .into_iter()
                .map(|id| {
                    Value::Map(vec![
                        (Value::Text("id".to_owned()), Value::Bytes(id)),
                        (
                            Value::Text("type".to_owned()),
                            Value::Text("public-key".to_owned()),
                        ),
                    ])
                })
                .collect();
            entries.push((Value::Integer(3.into()), Value::Array(list)));
        }
        let mut req = vec![CtapCommand::GetAssertion as u8];
        req.extend_from_slice(&encode_canonical(&Value::Map(entries)).expect("encode"));
        req
    }

    #[test]
    fn make_credential_and_get_assertion_verify_es256_and_rp_isolation() {
        let (dir, vault) = temp_vault();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut auth = VaultAuthenticator::new(
            Arc::clone(&vault),
            FixedPrompt(ConsentDecision::Approved),
            cancel,
        );

        let mk_resp = auth.handle_cbor(&make_cred_payload("github.com", "octocat", true, None));
        assert_eq!(mk_resp[0], CtapStatus::Ok.as_u8());
        let mk_val = decode_cbor(&mk_resp[1..]).expect("decode mk");
        let mk_map = mk_val.as_map().expect("mk map");
        assert_eq!(
            map_get_int(mk_map, 1).and_then(Value::as_text),
            Some("packed")
        );
        let auth_data = map_get_int(mk_map, 2)
            .and_then(Value::as_bytes)
            .expect("authData");
        let att_stmt = map_get_int(mk_map, 3)
            .and_then(Value::as_map)
            .expect("attStmt");
        let att_sig = map_get_text(att_stmt, "sig")
            .and_then(Value::as_bytes)
            .expect("self-attestation sig");
        assert!(
            map_get_text(att_stmt, "x5c").is_none(),
            "self-attestation must never fabricate x5c certificates"
        );
        assert_eq!(&auth_data[0..32], &sha256(b"github.com"));
        assert_eq!(auth_data[32], FLAG_UP | FLAG_AT);
        assert_eq!(&auth_data[37..53], &PASS2KEY_AAGUID);

        let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let cred_id = &auth_data[55..55 + cred_len];
        let cose_pub = decode_cbor(&auth_data[55 + cred_len..]).expect("cose pub");
        let cose_map = cose_pub.as_map().expect("cose map");
        let pub_x: [u8; 32] = map_get_int(cose_map, -2)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let pub_y: [u8; 32] = map_get_int(cose_map, -3)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();

        // Verify the packed self-attestation signature over `authData || clientDataHash`.
        let mut att_msg = Vec::new();
        att_msg.extend_from_slice(auth_data);
        att_msg.extend_from_slice(&[0xAA; 32]);
        Es256KeyPair::verify_der(&pub_x, &pub_y, &att_msg, att_sig)
            .expect("packed self-attestation signature must verify");

        let cdh = [0x55u8; 32];
        let wrong_rp = auth.handle_cbor(&get_assertion_payload(
            "evil.com",
            cdh,
            Some(vec![cred_id.to_vec()]),
        ));
        assert_eq!(wrong_rp, vec![CtapStatus::NoCredentials.as_u8()]);

        let ga_resp = auth.handle_cbor(&get_assertion_payload("github.com", cdh, None));
        assert_eq!(ga_resp[0], CtapStatus::Ok.as_u8());
        let ga_val = decode_cbor(&ga_resp[1..]).expect("decode ga");
        let ga_map = ga_val.as_map().expect("ga map");
        let ga_auth_data = map_get_int(ga_map, 2)
            .and_then(Value::as_bytes)
            .expect("ga authData");
        let ga_sig = map_get_int(ga_map, 3)
            .and_then(Value::as_bytes)
            .expect("ga sig");
        assert_eq!(ga_auth_data[32], FLAG_UP);
        assert_eq!(
            u32::from_be_bytes(ga_auth_data[33..37].try_into().unwrap()),
            1
        );

        let mut signed_msg = Vec::new();
        signed_msg.extend_from_slice(ga_auth_data);
        signed_msg.extend_from_slice(&cdh);
        Es256KeyPair::verify_der(&pub_x, &pub_y, &signed_msg, ga_sig)
            .expect("ES256 signature must verify");

        drop(auth);
        *vault.lock().unwrap() = None;
        let reopened = UnlockedVault::open(&dir, b"test-master-password").expect("reopen vault");
        let creds = reopened.list_credentials();
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].rp_id, "github.com");
        assert_eq!(creds[0].sign_count, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn client_pin_req(entries: Vec<(Value, Value)>) -> Vec<u8> {
        let mut req = vec![CtapCommand::ClientPin as u8];
        req.extend_from_slice(&encode_canonical(&Value::Map(entries)).unwrap());
        req
    }

    #[test]
    fn client_pin_protocol_v2_sets_uv_flag_on_make_credential() {
        let (dir, vault) = temp_vault();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut auth = VaultAuthenticator::new(
            Arc::clone(&vault),
            FixedPrompt(ConsentDecision::Approved),
            cancel,
        );

        let ka_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(2.into())),
        ]));
        assert_eq!(ka_resp[0], CtapStatus::Ok.as_u8());
        let ka_val = decode_cbor(&ka_resp[1..]).unwrap();
        let auth_cose = map_get_int(ka_val.as_map().unwrap(), 1)
            .unwrap()
            .as_map()
            .unwrap();
        let ax: [u8; 32] = map_get_int(auth_cose, -2)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let ay: [u8; 32] = map_get_int(auth_cose, -3)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();

        let client_ka = PinKeyAgreement::generate();
        let shared = client_ka
            .derive_shared_secret(&ax, &ay, PinProtocol::V2)
            .unwrap();

        let mut padded_pin = [0u8; 64];
        padded_pin[..6].copy_from_slice(b"123456");
        let new_pin_enc = shared.encrypt(&padded_pin).unwrap();
        let pin_auth = shared.authenticate(&new_pin_enc);
        let set_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(3.into())),
            (
                Value::Integer(3.into()),
                client_ka.public_cose_value().unwrap(),
            ),
            (Value::Integer(4.into()), Value::Bytes(pin_auth)),
            (Value::Integer(5.into()), Value::Bytes(new_pin_enc)),
        ]));
        assert_eq!(set_resp, vec![CtapStatus::Ok.as_u8()]);

        assert_eq!(
            auth.handle_cbor(&make_cred_payload("google.com", "alice", true, None)),
            vec![CtapStatus::PinRequired.as_u8()]
        );

        let pin_hash = hash_pin_left16(b"123456");
        let pin_hash_enc = shared.encrypt(pin_hash.as_slice()).unwrap();
        let tok_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(9.into())),
            (
                Value::Integer(3.into()),
                client_ka.public_cose_value().unwrap(),
            ),
            (Value::Integer(6.into()), Value::Bytes(pin_hash_enc)),
            (Value::Integer(9.into()), Value::Integer(0x01.into())),
            (
                Value::Integer(10.into()),
                Value::Text("google.com".to_owned()),
            ),
        ]));
        assert_eq!(tok_resp[0], CtapStatus::Ok.as_u8());
        let tok_val = decode_cbor(&tok_resp[1..]).unwrap();
        let enc_token = map_get_int(tok_val.as_map().unwrap(), 2)
            .and_then(Value::as_bytes)
            .unwrap();
        let token = shared.decrypt(enc_token).unwrap();

        let param = authenticate_hmac(PinProtocol::V2, &token, &[0xAA; 32]);
        let mk_resp = auth.handle_cbor(&make_cred_payload(
            "google.com",
            "alice",
            true,
            Some((2, param)),
        ));
        assert_eq!(mk_resp[0], CtapStatus::Ok.as_u8());
        let mk_val = decode_cbor(&mk_resp[1..]).unwrap();
        let auth_data = map_get_int(mk_val.as_map().unwrap(), 2)
            .and_then(Value::as_bytes)
            .unwrap();
        assert_eq!(auth_data[32], FLAG_UP | FLAG_UV | FLAG_AT);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn denied_user_presence_returns_operation_denied_and_stores_nothing() {
        let (dir, vault) = temp_vault();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut auth = VaultAuthenticator::new(
            Arc::clone(&vault),
            FixedPrompt(ConsentDecision::Denied),
            cancel,
        );

        let resp = auth.handle_cbor(&make_cred_payload("webauthn.io", "bob", true, None));
        assert_eq!(resp, vec![CtapStatus::OperationDenied.as_u8()]);
        assert_eq!(
            vault.lock().unwrap().as_ref().unwrap().credential_count(),
            0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ed25519_and_hmac_secret_roundtrip() {
        let (dir, vault) = temp_vault();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut auth = VaultAuthenticator::new(
            Arc::clone(&vault),
            FixedPrompt(ConsentDecision::Approved),
            cancel,
        );

        // Request Ed25519 (-8) + hmac-secret extension.
        let mk_entries = vec![
            (Value::Integer(1.into()), Value::Bytes(vec![0xBB; 32])),
            (
                Value::Integer(2.into()),
                Value::Map(vec![(
                    Value::Text("id".to_owned()),
                    Value::Text("ssh:host".to_owned()),
                )]),
            ),
            (
                Value::Integer(3.into()),
                Value::Map(vec![
                    (Value::Text("id".to_owned()), Value::Bytes(b"dev".to_vec())),
                    (
                        Value::Text("name".to_owned()),
                        Value::Text("dev@host".to_owned()),
                    ),
                ]),
            ),
            (
                Value::Integer(4.into()),
                Value::Array(vec![Value::Map(vec![
                    (
                        Value::Text("type".to_owned()),
                        Value::Text("public-key".to_owned()),
                    ),
                    (Value::Text("alg".to_owned()), Value::Integer((-8).into())),
                ])]),
            ),
            (
                Value::Integer(6.into()),
                Value::Map(vec![(
                    Value::Text("hmac-secret".to_owned()),
                    Value::Bool(true),
                )]),
            ),
            (
                Value::Integer(7.into()),
                Value::Map(vec![(Value::Text("rk".to_owned()), Value::Bool(true))]),
            ),
        ];
        let mut mk_req = vec![CtapCommand::MakeCredential as u8];
        mk_req.extend_from_slice(&encode_canonical(&Value::Map(mk_entries)).unwrap());
        let mk_resp = auth.handle_cbor(&mk_req);
        assert_eq!(mk_resp[0], CtapStatus::Ok.as_u8());

        let mk_val = decode_cbor(&mk_resp[1..]).unwrap();
        let mk_map = mk_val.as_map().unwrap();
        let auth_data = map_get_int(mk_map, 2).and_then(Value::as_bytes).unwrap();
        assert_eq!(auth_data[32], FLAG_UP | FLAG_AT | FLAG_ED);
        let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
        let mut cursor = std::io::Cursor::new(&auth_data[55 + cred_len..]);
        let cose_val: Value = ciborium::from_reader(&mut cursor).unwrap();
        let ext_val: Value = ciborium::from_reader(&mut cursor).unwrap();
        assert_eq!(
            map_get_text(ext_val.as_map().unwrap(), "hmac-secret").and_then(Value::as_bool),
            Some(true)
        );
        let pub_key: [u8; 32] = map_get_int(cose_val.as_map().unwrap(), -2)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let att_stmt = map_get_int(mk_map, 3).and_then(Value::as_map).unwrap();
        assert_eq!(
            map_get_text(att_stmt, "alg")
                .and_then(Value::as_integer)
                .map(i128::from),
            Some(-8)
        );
        let att_sig = map_get_text(att_stmt, "sig")
            .and_then(Value::as_bytes)
            .unwrap();
        let mut att_msg = auth_data.clone();
        att_msg.extend_from_slice(&[0xBB; 32]);
        Ed25519KeyPair::verify(&pub_key, &att_msg, att_sig).expect("ed25519 self-attestation");

        // Perform GetAssertion with hmac-secret (2 salts via Protocol 2 ECDH).
        let ka_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(2.into())),
        ]));
        let ka_val = decode_cbor(&ka_resp[1..]).unwrap();
        let auth_cose = map_get_int(ka_val.as_map().unwrap(), 1)
            .unwrap()
            .as_map()
            .unwrap();
        let ax: [u8; 32] = map_get_int(auth_cose, -2)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let ay: [u8; 32] = map_get_int(auth_cose, -3)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();

        let client_ka = PinKeyAgreement::generate();
        let shared = client_ka
            .derive_shared_secret(&ax, &ay, PinProtocol::V2)
            .unwrap();
        let mut salts = [0u8; 64];
        salts[..32].fill(0x11);
        salts[32..].fill(0x22);
        let salt_enc = shared.encrypt(&salts).unwrap();
        let salt_auth = shared.authenticate(&salt_enc);

        let cdh = [0x33u8; 32];
        let ga_entries = vec![
            (Value::Integer(1.into()), Value::Text("ssh:host".to_owned())),
            (Value::Integer(2.into()), Value::Bytes(cdh.to_vec())),
            (
                Value::Integer(4.into()),
                Value::Map(vec![(
                    Value::Text("hmac-secret".to_owned()),
                    Value::Map(vec![
                        (
                            Value::Integer(1.into()),
                            client_ka.public_cose_value().unwrap(),
                        ),
                        (Value::Integer(2.into()), Value::Bytes(salt_enc)),
                        (Value::Integer(3.into()), Value::Bytes(salt_auth)),
                        (Value::Integer(4.into()), Value::Integer(2.into())),
                    ]),
                )]),
            ),
        ];
        let mut ga_req = vec![CtapCommand::GetAssertion as u8];
        ga_req.extend_from_slice(&encode_canonical(&Value::Map(ga_entries)).unwrap());
        let ga_resp = auth.handle_cbor(&ga_req);
        assert_eq!(ga_resp[0], CtapStatus::Ok.as_u8());

        let ga_val = decode_cbor(&ga_resp[1..]).unwrap();
        let ga_map = ga_val.as_map().unwrap();
        let ga_ad = map_get_int(ga_map, 2).and_then(Value::as_bytes).unwrap();
        let ga_sig = map_get_int(ga_map, 3).and_then(Value::as_bytes).unwrap();
        assert_eq!(ga_ad[32], FLAG_UP | FLAG_ED);

        let mut signed = ga_ad.clone();
        signed.extend_from_slice(&cdh);
        Ed25519KeyPair::verify(&pub_key, &signed, ga_sig).expect("ed25519 assertion sig");

        let ga_ext = decode_cbor(&ga_ad[37..]).unwrap();
        let enc_out = map_get_text(ga_ext.as_map().unwrap(), "hmac-secret")
            .and_then(Value::as_bytes)
            .unwrap();
        let plain_out = shared.decrypt(enc_out).unwrap();
        assert_eq!(plain_out.len(), 64);
        assert_ne!(&plain_out[..32], &plain_out[32..64]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn credential_management_and_authenticator_reset() {
        let (dir, vault) = temp_vault();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut auth = VaultAuthenticator::new(
            Arc::clone(&vault),
            FixedPrompt(ConsentDecision::Approved),
            cancel,
        );

        // Configure PIN and obtain a CM-scoped pinUvAuthToken.
        vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .set_pin(b"5678")
            .unwrap();
        let ka_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(2.into())),
        ]));
        let ka_val = decode_cbor(&ka_resp[1..]).unwrap();
        let auth_cose = map_get_int(ka_val.as_map().unwrap(), 1)
            .unwrap()
            .as_map()
            .unwrap();
        let ax: [u8; 32] = map_get_int(auth_cose, -2)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let ay: [u8; 32] = map_get_int(auth_cose, -3)
            .and_then(Value::as_bytes)
            .unwrap()
            .as_slice()
            .try_into()
            .unwrap();
        let client_ka = PinKeyAgreement::generate();
        let shared = client_ka
            .derive_shared_secret(&ax, &ay, PinProtocol::V2)
            .unwrap();
        let pin_hash = hash_pin_left16(b"5678");
        let tok_resp = auth.handle_cbor(&client_pin_req(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(2.into()), Value::Integer(9.into())),
            (
                Value::Integer(3.into()),
                client_ka.public_cose_value().unwrap(),
            ),
            (
                Value::Integer(6.into()),
                Value::Bytes(shared.encrypt(pin_hash.as_slice()).unwrap()),
            ),
            (Value::Integer(9.into()), Value::Integer(0x07.into())), // MC|GA|CM
        ]));
        let tok_val = decode_cbor(&tok_resp[1..]).unwrap();
        let token = shared
            .decrypt(
                map_get_int(tok_val.as_map().unwrap(), 2)
                    .and_then(Value::as_bytes)
                    .unwrap(),
            )
            .unwrap();

        // Register two discoverable passkeys on two RPs.
        let mc_param = authenticate_hmac(PinProtocol::V2, &token, &[0xAA; 32]);
        assert_eq!(
            auth.handle_cbor(&make_cred_payload(
                "alpha.test",
                "u1@alpha.test",
                true,
                Some((2, mc_param.clone())),
            ))[0],
            CtapStatus::Ok.as_u8()
        );
        assert_eq!(
            auth.handle_cbor(&make_cred_payload(
                "beta.test",
                "u2@beta.test",
                true,
                Some((2, mc_param)),
            ))[0],
            CtapStatus::Ok.as_u8()
        );

        let cm_call = |subcmd: u8, sp: Option<Value>, with_auth: bool| -> Vec<u8> {
            let mut entries = vec![(Value::Integer(1.into()), Value::Integer(subcmd.into()))];
            let mut auth_msg = vec![subcmd];
            if let Some(ref p) = sp {
                auth_msg.extend_from_slice(&encode_canonical(p).unwrap());
                entries.push((Value::Integer(2.into()), p.clone()));
            }
            if with_auth {
                entries.push((Value::Integer(3.into()), Value::Integer(2.into())));
                entries.push((
                    Value::Integer(4.into()),
                    Value::Bytes(authenticate_hmac(PinProtocol::V2, &token, &auth_msg)),
                ));
            }
            let mut req = vec![CtapCommand::CredentialManagement as u8];
            req.extend_from_slice(&encode_canonical(&Value::Map(entries)).unwrap());
            req
        };

        // 0x01 getCredsMetadata -> 2 existing
        let meta_resp = auth.handle_cbor(&cm_call(0x01, None, true));
        assert_eq!(meta_resp[0], CtapStatus::Ok.as_u8());
        let meta_val = decode_cbor(&meta_resp[1..]).unwrap();
        assert_eq!(
            map_get_int(meta_val.as_map().unwrap(), 1)
                .and_then(Value::as_integer)
                .map(i128::from),
            Some(2)
        );

        // 0x02 / 0x03 enumerateRPsBegin + Next
        let rp1 = auth.handle_cbor(&cm_call(0x02, None, true));
        assert_eq!(rp1[0], CtapStatus::Ok.as_u8());
        let rp1_val = decode_cbor(&rp1[1..]).unwrap();
        assert_eq!(
            map_get_int(rp1_val.as_map().unwrap(), 5)
                .and_then(Value::as_integer)
                .map(i128::from),
            Some(2)
        );
        let rp1_hash = map_get_int(rp1_val.as_map().unwrap(), 4)
            .and_then(Value::as_bytes)
            .unwrap()
            .clone();
        let rp2 = auth.handle_cbor(&cm_call(0x03, None, false));
        assert_eq!(rp2[0], CtapStatus::Ok.as_u8());

        // 0x04 enumerateCredentialsBegin
        let creds_resp = auth.handle_cbor(&cm_call(
            0x04,
            Some(Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Bytes(rp1_hash),
            )])),
            true,
        ));
        assert_eq!(creds_resp[0], CtapStatus::Ok.as_u8());
        let cred_val = decode_cbor(&creds_resp[1..]).unwrap();
        let cred_desc = map_get_int(cred_val.as_map().unwrap(), 7).unwrap().clone();

        // 0x06 deleteCredential
        let del_resp = auth.handle_cbor(&cm_call(
            0x06,
            Some(Value::Map(vec![(Value::Integer(2.into()), cred_desc)])),
            true,
        ));
        assert_eq!(del_resp, vec![CtapStatus::Ok.as_u8()]);
        assert_eq!(
            vault.lock().unwrap().as_ref().unwrap().credential_count(),
            1
        );

        // 0x07 authenticatorReset wipes remaining credential and PIN.
        let reset_resp = auth.handle_cbor(&[CtapCommand::Reset as u8]);
        assert_eq!(reset_resp, vec![CtapStatus::Ok.as_u8()]);
        {
            let guard = vault.lock().unwrap();
            let v = guard.as_ref().unwrap();
            assert_eq!(v.credential_count(), 0);
            assert!(!v.has_pin());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
