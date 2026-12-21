//! CTAP2 `authenticatorGetInfo` (`0x04`) response representation and encoding.

use ciborium::Value;
use pass2key_core::{DEFAULT_MAX_MSG_SIZE, PASS2KEY_AAGUID};

use crate::cbor::{CborError, encode_canonical};

/// Truthful capability options reported by `authenticatorGetInfo` (key `0x04`).
///
/// Per CTAP2 Section 5.4, omitting `client_pin` or `uv` indicates the option is
/// **not supported** (whereas `Some(false)` means supported but not yet set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorOptions {
    /// `plat`: `true` for platform authenticator, `false` for roaming/cross-platform.
    pub plat: Option<bool>,
    /// `rk`: `true` if capable of storing discoverable (resident) credentials.
    pub rk: Option<bool>,
    /// `clientPin`: `Some(true)` set, `Some(false)` supported/unset, `None` unsupported.
    pub client_pin: Option<bool>,
    /// `up`: `true` if capable of testing user presence.
    pub up: Option<bool>,
    /// `uv`: `Some(true)` configured, `Some(false)` capable/unset, `None` unsupported.
    pub uv: Option<bool>,
    /// `pinUvAuthToken`: `Some(true)` when CTAP 2.1 permission-scoped tokens (`0x09`) are supported.
    pub pin_uv_auth_token: Option<bool>,
    /// `credMgmt`: `Some(true)` when CTAP 2.1 `authenticatorCredentialManagement` (`0x0A`) is supported.
    pub cred_mgmt: Option<bool>,
}

impl AuthenticatorOptions {
    /// Truthful Phase 1 options: roaming authenticator, no discoverable
    /// credentials yet, no clientPin/UV yet.
    #[must_use]
    pub const fn phase1() -> Self {
        Self {
            plat: Some(false),
            rk: Some(false),
            client_pin: None,
            up: Some(true),
            uv: None,
            pin_uv_auth_token: None,
            cred_mgmt: None,
        }
    }

    /// Truthful Phase 2 options: roaming authenticator, discoverable &
    /// non-discoverable credentials supported, explicit user presence (`up`),
    /// no clientPin/UV until Phase 3.
    #[must_use]
    pub const fn phase2() -> Self {
        Self {
            plat: Some(false),
            rk: Some(true),
            client_pin: None,
            up: Some(true),
            uv: None,
            pin_uv_auth_token: None,
            cred_mgmt: None,
        }
    }

    /// Truthful CTAP 2.1 options: roaming authenticator, discoverable credentials,
    /// `clientPin` dynamically reflecting whether a PIN is set in the vault,
    /// permission-scoped `pinUvAuthToken` (`0x09`), `credMgmt` (`0x0A`), and explicit UP.
    #[must_use]
    pub const fn with_client_pin(pin_set: bool) -> Self {
        Self {
            plat: Some(false),
            rk: Some(true),
            client_pin: Some(pin_set),
            up: Some(true),
            uv: None,
            pin_uv_auth_token: Some(true),
            cred_mgmt: Some(true),
        }
    }

    fn to_cbor_entries(&self) -> Vec<(Value, Value)> {
        let mut entries = Vec::new();
        if let Some(plat) = self.plat {
            entries.push((Value::Text("plat".to_owned()), Value::Bool(plat)));
        }
        if let Some(rk) = self.rk {
            entries.push((Value::Text("rk".to_owned()), Value::Bool(rk)));
        }
        if let Some(client_pin) = self.client_pin {
            entries.push((Value::Text("clientPin".to_owned()), Value::Bool(client_pin)));
        }
        if let Some(up) = self.up {
            entries.push((Value::Text("up".to_owned()), Value::Bool(up)));
        }
        if let Some(uv) = self.uv {
            entries.push((Value::Text("uv".to_owned()), Value::Bool(uv)));
        }
        if let Some(tok) = self.pin_uv_auth_token {
            entries.push((Value::Text("pinUvAuthToken".to_owned()), Value::Bool(tok)));
        }
        if let Some(cm) = self.cred_mgmt {
            entries.push((Value::Text("credMgmt".to_owned()), Value::Bool(cm)));
        }
        entries
    }
}

/// CTAP2 `authenticatorGetInfo` response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorInfo {
    /// Key `0x01`: Supported protocol versions (e.g. `["FIDO_2_0", "FIDO_2_1"]`).
    pub versions: Vec<String>,
    /// Key `0x02`: Supported extensions (omitted when empty).
    pub extensions: Vec<String>,
    /// Key `0x03`: 16-byte Authenticator Attestation GUID.
    pub aaguid: [u8; 16],
    /// Key `0x04`: Supported options map (omitted when all fields are `None`).
    pub options: AuthenticatorOptions,
    /// Key `0x05`: Maximum supported CTAP2 message size in bytes.
    pub max_msg_size: Option<u32>,
    /// Key `0x06`: Supported PIN/UV auth protocol versions (omitted when empty).
    pub pin_uv_auth_protocols: Vec<u8>,
    /// Key `0x07`: Maximum credentials in `allowList`/`excludeList` per request.
    pub max_credential_count_in_list: Option<u32>,
    /// Key `0x08`: Maximum credential ID length in bytes.
    pub max_credential_id_length: Option<u32>,
    /// Key `0x09`: Supported WebAuthn transports (e.g. `["usb"]`).
    pub transports: Vec<String>,
    /// Key `0x0A`: Supported COSE algorithms (e.g. `[-7]` for ES256).
    pub algorithms: Vec<i32>,
    /// Key `0x0D`: Minimum PIN length in Unicode code points.
    pub min_pin_length: Option<u32>,
}

impl AuthenticatorInfo {
    /// Build a truthful Phase 1 `AuthenticatorInfo`.
    #[must_use]
    pub fn phase1() -> Self {
        Self {
            versions: vec!["FIDO_2_0".to_owned()],
            extensions: Vec::new(),
            aaguid: PASS2KEY_AAGUID,
            options: AuthenticatorOptions::phase1(),
            max_msg_size: Some(DEFAULT_MAX_MSG_SIZE),
            pin_uv_auth_protocols: Vec::new(),
            max_credential_count_in_list: None,
            max_credential_id_length: None,
            transports: Vec::new(),
            algorithms: Vec::new(),
            min_pin_length: None,
        }
    }

    /// Build a truthful Phase 2 `AuthenticatorInfo` (supports `MakeCredential`,
    /// `GetAssertion`, `GetNextAssertion`, discoverable credentials, and UP).
    #[must_use]
    pub fn phase2() -> Self {
        Self {
            versions: vec!["FIDO_2_0".to_owned()],
            extensions: Vec::new(),
            aaguid: PASS2KEY_AAGUID,
            options: AuthenticatorOptions::phase2(),
            max_msg_size: Some(DEFAULT_MAX_MSG_SIZE),
            pin_uv_auth_protocols: Vec::new(),
            max_credential_count_in_list: None,
            max_credential_id_length: None,
            transports: Vec::new(),
            algorithms: Vec::new(),
            min_pin_length: None,
        }
    }

    /// Build a truthful CTAP 2.1 `AuthenticatorInfo` supporting `authenticatorClientPIN`
    /// (PIN/UV Auth Protocols 2 and 1), `pinUvAuthToken`, `credMgmt`, `credProtect`,
    /// `hmac-secret`, and ES256 (`-7`) + Ed25519 (`-8`).
    #[must_use]
    pub fn with_client_pin(pin_set: bool) -> Self {
        Self {
            versions: vec!["FIDO_2_0".to_owned(), "FIDO_2_1".to_owned()],
            extensions: vec!["credProtect".to_owned(), "hmac-secret".to_owned()],
            aaguid: PASS2KEY_AAGUID,
            options: AuthenticatorOptions::with_client_pin(pin_set),
            max_msg_size: Some(DEFAULT_MAX_MSG_SIZE),
            pin_uv_auth_protocols: vec![2, 1],
            max_credential_count_in_list: Some(8),
            max_credential_id_length: Some(128),
            transports: vec!["usb".to_owned()],
            algorithms: vec![-7, -8],
            min_pin_length: Some(4),
        }
    }

    /// Convert to a `ciborium::Value` map with CTAP2 integer parameter keys.
    #[must_use]
    pub fn to_cbor_value(&self) -> Value {
        let mut map = Vec::new();

        // 0x01: versions (required)
        let versions = self
            .versions
            .iter()
            .cloned()
            .map(Value::Text)
            .collect::<Vec<_>>();
        map.push((Value::Integer(0x01.into()), Value::Array(versions)));

        // 0x02: extensions (optional)
        if !self.extensions.is_empty() {
            let exts = self
                .extensions
                .iter()
                .cloned()
                .map(Value::Text)
                .collect::<Vec<_>>();
            map.push((Value::Integer(0x02.into()), Value::Array(exts)));
        }

        // 0x03: aaguid (required)
        map.push((
            Value::Integer(0x03.into()),
            Value::Bytes(self.aaguid.to_vec()),
        ));

        // 0x04: options (optional)
        let option_entries = self.options.to_cbor_entries();
        if !option_entries.is_empty() {
            map.push((Value::Integer(0x04.into()), Value::Map(option_entries)));
        }

        // 0x05: maxMsgSize (optional)
        if let Some(max_msg_size) = self.max_msg_size {
            map.push((
                Value::Integer(0x05.into()),
                Value::Integer(max_msg_size.into()),
            ));
        }

        // 0x06: pinUvAuthProtocols (optional)
        if !self.pin_uv_auth_protocols.is_empty() {
            let protos = self
                .pin_uv_auth_protocols
                .iter()
                .map(|&p| Value::Integer(p.into()))
                .collect::<Vec<_>>();
            map.push((Value::Integer(0x06.into()), Value::Array(protos)));
        }

        // 0x07: maxCredentialCountInList
        if let Some(n) = self.max_credential_count_in_list {
            map.push((Value::Integer(0x07.into()), Value::Integer(n.into())));
        }

        // 0x08: maxCredentialIdLength
        if let Some(n) = self.max_credential_id_length {
            map.push((Value::Integer(0x08.into()), Value::Integer(n.into())));
        }

        // 0x09: transports
        if !self.transports.is_empty() {
            let t = self
                .transports
                .iter()
                .cloned()
                .map(Value::Text)
                .collect::<Vec<_>>();
            map.push((Value::Integer(0x09.into()), Value::Array(t)));
        }

        // 0x0A: algorithms
        if !self.algorithms.is_empty() {
            let algs = self
                .algorithms
                .iter()
                .map(|&alg| {
                    Value::Map(vec![
                        (Value::Text("alg".to_owned()), Value::Integer(alg.into())),
                        (
                            Value::Text("type".to_owned()),
                            Value::Text("public-key".to_owned()),
                        ),
                    ])
                })
                .collect::<Vec<_>>();
            map.push((Value::Integer(0x0A.into()), Value::Array(algs)));
        }

        // 0x0D: minPINLength
        if let Some(n) = self.min_pin_length {
            map.push((Value::Integer(0x0D.into()), Value::Integer(n.into())));
        }

        Value::Map(map)
    }

    /// Encode this `AuthenticatorInfo` response into strict CTAP2 canonical CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, CborError> {
        encode_canonical(&self.to_cbor_value())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::decode_cbor;

    #[test]
    fn phase1_get_info_encodes_truthful_canonical_cbor() {
        let info = AuthenticatorInfo::phase1();
        let encoded = info.encode().expect("encode getInfo");
        let decoded = decode_cbor(&encoded).expect("decode getInfo");

        let Value::Map(entries) = decoded else {
            panic!("expected top-level CBOR map");
        };

        let keys: Vec<i128> = entries
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().expect("int key")))
            .collect();
        assert_eq!(keys, vec![1, 3, 4, 5]);

        let versions = entries[0].1.as_array().expect("versions array");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].as_text(), Some("FIDO_2_0"));

        assert_eq!(
            entries[1].1.as_bytes().map(Vec::as_slice),
            Some(PASS2KEY_AAGUID.as_slice())
        );

        let opts = entries[2].1.as_map().expect("options map");
        let opt_keys: Vec<(&str, bool)> = opts
            .iter()
            .map(|(k, v)| (k.as_text().expect("opt key"), v.as_bool().expect("opt val")))
            .collect();
        assert_eq!(opt_keys, vec![("rk", false), ("up", true), ("plat", false)]);

        assert_eq!(
            i128::from(entries[3].1.as_integer().expect("maxMsgSize")),
            i128::from(DEFAULT_MAX_MSG_SIZE)
        );
    }

    #[test]
    fn ctap21_get_info_advertises_fido21_cred_protect_and_pin_uv_token() {
        let info = AuthenticatorInfo::with_client_pin(true);
        let encoded = info.encode().expect("encode ctap21 getInfo");
        let decoded = decode_cbor(&encoded).expect("decode ctap21 getInfo");
        let Value::Map(entries) = decoded else {
            panic!("expected top-level CBOR map");
        };
        let keys: Vec<i128> = entries
            .iter()
            .map(|(k, _)| i128::from(k.as_integer().expect("int key")))
            .collect();
        assert_eq!(keys, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13]);
        assert!(info.versions.iter().any(|v| v == "FIDO_2_1"));
        assert!(info.extensions.iter().any(|e| e == "credProtect"));
        assert!(info.extensions.iter().any(|e| e == "hmac-secret"));
        assert_eq!(info.algorithms, vec![-7, -8]);
        assert_eq!(info.options.pin_uv_auth_token, Some(true));
        assert_eq!(info.options.cred_mgmt, Some(true));
        assert_eq!(info.options.client_pin, Some(true));
    }

    #[test]
    fn phase2_get_info_advertises_rk_true_and_omits_client_pin() {
        let info = AuthenticatorInfo::phase2();
        let encoded = info.encode().expect("encode phase2 getInfo");
        let decoded = decode_cbor(&encoded).expect("decode");
        let map = decoded.as_map().expect("map");
        let opts = map[2].1.as_map().expect("options");
        let opt_keys: Vec<(&str, bool)> = opts
            .iter()
            .map(|(k, v)| (k.as_text().unwrap(), v.as_bool().unwrap()))
            .collect();
        assert_eq!(opt_keys, vec![("rk", true), ("up", true), ("plat", false)]);
    }
}
