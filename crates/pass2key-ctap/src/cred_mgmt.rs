//! CTAP 2.1 `authenticatorCredentialManagement` (`0x0A`) implementation
//! (FIDO CTAP 2.1 Section 6.8).

use std::collections::{BTreeMap, VecDeque};

use ciborium::Value;
use pass2key_crypto::{Ed25519KeyPair, Es256KeyPair};
use pass2key_vault::{CredentialAlgorithm, StoredCredential, UnlockedVault};

use crate::CtapStatus;
use crate::cbor::{decode_cbor, encode_canonical};
use crate::vault_authenticator::{
    UserPresencePrompt, VaultAuthenticator, map_get_int, map_get_text, ok_with_cbor,
};

/// Maximum discoverable credentials reported in `getCredsMetadata`.
const MAX_RESIDENT_CREDENTIALS: u64 = 1024;

/// Permission bitmask for `authenticatorCredentialManagement` (`CM`, CTAP 2.1 §6.5.5.7).
const PERM_CM: u8 = 0x04;

/// Stateful cursor held across `enumerateRPsBegin`/`Next` and `enumerateCredentialsBegin`/`Next`.
#[derive(Debug, Default)]
pub(crate) struct CredMgmtState {
    remaining_rps: VecDeque<RpSummary>,
    remaining_creds: VecDeque<StoredCredential>,
}

#[derive(Debug, Clone)]
struct RpSummary {
    id: String,
    name: Option<String>,
    id_hash: [u8; 32],
}

impl CredMgmtState {
    pub(crate) fn clear(&mut self) {
        self.remaining_rps.clear();
        self.remaining_creds.clear();
    }
}

impl<P: UserPresencePrompt> VaultAuthenticator<P> {
    pub(crate) fn handle_credential_management(&mut self, params: &[u8]) -> Vec<u8> {
        let Ok(val) = decode_cbor(params) else {
            return vec![CtapStatus::InvalidCbor.as_u8()];
        };
        let Some(map) = val.as_map() else {
            return vec![CtapStatus::CborUnexpectedType.as_u8()];
        };

        let Some(subcmd) = map_get_int(map, 1)
            .and_then(Value::as_integer)
            .and_then(|i| u8::try_from(i128::from(i)).ok())
        else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };

        let sub_params = map_get_int(map, 2);
        let proto = map_get_int(map, 3)
            .and_then(Value::as_integer)
            .and_then(|i| u8::try_from(i128::from(i)).ok());
        let pin_uv_auth_param = map_get_int(map, 4)
            .and_then(Value::as_bytes)
            .map(Vec::as_slice);

        match subcmd {
            0x01 => self.cm_get_creds_metadata(proto, pin_uv_auth_param),
            0x02 => self.cm_enumerate_rps_begin(proto, pin_uv_auth_param),
            0x03 => self.cm_enumerate_rps_next(),
            0x04 => self.cm_enumerate_creds_begin(sub_params, proto, pin_uv_auth_param),
            0x05 => self.cm_enumerate_creds_next(),
            0x06 => self.cm_delete_credential(sub_params, proto, pin_uv_auth_param),
            0x07 => self.cm_update_user_info(sub_params, proto, pin_uv_auth_param),
            _ => vec![CtapStatus::InvalidParameter.as_u8()],
        }
    }

    fn verify_cm_auth(
        &self,
        subcmd: u8,
        sub_params: Option<&Value>,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Result<(), CtapStatus> {
        let param = pin_uv_auth_param.ok_or(CtapStatus::PinRequired)?;
        let mut msg = vec![subcmd];
        if let Some(sp) = sub_params {
            let encoded = encode_canonical(sp).map_err(|_| CtapStatus::InvalidCbor)?;
            msg.extend_from_slice(&encoded);
        }
        let verified = self.verify_pin_uv_message(Some(param), proto, &msg, PERM_CM, None)?;
        if !verified {
            return Err(CtapStatus::PinRequired);
        }
        Ok(())
    }

    fn cm_get_creds_metadata(
        &self,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Vec<u8> {
        if let Err(st) = self.verify_cm_auth(0x01, None, proto, pin_uv_auth_param) {
            return vec![st.as_u8()];
        }
        let count = {
            let Ok(guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_ref() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            u64::try_from(vault.discoverable_credentials().len()).unwrap_or(0)
        };
        let remaining = MAX_RESIDENT_CREDENTIALS.saturating_sub(count);
        let resp = Value::Map(vec![
            (Value::Integer(0x01.into()), Value::Integer(count.into())),
            (
                Value::Integer(0x02.into()),
                Value::Integer(remaining.into()),
            ),
        ]);
        encode_canonical(&resp)
            .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
    }

    fn cm_enumerate_rps_begin(
        &mut self,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Vec<u8> {
        if let Err(st) = self.verify_cm_auth(0x02, None, proto, pin_uv_auth_param) {
            return vec![st.as_u8()];
        }
        self.cred_mgmt.remaining_rps.clear();

        let creds = {
            let Ok(guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_ref() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            vault.discoverable_credentials()
        };

        let mut by_rp: BTreeMap<String, RpSummary> = BTreeMap::new();
        for c in &creds {
            by_rp.entry(c.rp_id.clone()).or_insert_with(|| RpSummary {
                id: c.rp_id.clone(),
                name: c.rp_name.clone(),
                id_hash: c.rp_id_hash,
            });
        }
        if by_rp.is_empty() {
            return vec![CtapStatus::NoCredentials.as_u8()];
        }

        let mut queue: VecDeque<RpSummary> = by_rp.into_values().collect();
        let total = u64::try_from(queue.len()).unwrap_or(0);
        let Some(first) = queue.pop_front() else {
            return vec![CtapStatus::NoCredentials.as_u8()];
        };
        self.cred_mgmt.remaining_rps = queue;
        encode_rp_response(&first, Some(total))
    }

    fn cm_enumerate_rps_next(&mut self) -> Vec<u8> {
        let Some(next) = self.cred_mgmt.remaining_rps.pop_front() else {
            return vec![CtapStatus::NoCredentials.as_u8()];
        };
        encode_rp_response(&next, None)
    }

    fn cm_enumerate_creds_begin(
        &mut self,
        sub_params: Option<&Value>,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Vec<u8> {
        let Some(sp) = sub_params else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        if let Err(st) = self.verify_cm_auth(0x04, Some(sp), proto, pin_uv_auth_param) {
            return vec![st.as_u8()];
        }
        let Some(sp_map) = sp.as_map() else {
            return vec![CtapStatus::CborUnexpectedType.as_u8()];
        };
        let Some(rp_hash_bytes) = map_get_int(sp_map, 1).and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Ok(rp_id_hash): Result<[u8; 32], _> = rp_hash_bytes.as_slice().try_into() else {
            return vec![CtapStatus::InvalidLength.as_u8()];
        };

        self.cred_mgmt.remaining_creds.clear();
        let matches = {
            let Ok(guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_ref() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            vault.find_credentials(&rp_id_hash, None)
        };
        if matches.is_empty() {
            return vec![CtapStatus::NoCredentials.as_u8()];
        }

        let mut queue = VecDeque::from(matches);
        let total = u64::try_from(queue.len()).unwrap_or(0);
        let Some(first) = queue.pop_front() else {
            return vec![CtapStatus::NoCredentials.as_u8()];
        };
        self.cred_mgmt.remaining_creds = queue;
        encode_credential_response(&first, Some(total))
    }

    fn cm_enumerate_creds_next(&mut self) -> Vec<u8> {
        let Some(next) = self.cred_mgmt.remaining_creds.pop_front() else {
            return vec![CtapStatus::NoCredentials.as_u8()];
        };
        encode_credential_response(&next, None)
    }

    fn cm_delete_credential(
        &mut self,
        sub_params: Option<&Value>,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Vec<u8> {
        let Some(sp) = sub_params else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        if let Err(st) = self.verify_cm_auth(0x06, Some(sp), proto, pin_uv_auth_param) {
            return vec![st.as_u8()];
        }
        let Some(sp_map) = sp.as_map() else {
            return vec![CtapStatus::CborUnexpectedType.as_u8()];
        };
        let Some(cred_desc) = map_get_int(sp_map, 2).and_then(Value::as_map) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(cred_id) = map_get_text(cred_desc, "id").and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };

        let removed = {
            let Ok(mut guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_mut() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            match vault.remove_credential_by_id(cred_id) {
                Ok(r) => r,
                Err(_) => return vec![CtapStatus::Other.as_u8()],
            }
        };
        if removed {
            self.cred_mgmt.clear();
            vec![CtapStatus::Ok.as_u8()]
        } else {
            vec![CtapStatus::NoCredentials.as_u8()]
        }
    }

    fn cm_update_user_info(
        &mut self,
        sub_params: Option<&Value>,
        proto: Option<u8>,
        pin_uv_auth_param: Option<&[u8]>,
    ) -> Vec<u8> {
        let Some(sp) = sub_params else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        if let Err(st) = self.verify_cm_auth(0x07, Some(sp), proto, pin_uv_auth_param) {
            return vec![st.as_u8()];
        }
        let Some(sp_map) = sp.as_map() else {
            return vec![CtapStatus::CborUnexpectedType.as_u8()];
        };
        let Some(cred_desc) = map_get_int(sp_map, 2).and_then(Value::as_map) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(cred_id) = map_get_text(cred_desc, "id").and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(user_map) = map_get_int(sp_map, 3).and_then(Value::as_map) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let Some(user_id) = map_get_text(user_map, "id").and_then(Value::as_bytes) else {
            return vec![CtapStatus::MissingParameter.as_u8()];
        };
        let user_name = map_get_text(user_map, "name")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned);
        let user_display_name = map_get_text(user_map, "displayName")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned);

        let updated = {
            let Ok(mut guard) = self.vault.lock() else {
                return vec![CtapStatus::Other.as_u8()];
            };
            let Some(vault) = guard.as_mut() else {
                return vec![CtapStatus::NotAllowed.as_u8()];
            };
            match UnlockedVault::update_credential_user(
                vault,
                cred_id,
                user_id,
                user_name,
                user_display_name,
            ) {
                Ok(u) => u,
                Err(_) => return vec![CtapStatus::Other.as_u8()],
            }
        };
        if updated {
            vec![CtapStatus::Ok.as_u8()]
        } else {
            vec![CtapStatus::NoCredentials.as_u8()]
        }
    }
}

fn encode_rp_response(rp: &RpSummary, total_rps: Option<u64>) -> Vec<u8> {
    let mut rp_map = vec![(Value::Text("id".to_owned()), Value::Text(rp.id.clone()))];
    if let Some(ref name) = rp.name {
        rp_map.push((Value::Text("name".to_owned()), Value::Text(name.clone())));
    }
    let mut entries = vec![
        (Value::Integer(0x03.into()), Value::Map(rp_map)),
        (
            Value::Integer(0x04.into()),
            Value::Bytes(rp.id_hash.to_vec()),
        ),
    ];
    if let Some(total) = total_rps {
        entries.push((Value::Integer(0x05.into()), Value::Integer(total.into())));
    }
    encode_canonical(&Value::Map(entries))
        .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
}

fn encode_credential_response(cred: &StoredCredential, total_creds: Option<u64>) -> Vec<u8> {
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

    let cred_desc = Value::Map(vec![
        (Value::Text("id".to_owned()), Value::Bytes(cred.id.clone())),
        (
            Value::Text("type".to_owned()),
            Value::Text("public-key".to_owned()),
        ),
    ]);

    let Ok(pub_key_cose) = credential_public_key_value(cred) else {
        return vec![CtapStatus::Other.as_u8()];
    };

    let mut entries = vec![
        (Value::Integer(0x06.into()), Value::Map(user_map)),
        (Value::Integer(0x07.into()), cred_desc),
        (Value::Integer(0x08.into()), pub_key_cose),
    ];
    if let Some(total) = total_creds {
        entries.push((Value::Integer(0x09.into()), Value::Integer(total.into())));
    }
    entries.push((Value::Integer(0x0A.into()), Value::Integer(1.into())));

    encode_canonical(&Value::Map(entries))
        .map_or_else(|_| vec![CtapStatus::Other.as_u8()], |b| ok_with_cbor(&b))
}

fn credential_public_key_value(cred: &StoredCredential) -> Result<Value, ()> {
    let cose_bytes = match cred.algorithm {
        CredentialAlgorithm::Es256 => {
            let kp = Es256KeyPair::from_private_bytes(&cred.private_key).map_err(|_| ())?;
            kp.cose_public_key_cbor().map_err(|_| ())?
        }
        CredentialAlgorithm::Ed25519 => {
            let kp = Ed25519KeyPair::from_private_bytes(&cred.private_key);
            kp.cose_public_key_cbor().map_err(|_| ())?
        }
    };
    decode_cbor(&cose_bytes).map_err(|_| ())
}
