//! Versioned encrypted USB vault storage for `pass2key`.
//!
//! Layout on any ordinary removable USB filesystem (FAT32, exFAT, ext4, NTFS):
//! ```text
//! USB_ROOT/
//! └── .pass2key/
//!     ├── vault.p2k    # Versioned binary header (AAD) + XChaCha20-Poly1305 ciphertext
//!     └── config.toml  # Non-secret metadata only
//! ```
//!
//! Vaults are 100% portable across USB drives and machines: no USB serial
//! numbers, filesystem UUIDs, or machine-specific identifiers are bound to
//! credentials.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub use pass2key_crypto::KdfParams as VaultKdfParams;
use pass2key_crypto::{
    CryptoError, KEY_LEN, KdfParams, NONCE_LEN, P256_SCALAR_LEN, SALT_LEN,
    decrypt_xchacha20_poly1305, derive_key_argon2id, encrypt_xchacha20_poly1305,
    generate_recovery_phrase, hash_pin_left16, normalize_recovery_phrase, random_bytes, sha256,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing::{debug, info, warn};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Directory created at the root of an initialized USB drive.
pub const PASS2KEY_DIR: &str = ".pass2key";

/// Encrypted vault file name inside `.pass2key/`.
pub const VAULT_FILENAME: &str = "vault.p2k";

/// Automatic rollback backup file name inside `.pass2key/`.
pub const VAULT_BACKUP_FILENAME: &str = "vault.p2k.bak";

/// Directory inside `.pass2key/` holding encrypted copies taken before any
/// operation that would remove or replace stored credentials. Never pruned.
pub const HISTORY_DIRNAME: &str = "history";

/// Non-secret configuration file name inside `.pass2key/`.
pub const CONFIG_FILENAME: &str = "config.toml";

/// Binary magic header identifying a `pass2key` vault file.
pub const VAULT_MAGIC: [u8; 4] = *b"P2KV";

/// Legacy single-key vault binary format version (password-only).
pub const VAULT_FORMAT_VERSION: u16 = 1;

/// Key-wrapped vault format version supporting an optional 24-word recovery slot.
pub const VAULT_FORMAT_VERSION_V2: u16 = 2;

/// Length of an XChaCha20-Poly1305 wrapped 32-byte key (32B key + 16B Poly1305 tag).
const WRAPPED_KEY_LEN: usize = KEY_LEN + 16;

/// Size of the v2 password slot (`24B nonce + 48B wrapped master key`).
const V2_PW_SLOT_LEN: usize = NONCE_LEN + WRAPPED_KEY_LEN;

/// Size of the optional v2 recovery slot (`32B salt + 24B nonce + 48B wrapped master key`).
const V2_REC_SLOT_LEN: usize = SALT_LEN + NONCE_LEN + WRAPPED_KEY_LEN;

const AAD_V2_PW_SLOT: &[u8] = b"P2KV2-PW-SLOT";
const AAD_V2_REC_SLOT: &[u8] = b"P2KV2-REC-SLOT";

/// Cipher suite identifier for XChaCha20-Poly1305.
pub const CIPHER_XCHACHA20_POLY1305: u8 = 1;

/// KDF identifier for Argon2id v19.
pub const KDF_ARGON2ID: u8 = 1;

/// Fixed byte length of the authenticated vault binary header.
pub const VAULT_HEADER_LEN: usize = 76;

/// Minimum ciphertext length (Poly1305 authentication tag is 16 bytes).
const MIN_CIPHERTEXT_LEN: usize = 16;

/// Maximum vault file size accepted before reading into memory (16 MiB, `DoS` bound).
const MAX_VAULT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Allowed Argon2id KDF parameter bounds (prevents OOM/CPU `DoS` and trivial downgrade).
const MIN_M_COST_KIB: u32 = 8_192;
const MAX_M_COST_KIB: u32 = 524_288; // 512 MiB
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 32;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

/// Vault errors.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Target path already contains a pass2key vault.
    #[error("a pass2key vault already exists at {0}")]
    AlreadyExists(PathBuf),
    /// No pass2key vault was found at the given path.
    #[error("no pass2key vault found at {0}")]
    NotFound(PathBuf),
    /// Invalid or unsupported vault header / corruption detected.
    #[error("corrupted or unsupported vault file: {0}")]
    Corrupted(String),
    /// Cryptographic error (e.g. wrong password or failed AEAD verification).
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Filesystem I/O error.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization or deserialization error.
    #[error("vault encoding error: {0}")]
    Encoding(String),
    /// Master password did not meet minimum requirements.
    #[error("master password must not be empty")]
    EmptyPassword,
    /// `vault.p2k` no longer matches what this session last read or wrote.
    #[error(
        "vault.p2k changed or disappeared on disk since it was unlocked; \
         nothing was overwritten — lock the vault and unlock it again"
    )]
    ChangedOnDisk,
}

/// Non-secret metadata stored in `.pass2key/config.toml`.
///
/// Never stores private keys, passwords, PINs, salts, or hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Format version matching `vault.p2k`.
    pub vault_version: u16,
    /// User-friendly label shown in CLI and desktop UI.
    pub label: String,
    /// Idle auto-lock timeout in seconds (0 disables idle auto-lock).
    pub auto_lock_secs: u64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            vault_version: VAULT_FORMAT_VERSION,
            label: "pass2key USB Vault".to_owned(),
            auto_lock_secs: 300,
        }
    }
}

/// Parsed 76-byte versioned binary vault header (authenticated as AEAD AAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHeader {
    /// Vault binary format version.
    pub version: u16,
    /// Cipher suite ID (`1` = XChaCha20-Poly1305).
    pub cipher_id: u8,
    /// KDF ID (`1` = Argon2id v19).
    pub kdf_id: u8,
    /// Argon2id parameters used to derive the KEK.
    pub kdf_params: KdfParams,
    /// Unique 32-byte Argon2id salt.
    pub salt: [u8; SALT_LEN],
    /// Unique 24-byte XChaCha20-Poly1305 nonce (rotated on every write).
    pub nonce: [u8; NONCE_LEN],
}

impl VaultHeader {
    /// Serialize the header into its canonical 76-byte representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VAULT_HEADER_LEN] {
        let mut buf = [0u8; VAULT_HEADER_LEN];
        buf[0..4].copy_from_slice(&VAULT_MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6] = self.cipher_id;
        buf[7] = self.kdf_id;
        buf[8..12].copy_from_slice(&self.kdf_params.m_cost_kib.to_le_bytes());
        buf[12..16].copy_from_slice(&self.kdf_params.t_cost.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kdf_params.p_cost.to_le_bytes());
        buf[20..52].copy_from_slice(&self.salt);
        buf[52..76].copy_from_slice(&self.nonce);
        buf
    }

    /// Parse and validate a 76-byte vault header.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, VaultError> {
        if raw.len() < VAULT_HEADER_LEN {
            return Err(VaultError::Corrupted(format!(
                "file truncated ({} bytes < {VAULT_HEADER_LEN}-byte header)",
                raw.len()
            )));
        }
        if raw[0..4] != VAULT_MAGIC {
            return Err(VaultError::Corrupted(
                "invalid vault magic bytes".to_owned(),
            ));
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != VAULT_FORMAT_VERSION && version != VAULT_FORMAT_VERSION_V2 {
            return Err(VaultError::Corrupted(format!(
                "unsupported vault format version {version}"
            )));
        }
        let cipher_id = raw[6];
        if cipher_id != CIPHER_XCHACHA20_POLY1305 {
            return Err(VaultError::Corrupted(format!(
                "unsupported cipher suite id {cipher_id}"
            )));
        }
        let kdf_id = raw[7];
        if kdf_id != KDF_ARGON2ID {
            return Err(VaultError::Corrupted(format!(
                "unsupported KDF id {kdf_id}"
            )));
        }
        let m_cost_kib = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let t_cost = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let p_cost = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);

        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&m_cost_kib)
            || !(MIN_T_COST..=MAX_T_COST).contains(&t_cost)
            || !(MIN_P_COST..=MAX_P_COST).contains(&p_cost)
        {
            return Err(VaultError::Corrupted(format!(
                "KDF parameters out of safe bounds (m={m_cost_kib} KiB, t={t_cost}, p={p_cost})"
            )));
        }

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&raw[20..52]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&raw[52..76]);

        Ok(Self {
            version,
            cipher_id,
            kdf_id,
            kdf_params: KdfParams {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
        })
    }
}

/// Summary returned by unauthenticated structural inspection of a vault file.
#[derive(Debug, Clone, Serialize)]
pub struct VaultInspection {
    /// Path to `vault.p2k`.
    pub vault_path: PathBuf,
    /// Vault binary format version.
    pub format_version: u16,
    /// Total file size in bytes.
    pub file_size_bytes: u64,
    /// Argon2id parameters stored in the header.
    pub kdf_params: KdfParams,
    /// Non-secret config loaded from `config.toml`, if present.
    pub config: VaultConfig,
}

/// Cryptographic signature algorithm used by a stored passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CredentialAlgorithm {
    /// NIST P-256 ECDSA (`COSE alg: -7`).
    #[default]
    Es256,
    /// Ed25519 `EdDSA` (`COSE alg: -8`, also used by `OpenSSH` `ed25519-sk`).
    Ed25519,
}

impl CredentialAlgorithm {
    /// Return the COSE algorithm identifier (`-7` for ES256, `-8` for `EdDSA`).
    #[must_use]
    pub const fn cose_alg(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Ed25519 => -8,
        }
    }

    /// Human-readable short algorithm badge.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Ed25519 => "Ed25519",
        }
    }
}

/// Result of a full authenticated AEAD + CBOR vault integrity check.
#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct VaultVerification {
    /// Path to `vault.p2k`.
    pub vault_path: PathBuf,
    /// Vault binary format version.
    pub format_version: u16,
    /// Number of stored passkeys decrypted successfully.
    pub credential_count: usize,
    /// Whether a CTAP2 `ClientPIN` is configured in the vault.
    pub has_pin: bool,
    /// Whether an optional 24-word recovery kit is enabled on this vault.
    pub has_recovery_key: bool,
    /// Whether an automatic rollback backup (`vault.p2k.bak`) exists alongside the vault.
    pub has_rollback_backup: bool,
    /// Whether verification had to fall back to `vault.p2k.bak`.
    pub recovered_from_backup: bool,
    /// Argon2id parameters stored in the header.
    pub kdf_params: KdfParams,
    /// Non-secret config loaded from `config.toml`.
    pub config: VaultConfig,
}

/// Summary of a two-way encrypted vault synchronization between two USB drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    /// Credentials copied from source vault to target USB vault.
    pub added_to_target: usize,
    /// Existing target credentials updated with newer counter or metadata.
    pub updated_on_target: usize,
    /// Credentials copied from target USB vault back into source vault.
    pub added_to_source: usize,
    /// Existing source credentials updated with newer counter or metadata.
    pub updated_on_source: usize,
    /// Whether a fresh encrypted vault was initialized on the target USB drive.
    pub target_initialized: bool,
}

/// A single WebAuthn/FIDO2 credential stored inside the encrypted vault.
///
/// All sensitive material and identifying metadata are zeroized on drop.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredCredential {
    /// Unique random credential identifier (32 bytes).
    pub id: Vec<u8>,
    /// Relying Party identifier (e.g. `github.com`).
    pub rp_id: String,
    /// Optional human-readable Relying Party display name.
    pub rp_name: Option<String>,
    /// `SHA-256(rp_id)` used for strict RP isolation.
    pub rp_id_hash: [u8; 32],
    /// Relying Party's opaque user handle.
    pub user_id: Vec<u8>,
    /// Optional user account name (e.g. email or username).
    pub user_name: Option<String>,
    /// Optional user display name.
    pub user_display_name: Option<String>,
    /// Optional user-defined encrypted note (e.g. "Work account" or SSH host).
    #[serde(default)]
    pub note: Option<String>,
    /// Signature algorithm (`Es256` default for backwards compatibility with older vaults).
    #[serde(default)]
    #[zeroize(skip)]
    pub algorithm: CredentialAlgorithm,
    /// 32-byte private key scalar (P-256) or seed (Ed25519), zeroized on drop.
    pub private_key: [u8; P256_SCALAR_LEN],
    /// Optional 32-byte secret for CTAP2 `hmac-secret` / WebAuthn `PRF` extension.
    #[serde(default)]
    pub hmac_secret: Option<[u8; 32]>,
    /// Whether this is a discoverable (resident) credential.
    pub discoverable: bool,
    /// Monotonic signature counter persisted across assertions.
    pub sign_count: u32,
    /// Creation timestamp (seconds since UNIX epoch).
    pub created_at_unix: u64,
    /// Last authentication timestamp (seconds since UNIX epoch).
    pub last_used_at_unix: Option<u64>,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("algorithm", &self.algorithm)
            .field("discoverable", &self.discoverable)
            .field("has_hmac_secret", &self.hmac_secret.is_some())
            .field("sign_count", &self.sign_count)
            .field("private_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Non-secret summary of a stored credential for CLI/UI display.
#[derive(Debug, Clone, Serialize)]
pub struct CredentialSummary {
    /// Hex-encoded credential ID.
    pub id_hex: String,
    /// Relying Party identifier.
    pub rp_id: String,
    /// Optional Relying Party display name.
    pub rp_name: Option<String>,
    /// Optional user account name.
    pub user_name: Option<String>,
    /// Optional user display name.
    pub user_display_name: Option<String>,
    /// Optional user-defined note stored inside the encrypted vault.
    pub note: Option<String>,
    /// Signature algorithm (`Es256` or `Ed25519`).
    pub algorithm: CredentialAlgorithm,
    /// Whether the credential supports CTAP2 `hmac-secret` / WebAuthn PRF.
    pub has_hmac_secret: bool,
    /// Discoverable (resident key) status.
    pub discoverable: bool,
    /// Current signature counter.
    pub sign_count: u32,
    /// Creation UNIX timestamp.
    pub created_at_unix: u64,
    /// Last usage UNIX timestamp.
    pub last_used_at_unix: Option<u64>,
}

impl StoredCredential {
    /// Convert into a non-secret summary suitable for CLI or GUI display.
    #[must_use]
    pub fn to_summary(&self) -> CredentialSummary {
        CredentialSummary {
            id_hex: encode_hex(&self.id),
            rp_id: self.rp_id.clone(),
            rp_name: self.rp_name.clone(),
            user_name: self.user_name.clone(),
            user_display_name: self.user_display_name.clone(),
            note: self.note.clone(),
            algorithm: self.algorithm,
            has_hmac_secret: self.hmac_secret.is_some(),
            discoverable: self.discoverable,
            sign_count: self.sign_count,
            created_at_unix: self.created_at_unix,
            last_used_at_unix: self.last_used_at_unix,
        }
    }
}

/// Default maximum CTAP2 PIN retry attempts before lockout.
pub const MAX_PIN_RETRIES: u8 = 8;

/// Minimum allowed CTAP2 PIN length in UTF-8 bytes.
pub const MIN_PIN_LEN: usize = 4;

/// Maximum allowed CTAP2 PIN length in UTF-8 bytes per CTAP2 specification.
pub const MAX_PIN_LEN: usize = 63;

/// Stored CTAP2 `ClientPIN` state inside the encrypted vault payload.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PinState {
    /// `LEFT(SHA-256(pin_utf8), 16)` per CTAP2 spec.
    pub pin_hash: [u8; 16],
    /// Remaining retry counter (`0` = PIN blocked).
    pub retries: u8,
    /// Minimum required PIN length in UTF-8 bytes.
    pub min_pin_length: u8,
}

impl std::fmt::Debug for PinState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinState")
            .field("pin_hash", &"<redacted>")
            .field("retries", &self.retries)
            .field("min_pin_length", &self.min_pin_length)
            .finish()
    }
}

/// Outcome of verifying a CTAP2 PIN hash against the vault's stored PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinVerifyOutcome {
    /// PIN matched; retry counter reset to `MAX_PIN_RETRIES`.
    Valid,
    /// PIN did not match; remaining retries returned.
    Invalid { retries_left: u8 },
    /// PIN is blocked (0 retries remaining).
    Blocked,
    /// No PIN is configured in this vault.
    NotSet,
}

/// Encrypted inner vault payload serialized with CBOR before AEAD encryption.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct VaultPayload {
    vault_id: [u8; 16],
    created_at_unix: u64,
    credentials: Vec<StoredCredential>,
    #[serde(default)]
    pin_state: Option<PinState>,
}

/// Optional wrapped master-key slot for the 24-word BIP-39 emergency recovery kit.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct RecoverySlot {
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_mk: [u8; WRAPPED_KEY_LEN],
}

/// An unlocked in-memory pass2key vault tied to a mounted directory/USB root.
///
/// Dropping `UnlockedVault` automatically zeroizes the derived KEK, master key,
/// and every decrypted credential private key.
pub struct UnlockedVault {
    usb_root: PathBuf,
    config: VaultConfig,
    format_version: u16,
    kdf_params: KdfParams,
    salt: [u8; SALT_LEN],
    kek: Zeroizing<[u8; KEY_LEN]>,
    master_key: Zeroizing<[u8; KEY_LEN]>,
    recovery_slot: Option<RecoverySlot>,
    payload: VaultPayload,
    /// SHA-256 of the `vault.p2k` this session last read or wrote (`None`: absent).
    disk_stamp: Option<[u8; 32]>,
}

/// Everything a mutation may touch, kept so a failed write can be undone.
struct Rollback {
    format_version: u16,
    salt: [u8; SALT_LEN],
    kek: Zeroizing<[u8; KEY_LEN]>,
    master_key: Zeroizing<[u8; KEY_LEN]>,
    recovery_slot: Option<RecoverySlot>,
    config: VaultConfig,
    payload: VaultPayload,
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("usb_root", &self.usb_root)
            .field("label", &self.config.label)
            .field("credential_count", &self.payload.credentials.len())
            .finish_non_exhaustive()
    }
}

/// Create an encrypted backup copy of `<usb_root>/.pass2key/vault.p2k` at
/// `dest_file`. Never exports unencrypted private keys.
pub fn create_encrypted_backup(usb_root: &Path, dest_file: &Path) -> Result<u64, VaultError> {
    let info = inspect_vault(usb_root)?;
    let raw = fs::read(&info.vault_path)?;
    if let Some(parent) = dest_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_atomic(dest_file, &raw)?;
    Ok(raw.len() as u64)
}

/// Verify and restore an encrypted `.p2k` backup onto `target_root`.
///
/// Validates both AEAD integrity and `password` in memory before touching
/// `target_root`, guaranteeing corrupted or wrong-password backups never
/// overwrite a working vault.
pub fn restore_encrypted_backup(
    backup_file: &Path,
    target_root: &Path,
    password: &[u8],
    label: Option<String>,
) -> Result<UnlockedVault, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    let meta =
        fs::metadata(backup_file).map_err(|_| VaultError::NotFound(backup_file.to_path_buf()))?;
    if !meta.is_file() {
        return Err(VaultError::NotFound(backup_file.to_path_buf()));
    }
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::Corrupted(
            "backup file exceeds size limit".to_owned(),
        ));
    }
    let raw = fs::read(backup_file)?;
    if raw.len() < VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN {
        return Err(VaultError::Corrupted("backup file truncated".to_owned()));
    }

    let opened = decrypt_vault_bytes(&raw, password, None)?;
    // Whatever already lives on the target is kept under history/ first.
    archive_file(target_root, &vault_file_path(target_root), "before-restore")?;
    archive_file(
        target_root,
        &vault_backup_path(target_root),
        "before-restore-bak",
    )?;
    let disk_stamp = file_stamp(&vault_file_path(target_root))?;
    let config = VaultConfig {
        vault_version: opened.header.version,
        label: label
            .filter(|l| !l.trim().is_empty())
            .unwrap_or_else(|| load_config(target_root).unwrap_or_default().label),
        ..VaultConfig::default()
    };

    let mut restored = UnlockedVault {
        usb_root: target_root.to_path_buf(),
        config,
        format_version: opened.header.version,
        kdf_params: opened.header.kdf_params,
        salt: opened.header.salt,
        kek: opened.kek,
        master_key: opened.master_key,
        recovery_slot: opened.recovery_slot,
        payload: opened.payload,
        disk_stamp,
    };
    restored.save()?;
    restored.save_config()?;
    Ok(restored)
}

/// Return `<root>/.pass2key`.
#[must_use]
pub fn pass2key_dir(usb_root: &Path) -> PathBuf {
    usb_root.join(PASS2KEY_DIR)
}

/// Return `<root>/.pass2key/vault.p2k`.
#[must_use]
pub fn vault_file_path(usb_root: &Path) -> PathBuf {
    pass2key_dir(usb_root).join(VAULT_FILENAME)
}

/// Return `<root>/.pass2key/vault.p2k.bak`.
#[must_use]
pub fn vault_backup_path(usb_root: &Path) -> PathBuf {
    pass2key_dir(usb_root).join(VAULT_BACKUP_FILENAME)
}

/// Return `<root>/.pass2key/config.toml`.
#[must_use]
pub fn config_file_path(usb_root: &Path) -> PathBuf {
    pass2key_dir(usb_root).join(CONFIG_FILENAME)
}

/// Return `true` if `usb_root` contains a `.pass2key/vault.p2k` (or recovery backup).
#[must_use]
pub fn has_vault(usb_root: &Path) -> bool {
    vault_file_path(usb_root).is_file() || vault_backup_path(usb_root).is_file()
}

/// Read non-secret vault configuration from `<usb_root>/.pass2key/config.toml`.
pub fn load_vault_config(usb_root: &Path) -> Result<VaultConfig, VaultError> {
    if !has_vault(usb_root) {
        return Err(VaultError::NotFound(vault_file_path(usb_root)));
    }
    Ok(load_config(usb_root).unwrap_or_default())
}

/// Update non-secret `label` and/or `auto_lock_secs` in `<usb_root>/.pass2key/config.toml`.
pub fn update_vault_config(
    usb_root: &Path,
    label: Option<String>,
    auto_lock_secs: Option<u64>,
) -> Result<VaultConfig, VaultError> {
    if !has_vault(usb_root) {
        return Err(VaultError::NotFound(vault_file_path(usb_root)));
    }
    let mut cfg = load_config(usb_root).unwrap_or_default();
    if let Some(new_label) = label {
        let trimmed = new_label.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut cfg.label);
        }
    }
    if let Some(secs) = auto_lock_secs {
        cfg.auto_lock_secs = secs;
    }
    write_config_file(usb_root, &cfg)?;
    Ok(cfg)
}

/// Verify complete AEAD authentication and CBOR payload integrity of a vault
/// using `password`, dropping decrypted material immediately after verification.
pub fn verify_vault_integrity(
    usb_root: &Path,
    password: &[u8],
) -> Result<VaultVerification, VaultError> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    let vpath = vault_file_path(usb_root);
    let bpath = vault_backup_path(usb_root);
    let has_rollback_backup = bpath.is_file();

    let (opened, recovered_from_backup) = match decrypt_vault_file(&vpath, password, None) {
        Ok(o) => (o, false),
        Err(primary_err)
            if has_rollback_backup && should_try_backup(&vpath, &bpath, &primary_err) =>
        {
            match decrypt_vault_file(&bpath, password, None) {
                Ok(o) => (o, true),
                Err(_) => return Err(primary_err),
            }
        }
        Err(err) => return Err(err),
    };

    let config = load_config(usb_root).unwrap_or_default();
    Ok(VaultVerification {
        vault_path: vpath,
        format_version: opened.header.version,
        credential_count: opened.payload.credentials.len(),
        has_pin: opened.payload.pin_state.is_some(),
        has_recovery_key: opened.recovery_slot.is_some(),
        has_rollback_backup,
        recovered_from_backup,
        kdf_params: opened.header.kdf_params,
        config,
    })
}

/// Inspect vault header and non-secret config without unlocking.
pub fn inspect_vault(usb_root: &Path) -> Result<VaultInspection, VaultError> {
    let vpath = vault_file_path(usb_root);
    let meta = fs::metadata(&vpath).map_err(|_| VaultError::NotFound(vpath.clone()))?;
    if !meta.is_file() {
        return Err(VaultError::NotFound(vpath));
    }
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::Corrupted(format!(
            "vault file exceeds maximum allowed size ({} bytes)",
            meta.len()
        )));
    }

    let bytes = fs::read(&vpath)?;
    if bytes.len() < VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN {
        return Err(VaultError::Corrupted(
            "vault file shorter than header + AEAD tag".to_owned(),
        ));
    }
    let header = VaultHeader::from_bytes(&bytes)?;
    let config = load_config(usb_root).unwrap_or_default();

    Ok(VaultInspection {
        vault_path: vpath,
        format_version: header.version,
        file_size_bytes: bytes.len() as u64,
        kdf_params: header.kdf_params,
        config,
    })
}

impl UnlockedVault {
    /// Initialize a new encrypted vault on an existing USB mount or directory
    /// without formatting it.
    pub fn init(
        usb_root: &Path,
        password: &[u8],
        label: Option<String>,
        kdf_params: KdfParams,
    ) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let vpath = vault_file_path(usb_root);
        // A lone vault.p2k.bak is still a vault: initializing over it would
        // eventually overwrite the only copy of those passkeys.
        if vpath.exists() || vault_backup_path(usb_root).exists() {
            return Err(VaultError::AlreadyExists(vpath));
        }

        let dir = pass2key_dir(usb_root);
        fs::create_dir_all(&dir)?;

        let salt = random_bytes::<SALT_LEN>();
        let kek = derive_key_argon2id(password, &salt, kdf_params)?;
        let config = VaultConfig {
            label: label
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| VaultConfig::default().label),
            ..VaultConfig::default()
        };

        let payload = VaultPayload {
            vault_id: random_bytes::<16>(),
            created_at_unix: now_unix(),
            credentials: Vec::new(),
            pin_state: None,
        };

        let mut vault = Self {
            usb_root: usb_root.to_path_buf(),
            config,
            format_version: VAULT_FORMAT_VERSION,
            kdf_params,
            salt,
            master_key: Zeroizing::new(*kek),
            kek,
            recovery_slot: None,
            payload,
            disk_stamp: None,
        };
        vault.save()?;
        vault.save_config()?;
        info!(path = %vpath.display(), "initialized new encrypted pass2key vault");
        Ok(vault)
    }

    /// Unlock and verify an existing encrypted vault (supports both v1 and v2 formats).
    ///
    /// If `vault.p2k` is missing or corrupted due to an interrupted write on
    /// removable media, automatically falls back to `vault.p2k.bak` and heals
    /// `vault.p2k` once AEAD authentication succeeds.
    pub fn open(usb_root: &Path, password: &[u8]) -> Result<Self, VaultError> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let vpath = vault_file_path(usb_root);
        let bpath = vault_backup_path(usb_root);

        let disk_stamp = file_stamp(&vpath)?;
        let mut cached_kdf: Option<([u8; SALT_LEN], KdfParams, Zeroizing<[u8; KEY_LEN]>)> = None;
        let (opened, recovered) = match decrypt_vault_file(&vpath, password, None) {
            Ok(o) => (o, false),
            Err(primary_err) => {
                if !bpath.is_file() || !should_try_backup(&vpath, &bpath, &primary_err) {
                    return Err(primary_err);
                }
                if let Ok(raw) = fs::read(&vpath)
                    && raw.len() >= VAULT_HEADER_LEN
                    && let Ok(hdr) = VaultHeader::from_bytes(&raw)
                    && let Ok(k) = derive_key_argon2id(password, &hdr.salt, hdr.kdf_params)
                {
                    cached_kdf = Some((hdr.salt, hdr.kdf_params, k));
                }
                let hint = cached_kdf.as_ref().map(|(s, p, k)| (s, *p, &**k));
                match decrypt_vault_file(&bpath, password, hint) {
                    Ok(o) => {
                        warn!(
                            primary = %vpath.display(),
                            backup = %bpath.display(),
                            error = %primary_err,
                            "primary vault.p2k failed verification; recovered from vault.p2k.bak"
                        );
                        (o, true)
                    }
                    Err(_) => return Err(primary_err),
                }
            }
        };

        let config = load_config(usb_root).unwrap_or_default();

        debug!(
            path = %vpath.display(),
            version = opened.header.version,
            credentials = opened.payload.credentials.len(),
            recovered,
            "unlocked pass2key vault"
        );

        let mut vault = Self {
            usb_root: usb_root.to_path_buf(),
            config,
            format_version: opened.header.version,
            kdf_params: opened.header.kdf_params,
            salt: opened.header.salt,
            kek: opened.kek,
            master_key: opened.master_key,
            recovery_slot: opened.recovery_slot,
            payload: opened.payload,
            disk_stamp,
        };
        if recovered {
            // Keep the damaged file for forensics and never let it replace the
            // good rollback copy. Healing is best-effort (read-only media).
            if archive_file(usb_root, &vpath, "damaged").is_ok() {
                let _ = vault.save_without_rollback_snapshot();
            }
        }
        Ok(vault)
    }

    /// Recover a locked v2 vault using its optional 24-word BIP-39 recovery
    /// phrase, setting `new_password` as the new master password and returning
    /// the unlocked vault.
    pub fn recover_with_phrase(
        usb_root: &Path,
        recovery_phrase: &str,
        new_password: &[u8],
    ) -> Result<Self, VaultError> {
        if new_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let normalized = normalize_recovery_phrase(recovery_phrase)?;
        let vpath = vault_file_path(usb_root);
        let disk_stamp = file_stamp(&vpath)?;
        let from_primary = fs::read(&vpath)
            .map_err(|_| VaultError::NotFound(vpath.clone()))
            .and_then(|raw| decrypt_vault_bytes_with_recovery(&raw, normalized.as_bytes()));
        let opened = match from_primary {
            Ok(opened) => opened,
            Err(primary_err) => fs::read(vault_backup_path(usb_root))
                .ok()
                .and_then(|raw| decrypt_vault_bytes_with_recovery(&raw, normalized.as_bytes()).ok())
                .ok_or(primary_err)?,
        };

        let new_salt = random_bytes::<SALT_LEN>();
        let new_kek = derive_key_argon2id(new_password, &new_salt, opened.header.kdf_params)?;
        let mut config = load_config(usb_root).unwrap_or_default();
        config.vault_version = VAULT_FORMAT_VERSION_V2;

        let mut vault = Self {
            usb_root: usb_root.to_path_buf(),
            config,
            format_version: VAULT_FORMAT_VERSION_V2,
            kdf_params: opened.header.kdf_params,
            salt: new_salt,
            kek: new_kek,
            master_key: opened.master_key,
            recovery_slot: opened.recovery_slot,
            payload: opened.payload,
            disk_stamp,
        };
        archive_file(usb_root, &vpath, "before-recovery")?;
        vault.save_without_rollback_snapshot()?;
        vault.mirror_backup();
        vault.save_config()?;
        Ok(vault)
    }

    /// Return `true` if this vault has an active optional 24-word recovery key.
    #[must_use]
    pub const fn has_recovery_key(&self) -> bool {
        self.recovery_slot.is_some()
    }

    /// Enable (or rotate) the optional 24-word BIP-39 emergency recovery key.
    ///
    /// Upgrades a v1 vault to v2 transparently, wraps the vault's master key
    /// with a fresh Argon2id-derived recovery KEK, saves atomically, and
    /// returns the 24 words once for the user to record offline.
    pub fn enable_recovery_key(&mut self) -> Result<Zeroizing<String>, VaultError> {
        let phrase = generate_recovery_phrase();
        let rec_salt = random_bytes::<SALT_LEN>();
        let rec_kek = derive_key_argon2id(phrase.as_bytes(), &rec_salt, self.kdf_params)?;
        self.transact(false, |v| {
            if v.format_version == VAULT_FORMAT_VERSION {
                v.master_key = Zeroizing::new(random_bytes::<KEY_LEN>());
                v.format_version = VAULT_FORMAT_VERSION_V2;
                v.config.vault_version = VAULT_FORMAT_VERSION_V2;
            }
            let wrap_nonce = random_bytes::<NONCE_LEN>();
            let wrapped = encrypt_xchacha20_poly1305(
                &rec_kek,
                &wrap_nonce,
                AAD_V2_REC_SLOT,
                v.master_key.as_slice(),
            )?;
            let mut wrapped_mk = [0u8; WRAPPED_KEY_LEN];
            wrapped_mk.copy_from_slice(&wrapped);
            v.recovery_slot = Some(RecoverySlot {
                salt: rec_salt,
                wrap_nonce,
                wrapped_mk,
            });
            Ok(())
        })?;
        self.mirror_backup();
        self.save_config()?;
        Ok(phrase)
    }

    /// Revoke and remove the optional 24-word recovery key, rotating the
    /// internal master key so previously written phrases can no longer decrypt
    /// updated vault files.
    pub fn disable_recovery_key(&mut self) -> Result<(), VaultError> {
        if self.recovery_slot.is_none() {
            return Ok(());
        }
        self.transact(false, |v| {
            v.recovery_slot = None;
            v.master_key = Zeroizing::new(random_bytes::<KEY_LEN>());
            Ok(())
        })?;
        self.mirror_backup();
        Ok(())
    }

    /// Path of the USB mount or directory hosting this vault.
    #[must_use]
    pub fn usb_root(&self) -> &Path {
        &self.usb_root
    }

    /// Non-secret vault configuration.
    #[must_use]
    pub const fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Number of stored credentials.
    #[must_use]
    pub fn credential_count(&self) -> usize {
        self.payload.credentials.len()
    }

    /// Return `true` if a CTAP2 `ClientPIN` has been configured in this vault.
    #[must_use]
    pub const fn has_pin(&self) -> bool {
        self.payload.pin_state.is_some()
    }

    /// Remaining CTAP2 PIN retries (defaults to `MAX_PIN_RETRIES` if unset).
    #[must_use]
    pub fn pin_retries(&self) -> u8 {
        self.payload
            .pin_state
            .as_ref()
            .map_or(MAX_PIN_RETRIES, |s| s.retries)
    }

    /// Minimum CTAP2 PIN length in bytes.
    #[must_use]
    pub fn min_pin_length(&self) -> u8 {
        self.payload
            .pin_state
            .as_ref()
            .map_or(4, |s| s.min_pin_length)
    }

    /// Set or replace the vault's CTAP2 PIN (`4..=63` UTF-8 bytes) and persist atomically.
    pub fn set_pin(&mut self, pin_utf8: &[u8]) -> Result<(), VaultError> {
        if pin_utf8.len() < MIN_PIN_LEN || pin_utf8.len() > MAX_PIN_LEN {
            return Err(VaultError::Encoding(format!(
                "PIN length must be between {MIN_PIN_LEN} and {MAX_PIN_LEN} UTF-8 bytes"
            )));
        }
        let hash = hash_pin_left16(pin_utf8);
        self.transact(true, |v| {
            v.payload.pin_state = Some(PinState {
                pin_hash: *hash,
                retries: MAX_PIN_RETRIES,
                min_pin_length: 4,
            });
            Ok(())
        })
    }

    /// Verify a candidate 16-byte PIN hash (`LEFT(SHA-256(pin), 16)`) in constant
    /// time, updating and persisting the retry counter on every check.
    pub fn verify_pin_hash(
        &mut self,
        candidate_hash: &[u8; 16],
    ) -> Result<PinVerifyOutcome, VaultError> {
        let Some(ref mut state) = self.payload.pin_state else {
            return Ok(PinVerifyOutcome::NotSet);
        };
        if state.retries == 0 {
            return Ok(PinVerifyOutcome::Blocked);
        }
        let matched = bool::from(state.pin_hash.ct_eq(candidate_hash));
        if matched {
            if state.retries != MAX_PIN_RETRIES {
                state.retries = MAX_PIN_RETRIES;
                self.save()?;
            }
            Ok(PinVerifyOutcome::Valid)
        } else {
            state.retries = state.retries.saturating_sub(1);
            let left = state.retries;
            self.save()?;
            if left == 0 {
                Ok(PinVerifyOutcome::Blocked)
            } else {
                Ok(PinVerifyOutcome::Invalid { retries_left: left })
            }
        }
    }

    /// Update idle auto-lock timeout (`0` disables idle locking) and persist `config.toml`.
    pub fn set_auto_lock_secs(&mut self, secs: u64) -> Result<(), VaultError> {
        self.config.auto_lock_secs = secs;
        self.save_config()
    }

    /// Update the non-secret vault label and persist `config.toml`.
    pub fn set_label(&mut self, label: &str) -> Result<(), VaultError> {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            trimmed.clone_into(&mut self.config.label);
            self.save_config()?;
        }
        Ok(())
    }

    /// Rotate the vault master password: verifies `current_password`, generates a
    /// fresh 256-bit salt and KEK via Argon2id, and atomically re-encrypts `vault.p2k`.
    pub fn change_password(
        &mut self,
        current_password: &[u8],
        new_password: &[u8],
    ) -> Result<(), VaultError> {
        if new_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let current_kek = derive_key_argon2id(current_password, &self.salt, self.kdf_params)?;
        if !bool::from(current_kek.ct_eq(&*self.kek)) {
            return Err(VaultError::Crypto(CryptoError::Decrypt));
        }

        let new_salt = random_bytes::<SALT_LEN>();
        let new_kek = derive_key_argon2id(new_password, &new_salt, self.kdf_params)?;
        self.transact(false, |v| {
            v.salt = new_salt;
            if v.format_version == VAULT_FORMAT_VERSION {
                v.master_key = Zeroizing::new(*new_kek);
            }
            v.kek = new_kek;
            Ok(())
        })?;
        // Replace (rather than delete) the rollback copy so old-password
        // ciphertext does not linger there and a second copy always exists.
        self.mirror_backup();
        Ok(())
    }

    /// Return all discoverable (resident) credentials stored in this vault.
    #[must_use]
    pub fn discoverable_credentials(&self) -> Vec<StoredCredential> {
        self.payload
            .credentials
            .iter()
            .filter(|c| c.discoverable)
            .cloned()
            .collect()
    }

    /// Remove a credential by exact binary credential ID and persist atomically.
    ///
    /// Returns `true` if a matching credential was removed.
    pub fn remove_credential_by_id(&mut self, cred_id: &[u8]) -> Result<bool, VaultError> {
        if !self.payload.credentials.iter().any(|c| c.id == cred_id) {
            return Ok(false);
        }
        self.archive_before("before-delete")?;
        self.transact(true, |v| {
            v.payload.credentials.retain(|c| c.id != cred_id);
            Ok(true)
        })
    }

    /// Update user metadata (`user_name`, `user_display_name`) on an existing
    /// credential per CTAP 2.1 `authenticatorCredentialManagement` `updateUserInformation`.
    pub fn update_credential_user(
        &mut self,
        cred_id: &[u8],
        user_id: &[u8],
        user_name: Option<String>,
        user_display_name: Option<String>,
    ) -> Result<bool, VaultError> {
        let Some(index) = self
            .payload
            .credentials
            .iter()
            .position(|c| c.id == cred_id && c.user_id == user_id)
        else {
            return Ok(false);
        };
        self.transact(true, |v| {
            let cred = &mut v.payload.credentials[index];
            if user_name.is_some() {
                cred.user_name = user_name;
            }
            if user_display_name.is_some() {
                cred.user_display_name = user_display_name;
            }
            Ok(true)
        })
    }

    /// Update user-visible metadata (`user_name` and/or `note`) on an existing
    /// credential matched by hex ID prefix and persist atomically.
    pub fn update_credential_metadata(
        &mut self,
        id_hex_prefix: &str,
        user_name: Option<String>,
        note: Option<String>,
    ) -> Result<bool, VaultError> {
        let needle = id_hex_prefix.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Ok(false);
        }
        let matching_indices: Vec<usize> = self
            .payload
            .credentials
            .iter()
            .enumerate()
            .filter(|(_, c)| encode_hex(&c.id).starts_with(&needle))
            .map(|(i, _)| i)
            .collect();
        if matching_indices.is_empty() {
            return Ok(false);
        }
        if matching_indices.len() > 1 {
            return Err(VaultError::Encoding(format!(
                "ambiguous credential ID prefix '{needle}'"
            )));
        }
        let index = matching_indices[0];
        self.transact(true, |v| {
            let cred = &mut v.payload.credentials[index];
            cred.user_name = user_name.and_then(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            });
            cred.note = note.and_then(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            });
            Ok(true)
        })
    }

    /// Synchronize credentials and PIN configuration bidirectionally between
    /// `self` and an encrypted vault on `target_root` (initializing `target_root`
    /// with `target_password` if it does not yet contain a vault).
    ///
    /// For credentials present on both drives, retains the higher monotonic
    /// `sign_count`, newest `last_used_at_unix`, and preserves non-empty notes.
    pub fn sync_with_target(
        &mut self,
        target_root: &Path,
        target_password: &[u8],
    ) -> Result<SyncReport, VaultError> {
        if target_password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let same_dir = matches!(
            (fs::canonicalize(target_root), fs::canonicalize(&self.usb_root)),
            (Ok(a), Ok(b)) if a == b
        );
        if target_root == self.usb_root || same_dir {
            return Err(VaultError::Encoding(
                "source and target vault paths must be different".to_owned(),
            ));
        }

        let (mut target, target_initialized) = if has_vault(target_root) {
            (Self::open(target_root, target_password)?, false)
        } else {
            let label = format!("{} (Yedek)", self.config.label);
            let created = Self::init(target_root, target_password, Some(label), self.kdf_params)?;
            (created, true)
        };

        let mut report = SyncReport {
            added_to_target: 0,
            updated_on_target: 0,
            added_to_source: 0,
            updated_on_source: 0,
            target_initialized,
        };

        let source_snapshot = self.payload.credentials.clone();
        let target_snapshot = target.payload.credentials.clone();

        for src in &source_snapshot {
            merge_credential_into(
                &mut target.payload.credentials,
                src,
                &mut report.added_to_target,
                &mut report.updated_on_target,
            );
        }
        for dst in &target_snapshot {
            merge_credential_into(
                &mut self.payload.credentials,
                dst,
                &mut report.added_to_source,
                &mut report.updated_on_source,
            );
        }

        let mut target_dirty =
            target_initialized || report.added_to_target > 0 || report.updated_on_target > 0;
        let mut source_dirty = report.added_to_source > 0 || report.updated_on_source > 0;

        if target.payload.pin_state.is_none() && self.payload.pin_state.is_some() {
            target.payload.pin_state.clone_from(&self.payload.pin_state);
            target_dirty = true;
        } else if self.payload.pin_state.is_none() && target.payload.pin_state.is_some() {
            self.payload.pin_state.clone_from(&target.payload.pin_state);
            source_dirty = true;
        }

        if target_dirty {
            target.save()?;
        }
        if source_dirty {
            self.save()?;
        }
        Ok(report)
    }

    /// Factory-reset the vault per CTAP 2.1 `authenticatorReset`: wipes all
    /// stored credentials and clears the CTAP2 PIN, then persists atomically.
    pub fn reset_vault(&mut self) -> Result<(), VaultError> {
        // The wiped credentials stay recoverable (still encrypted) in history/.
        self.archive_before("before-reset")?;
        self.transact(false, |v| {
            v.payload.credentials.clear();
            v.payload.pin_state = None;
            Ok(())
        })?;
        self.mirror_backup();
        Ok(())
    }

    /// Return non-secret summaries of all stored credentials.
    #[must_use]
    pub fn list_credentials(&self) -> Vec<CredentialSummary> {
        self.payload
            .credentials
            .iter()
            .map(StoredCredential::to_summary)
            .collect()
    }

    /// Return `true` if any stored credential matches `rp_id_hash` and `cred_id`.
    #[must_use]
    pub fn contains_credential(&self, rp_id_hash: &[u8; 32], cred_id: &[u8]) -> bool {
        self.payload
            .credentials
            .iter()
            .any(|c| c.rp_id_hash == *rp_id_hash && c.id == cred_id)
    }

    /// Find credentials strictly isolated to `rp_id_hash`.
    ///
    /// - When `allow_ids` is `Some`, matches credentials whose ID appears in
    ///   `allow_ids` and whose `rp_id_hash` matches.
    /// - When `allow_ids` is `None`, returns **discoverable** credentials for
    ///   `rp_id_hash`, sorted most-recently-created first.
    #[must_use]
    pub fn find_credentials(
        &self,
        rp_id_hash: &[u8; 32],
        allow_ids: Option<&[Vec<u8>]>,
    ) -> Vec<StoredCredential> {
        let mut matches: Vec<StoredCredential> = match allow_ids {
            Some(ids) => self
                .payload
                .credentials
                .iter()
                .filter(|c| c.rp_id_hash == *rp_id_hash && ids.iter().any(|id| id == &c.id))
                .cloned()
                .collect(),
            None => self
                .payload
                .credentials
                .iter()
                .filter(|c| c.rp_id_hash == *rp_id_hash && c.discoverable)
                .cloned()
                .collect(),
        };

        matches.sort_by_key(|c| std::cmp::Reverse(c.created_at_unix));
        matches
    }

    /// Store a newly created credential and persist the vault atomically.
    ///
    /// Per WebAuthn/CTAP2 spec, creating a discoverable credential for the same
    /// `(rp_id_hash, user_id)` replaces the previous discoverable credential.
    pub fn add_credential(&mut self, credential: StoredCredential) -> Result<(), VaultError> {
        let replaces = |existing: &StoredCredential| {
            credential.discoverable
                && existing.discoverable
                && existing.rp_id_hash == credential.rp_id_hash
                && existing.user_id == credential.user_id
        };
        if self.payload.credentials.iter().any(replaces) {
            self.archive_before("before-replace")?;
        }
        self.transact(true, move |v| {
            v.payload.credentials.retain(|existing| {
                !(credential.discoverable
                    && existing.discoverable
                    && existing.rp_id_hash == credential.rp_id_hash
                    && existing.user_id == credential.user_id)
            });
            v.payload.credentials.push(credential);
            Ok(())
        })
    }

    /// Remove a credential matching `id_hex_prefix` (or full hex ID) and persist.
    ///
    /// Returns the removed credential summary if a unique match was found.
    pub fn remove_credential_by_hex_prefix(
        &mut self,
        id_hex_prefix: &str,
    ) -> Result<Option<CredentialSummary>, VaultError> {
        let needle = id_hex_prefix.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Ok(None);
        }

        let matching_indices: Vec<usize> = self
            .payload
            .credentials
            .iter()
            .enumerate()
            .filter(|(_, c)| encode_hex(&c.id).starts_with(&needle))
            .map(|(i, _)| i)
            .collect();

        if matching_indices.is_empty() {
            return Ok(None);
        }
        if matching_indices.len() > 1 {
            return Err(VaultError::Encoding(format!(
                "ambiguous credential ID prefix '{needle}' matches {} credentials; specify more hex characters",
                matching_indices.len()
            )));
        }

        let index = matching_indices[0];
        self.archive_before("before-delete")?;
        self.transact(true, |v| {
            Ok(Some(v.payload.credentials.remove(index).to_summary()))
        })
    }

    /// Read a credential's current `sign_count` without mutating or writing the vault.
    #[must_use]
    pub fn current_sign_count(&self, cred_id: &[u8]) -> Option<u32> {
        self.payload
            .credentials
            .iter()
            .find(|c| c.id == cred_id)
            .map(|c| c.sign_count)
    }

    /// Increment a credential's signature counter, update `last_used_at_unix`,
    /// and persist the vault atomically. Returns the new `sign_count`.
    pub fn increment_sign_count(&mut self, cred_id: &[u8]) -> Result<u32, VaultError> {
        let now = now_unix();
        let index = self
            .payload
            .credentials
            .iter()
            .position(|c| c.id == cred_id)
            .ok_or_else(|| VaultError::NotFound(vault_file_path(&self.usb_root)))?;
        self.transact(true, |v| {
            let cred = &mut v.payload.credentials[index];
            cred.sign_count = cred.sign_count.saturating_add(1);
            cred.last_used_at_unix = Some(now);
            Ok(cred.sign_count)
        })
    }

    /// Re-encrypt the vault with a fresh 192-bit random nonce and persist
    /// crash-safely via write -> `sync_data` -> atomic `rename` -> dir `sync_all`.
    pub fn save(&mut self) -> Result<(), VaultError> {
        self.save_internal(true)
    }

    fn save_without_rollback_snapshot(&mut self) -> Result<(), VaultError> {
        self.save_internal(false)
    }

    /// Apply `change`, persist it, and restore the previous in-memory state if
    /// anything fails, so a reported failure never gets written later.
    fn transact<T>(
        &mut self,
        snapshot_rollback: bool,
        change: impl FnOnce(&mut Self) -> Result<T, VaultError>,
    ) -> Result<T, VaultError> {
        let before = Rollback {
            format_version: self.format_version,
            salt: self.salt,
            kek: self.kek.clone(),
            master_key: self.master_key.clone(),
            recovery_slot: self.recovery_slot.clone(),
            config: self.config.clone(),
            payload: self.payload.clone(),
        };
        let result = change(self).and_then(|value| {
            self.save_internal(snapshot_rollback)?;
            Ok(value)
        });
        if result.is_err() {
            self.format_version = before.format_version;
            self.salt = before.salt;
            self.kek = before.kek;
            self.master_key = before.master_key;
            self.recovery_slot = before.recovery_slot;
            self.config = before.config;
            self.payload = before.payload;
        }
        result
    }

    /// Fail unless `vault.p2k` is still the file this session knows about.
    fn ensure_unchanged_on_disk(&self) -> Result<(), VaultError> {
        if file_stamp(&vault_file_path(&self.usb_root))? == self.disk_stamp {
            Ok(())
        } else {
            Err(VaultError::ChangedOnDisk)
        }
    }

    /// Keep an encrypted copy of the current vault before removing anything.
    fn archive_before(&self, reason: &str) -> Result<(), VaultError> {
        self.ensure_unchanged_on_disk()?;
        archive_file(&self.usb_root, &vault_file_path(&self.usb_root), reason)
    }

    /// Make `vault.p2k.bak` an exact copy of the just-written vault (best effort:
    /// the primary is already committed at this point).
    fn mirror_backup(&self) {
        let result = fs::read(vault_file_path(&self.usb_root))
            .and_then(|raw| write_atomic(&vault_backup_path(&self.usb_root), &raw));
        if let Err(err) = result {
            warn!(error = %err, "could not refresh vault.p2k.bak");
        }
    }

    fn save_internal(&mut self, snapshot_rollback: bool) -> Result<(), VaultError> {
        self.ensure_unchanged_on_disk()?;
        let dir = pass2key_dir(&self.usb_root);
        create_private_dir(&dir)?;

        let mut plaintext = Zeroizing::new(Vec::new());
        ciborium::into_writer(&self.payload, &mut *plaintext)
            .map_err(|err| VaultError::Encoding(err.to_string()))?;

        let header = VaultHeader {
            version: self.format_version,
            cipher_id: CIPHER_XCHACHA20_POLY1305,
            kdf_id: KDF_ARGON2ID,
            kdf_params: self.kdf_params,
            salt: self.salt,
            nonce: random_bytes::<NONCE_LEN>(),
        };
        let header_bytes = header.to_bytes();

        let mut envelope =
            Vec::with_capacity(VAULT_HEADER_LEN + V2_PW_SLOT_LEN + 1 + V2_REC_SLOT_LEN);
        envelope.extend_from_slice(&header_bytes);
        let payload_key: &[u8; KEY_LEN] = if self.format_version == VAULT_FORMAT_VERSION_V2 {
            let pw_wrap_nonce = random_bytes::<NONCE_LEN>();
            let pw_wrapped = encrypt_xchacha20_poly1305(
                &self.kek,
                &pw_wrap_nonce,
                AAD_V2_PW_SLOT,
                self.master_key.as_slice(),
            )?;
            envelope.extend_from_slice(&pw_wrap_nonce);
            envelope.extend_from_slice(&pw_wrapped);
            if let Some(ref rec) = self.recovery_slot {
                envelope.push(1);
                envelope.extend_from_slice(&rec.salt);
                envelope.extend_from_slice(&rec.wrap_nonce);
                envelope.extend_from_slice(&rec.wrapped_mk);
            } else {
                envelope.push(0);
            }
            &self.master_key
        } else {
            &self.kek
        };

        let ciphertext =
            encrypt_xchacha20_poly1305(payload_key, &header.nonce, &envelope, &plaintext)?;

        let vpath = vault_file_path(&self.usb_root);
        let bak_path = vault_backup_path(&self.usb_root);
        let tmp_path = dir.join("vault.p2k.tmp");

        {
            let mut tmp = open_private_write(&tmp_path)?;
            tmp.write_all(&envelope)?;
            tmp.write_all(&ciphertext)?;
            tmp.sync_all()?;
        }

        // Snapshot the previous committed vault.p2k into vault.p2k.bak before
        // replacing it so an unexpected USB unplug mid-rename never loses data.
        if snapshot_rollback
            && let Ok(prev_raw) = fs::read(&vpath)
            && prev_raw.len() >= VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN
            && VaultHeader::from_bytes(&prev_raw).is_ok()
        {
            let bak_tmp = dir.join("vault.p2k.bak.tmp");
            if let Ok(mut bf) = open_private_write(&bak_tmp)
                && bf.write_all(&prev_raw).is_ok()
                && bf.sync_all().is_ok()
            {
                drop(bf);
                let _ = fs::rename(&bak_tmp, &bak_path);
            }
        }

        // Atomic replace on POSIX filesystems (and best-effort on FAT32/exFAT).
        fs::rename(&tmp_path, &vpath)?;
        let mut committed = envelope.clone();
        committed.extend_from_slice(&ciphertext);
        self.disk_stamp = Some(sha256(&committed));

        // Explicitly flush both the renamed file, parent directory, and the USB
        // filesystem itself (syncfs on Linux) so FAT32/exFAT allocation tables
        // and directory entries hit physical flash immediately before unplug.
        flush_usb_file(&vpath, &dir);

        debug!(
            path = %vpath.display(),
            bytes = envelope.len() + ciphertext.len(),
            version = self.format_version,
            "saved encrypted pass2key vault atomically"
        );
        Ok(())
    }

    fn save_config(&self) -> Result<(), VaultError> {
        write_config_file(&self.usb_root, &self.config)
    }
}

fn merge_credential_into(
    dest: &mut Vec<StoredCredential>,
    incoming: &StoredCredential,
    added_count: &mut usize,
    updated_count: &mut usize,
) {
    if let Some(existing) = dest
        .iter_mut()
        .find(|c| c.rp_id_hash == incoming.rp_id_hash && c.id == incoming.id)
    {
        let mut changed = false;
        if incoming.sign_count > existing.sign_count {
            existing.sign_count = incoming.sign_count;
            changed = true;
        }
        if incoming.last_used_at_unix > existing.last_used_at_unix {
            existing.last_used_at_unix = incoming.last_used_at_unix;
            changed = true;
        }
        if existing.note.is_none() && incoming.note.is_some() {
            existing.note.clone_from(&incoming.note);
            changed = true;
        }
        if existing.user_name.is_none() && incoming.user_name.is_some() {
            existing.user_name.clone_from(&incoming.user_name);
            changed = true;
        }
        if changed {
            *updated_count += 1;
        }
    } else {
        dest.push(incoming.clone());
        *added_count += 1;
    }
}

fn should_try_backup(vpath: &Path, bpath: &Path, primary_err: &VaultError) -> bool {
    match primary_err {
        VaultError::NotFound(_)
        | VaultError::Corrupted(_)
        | VaultError::Io(_)
        | VaultError::Encoding(_) => true,
        VaultError::Crypto(CryptoError::Decrypt) => {
            // Only fall back on AEAD failure if both files share the same KDF salt
            // (same master-password epoch, indicating ciphertext bit-rot rather than
            // an old password from before password rotation).
            let Ok(v_raw) = fs::read(vpath) else {
                return true;
            };
            let Ok(b_raw) = fs::read(bpath) else {
                return false;
            };
            let Ok(vh) = VaultHeader::from_bytes(&v_raw) else {
                return true;
            };
            let Ok(bh) = VaultHeader::from_bytes(&b_raw) else {
                return false;
            };
            vh.salt == bh.salt
        }
        _ => false,
    }
}

struct OpenedVaultData {
    header: VaultHeader,
    kek: Zeroizing<[u8; KEY_LEN]>,
    master_key: Zeroizing<[u8; KEY_LEN]>,
    recovery_slot: Option<RecoverySlot>,
    payload: VaultPayload,
}

type V2Slots = (
    [u8; NONCE_LEN],
    [u8; WRAPPED_KEY_LEN],
    Option<RecoverySlot>,
    usize,
);

fn parse_v2_slots(raw: &[u8]) -> Result<V2Slots, VaultError> {
    let min_len = VAULT_HEADER_LEN + V2_PW_SLOT_LEN + 1 + MIN_CIPHERTEXT_LEN;
    if raw.len() < min_len {
        return Err(VaultError::Corrupted(
            "v2 vault file truncated before key slots".to_owned(),
        ));
    }
    let pw_off = VAULT_HEADER_LEN;
    let mut pw_nonce = [0u8; NONCE_LEN];
    pw_nonce.copy_from_slice(&raw[pw_off..pw_off + NONCE_LEN]);
    let mut pw_wrapped = [0u8; WRAPPED_KEY_LEN];
    pw_wrapped.copy_from_slice(&raw[pw_off + NONCE_LEN..pw_off + V2_PW_SLOT_LEN]);

    let flag_off = pw_off + V2_PW_SLOT_LEN;
    match raw[flag_off] {
        0 => Ok((pw_nonce, pw_wrapped, None, flag_off + 1)),
        1 => {
            let rec_off = flag_off + 1;
            let env_end = rec_off + V2_REC_SLOT_LEN;
            if raw.len() < env_end + MIN_CIPHERTEXT_LEN {
                return Err(VaultError::Corrupted(
                    "v2 vault file truncated inside recovery slot".to_owned(),
                ));
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&raw[rec_off..rec_off + SALT_LEN]);
            let mut wrap_nonce = [0u8; NONCE_LEN];
            wrap_nonce.copy_from_slice(&raw[rec_off + SALT_LEN..rec_off + SALT_LEN + NONCE_LEN]);
            let mut wrapped_mk = [0u8; WRAPPED_KEY_LEN];
            wrapped_mk.copy_from_slice(&raw[rec_off + SALT_LEN + NONCE_LEN..env_end]);
            Ok((
                pw_nonce,
                pw_wrapped,
                Some(RecoverySlot {
                    salt,
                    wrap_nonce,
                    wrapped_mk,
                }),
                env_end,
            ))
        }
        other => Err(VaultError::Corrupted(format!(
            "invalid v2 recovery slot flag {other}"
        ))),
    }
}

fn decrypt_vault_bytes(
    raw: &[u8],
    password: &[u8],
    cached_kdf: Option<(&[u8; SALT_LEN], KdfParams, &[u8; KEY_LEN])>,
) -> Result<OpenedVaultData, VaultError> {
    if raw.len() < VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN {
        return Err(VaultError::Corrupted(
            "vault file shorter than header + AEAD tag".to_owned(),
        ));
    }
    let header = VaultHeader::from_bytes(&raw[..VAULT_HEADER_LEN])?;
    let kek = if let Some((salt, params, cached_key)) = cached_kdf
        && *salt == header.salt
        && params == header.kdf_params
    {
        Zeroizing::new(*cached_key)
    } else {
        derive_key_argon2id(password, &header.salt, header.kdf_params)?
    };

    if header.version == VAULT_FORMAT_VERSION {
        let header_bytes = &raw[..VAULT_HEADER_LEN];
        let ciphertext = &raw[VAULT_HEADER_LEN..];
        let plaintext = decrypt_xchacha20_poly1305(&kek, &header.nonce, header_bytes, ciphertext)?;
        let payload: VaultPayload = ciborium::from_reader(plaintext.as_slice())
            .map_err(|err| VaultError::Encoding(err.to_string()))?;
        return Ok(OpenedVaultData {
            header,
            master_key: Zeroizing::new(*kek),
            kek,
            recovery_slot: None,
            payload,
        });
    }

    let (pw_nonce, pw_wrapped, recovery_slot, env_len) = parse_v2_slots(raw)?;
    let mk_vec = decrypt_xchacha20_poly1305(&kek, &pw_nonce, AAD_V2_PW_SLOT, &pw_wrapped)?;
    let mk_arr: [u8; KEY_LEN] = mk_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Corrupted("unwrapped master key length mismatch".to_owned()))?;
    let master_key = Zeroizing::new(mk_arr);

    let plaintext =
        decrypt_xchacha20_poly1305(&master_key, &header.nonce, &raw[..env_len], &raw[env_len..])?;
    let payload: VaultPayload = ciborium::from_reader(plaintext.as_slice())
        .map_err(|err| VaultError::Encoding(err.to_string()))?;
    Ok(OpenedVaultData {
        header,
        kek,
        master_key,
        recovery_slot,
        payload,
    })
}

fn decrypt_vault_bytes_with_recovery(
    raw: &[u8],
    normalized_phrase: &[u8],
) -> Result<OpenedVaultData, VaultError> {
    if raw.len() < VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN {
        return Err(VaultError::Corrupted("vault file truncated".to_owned()));
    }
    let header = VaultHeader::from_bytes(&raw[..VAULT_HEADER_LEN])?;
    if header.version != VAULT_FORMAT_VERSION_V2 {
        return Err(VaultError::Corrupted(
            "this vault does not have a 24-word recovery key configured".to_owned(),
        ));
    }
    let (_pw_nonce, _pw_wrapped, recovery_slot, env_len) = parse_v2_slots(raw)?;
    let Some(rec) = recovery_slot else {
        return Err(VaultError::Corrupted(
            "this vault does not have a 24-word recovery key configured".to_owned(),
        ));
    };
    let rec_kek = derive_key_argon2id(normalized_phrase, &rec.salt, header.kdf_params)?;
    let mk_vec =
        decrypt_xchacha20_poly1305(&rec_kek, &rec.wrap_nonce, AAD_V2_REC_SLOT, &rec.wrapped_mk)?;
    let mk_arr: [u8; KEY_LEN] = mk_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Corrupted("unwrapped master key length mismatch".to_owned()))?;
    let master_key = Zeroizing::new(mk_arr);

    let plaintext =
        decrypt_xchacha20_poly1305(&master_key, &header.nonce, &raw[..env_len], &raw[env_len..])?;
    let payload: VaultPayload = ciborium::from_reader(plaintext.as_slice())
        .map_err(|err| VaultError::Encoding(err.to_string()))?;
    Ok(OpenedVaultData {
        header,
        kek: Zeroizing::new([0u8; KEY_LEN]),
        master_key,
        recovery_slot: Some(rec),
        payload,
    })
}

fn decrypt_vault_file(
    path: &Path,
    password: &[u8],
    cached_kdf: Option<(&[u8; SALT_LEN], KdfParams, &[u8; KEY_LEN])>,
) -> Result<OpenedVaultData, VaultError> {
    let meta = fs::metadata(path).map_err(|_| VaultError::NotFound(path.to_path_buf()))?;
    if !meta.is_file() {
        return Err(VaultError::NotFound(path.to_path_buf()));
    }
    if meta.len() > MAX_VAULT_FILE_BYTES {
        return Err(VaultError::Corrupted(format!(
            "vault file exceeds maximum allowed size ({} bytes)",
            meta.len()
        )));
    }
    let raw = fs::read(path)?;
    decrypt_vault_bytes(&raw, password, cached_kdf)
}

fn write_config_file(usb_root: &Path, config: &VaultConfig) -> Result<(), VaultError> {
    let dir = pass2key_dir(usb_root);
    fs::create_dir_all(&dir)?;
    let cpath = config_file_path(usb_root);
    let toml_str =
        toml::to_string_pretty(config).map_err(|e| VaultError::Encoding(e.to_string()))?;
    write_atomic(&cpath, toml_str.as_bytes())?;
    Ok(())
}

/// Write-to-temp, fsync, rename: `path` is always either the old or new content.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = open_private_write(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    flush_usb_file(path, parent);
    Ok(())
}

fn file_stamp(path: &Path) -> Result<Option<[u8; 32]>, std::io::Error> {
    match fs::read(path) {
        Ok(raw) => Ok(Some(sha256(&raw))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Copy `source` (if it exists) to `.pass2key/history/` under a unique name.
fn archive_file(usb_root: &Path, source: &Path, reason: &str) -> Result<(), VaultError> {
    let raw = match fs::read(source) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let dir = pass2key_dir(usb_root).join(HISTORY_DIRNAME);
    create_private_dir(&dir)?;
    let suffix = encode_hex(&random_bytes::<4>());
    write_atomic(
        &dir.join(format!("vault-{}-{reason}-{suffix}.p2k", now_unix())),
        &raw,
    )?;
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Best-effort 0700 on POSIX filesystems (FAT32/exFAT ignore chmod).
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_private_write(path: &Path) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Flush file data, directory metadata, and (on Linux) the removable USB
/// filesystem via `syncfs(2)` so FAT32/exFAT renames survive immediate unplug.
fn flush_usb_file(file_path: &Path, dir_path: &Path) {
    if let Ok(f) = File::open(file_path) {
        let _ = f.sync_all();
        #[cfg(target_os = "linux")]
        {
            let _ = nix::unistd::syncfs(&f);
        }
    }
    if let Ok(d) = File::open(dir_path) {
        let _ = d.sync_all();
        #[cfg(target_os = "linux")]
        {
            let _ = nix::unistd::syncfs(&d);
        }
    }
}

fn load_config(usb_root: &Path) -> Result<VaultConfig, VaultError> {
    let cpath = config_file_path(usb_root);
    let text = fs::read_to_string(cpath)?;
    toml::from_str(&text).map_err(|err| VaultError::Encoding(err.to_string()))
}

/// Current UNIX timestamp in seconds.
#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use pass2key_crypto::Es256KeyPair;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nonce = random_bytes::<8>();
        let dir = std::env::temp_dir().join(format!("pass2key-test-{name}-{}", hex::encode(nonce)));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn init_save_reopen_portability_and_wrong_password_rejection() {
        let dir_a = temp_dir("vault-a");
        let dir_b = temp_dir("vault-b");

        let mut vault = UnlockedVault::init(
            &dir_a,
            b"super-secret-passphrase",
            Some("Test USB".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init vault");

        assert!(has_vault(&dir_a));
        // Ensure config.toml contains no secrets.
        let cfg_text = fs::read_to_string(config_file_path(&dir_a)).expect("read config");
        assert!(cfg_text.contains("Test USB"));
        assert!(!cfg_text.contains("super-secret-passphrase"));

        let kp = Es256KeyPair::generate();
        let cred = StoredCredential {
            id: random_bytes::<32>().to_vec(),
            rp_id: "example.com".to_owned(),
            rp_name: Some("Example".to_owned()),
            rp_id_hash: sha256(b"example.com"),
            user_id: b"user-1".to_vec(),
            user_name: Some("alice@example.com".to_owned()),
            user_display_name: Some("Alice".to_owned()),
            note: None,
            algorithm: CredentialAlgorithm::Es256,
            private_key: *kp.private_bytes(),
            hmac_secret: None,
            discoverable: true,
            sign_count: 0,
            created_at_unix: now_unix(),
            last_used_at_unix: None,
        };
        let cred_id = cred.id.clone();
        vault.add_credential(cred).expect("add cred");
        let count = vault.increment_sign_count(&cred_id).expect("inc signCount");
        assert_eq!(count, 1);
        drop(vault);

        // Copy .pass2key to a completely different directory to verify portability.
        fs::create_dir_all(pass2key_dir(&dir_b)).expect("mkdir b");
        fs::copy(vault_file_path(&dir_a), vault_file_path(&dir_b)).expect("copy vault");
        fs::copy(config_file_path(&dir_a), config_file_path(&dir_b)).expect("copy config");

        // Wrong password must fail authentication.
        assert!(UnlockedVault::open(&dir_b, b"wrong-password").is_err());

        // Correct password decrypts identically on the copied vault.
        let reopened = UnlockedVault::open(&dir_b, b"super-secret-passphrase").expect("reopen");
        assert_eq!(reopened.credential_count(), 1);
        let found = reopened.find_credentials(&sha256(b"example.com"), None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].sign_count, 1);
        assert_eq!(found[0].user_name.as_deref(), Some("alice@example.com"));

        // Corrupting a single header byte must fail AEAD AAD check.
        let mut raw = fs::read(vault_file_path(&dir_b)).expect("read raw");
        raw[52] ^= 0xFF; // flip nonce byte
        fs::write(vault_file_path(&dir_b), &raw).expect("write corrupted");
        assert!(UnlockedVault::open(&dir_b, b"super-secret-passphrase").is_err());

        // Maliciously inflated KDF m_cost (4 GiB DoS attempt) must be rejected before Argon2 runs.
        raw[8..12].copy_from_slice(&4_000_000u32.to_le_bytes());
        assert!(VaultHeader::from_bytes(&raw).is_err());

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn pin_retries_password_rotation_and_encrypted_backup_restore() {
        let dir_src = temp_dir("backup-src");
        let dir_dst = temp_dir("backup-dst");
        let backup_file = dir_src.join("vault-backup.p2k");

        let mut vault = UnlockedVault::init(
            &dir_src,
            b"initial-master-pw",
            Some("Primary".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init vault");

        // PIN verification & retry tracking.
        assert!(!vault.has_pin());
        vault.set_pin(b"2468").expect("set pin");
        assert!(vault.has_pin());
        assert_eq!(vault.pin_retries(), MAX_PIN_RETRIES);

        let wrong_hash = hash_pin_left16(b"0000");
        assert_eq!(
            vault.verify_pin_hash(&wrong_hash).expect("wrong pin"),
            PinVerifyOutcome::Invalid {
                retries_left: MAX_PIN_RETRIES - 1
            }
        );
        let right_hash = hash_pin_left16(b"2468");
        assert_eq!(
            vault.verify_pin_hash(&right_hash).expect("right pin"),
            PinVerifyOutcome::Valid
        );
        assert_eq!(vault.pin_retries(), MAX_PIN_RETRIES);

        // Auto-lock config persistence.
        vault.set_auto_lock_secs(60).expect("set auto lock");
        assert_eq!(vault.config().auto_lock_secs, 60);

        // Master password rotation.
        assert!(
            vault
                .change_password(b"wrong-current-pw", b"rotated-master-pw")
                .is_err()
        );
        vault
            .change_password(b"initial-master-pw", b"rotated-master-pw")
            .expect("rotate password");
        drop(vault);

        assert!(UnlockedVault::open(&dir_src, b"initial-master-pw").is_err());
        let reopened = UnlockedVault::open(&dir_src, b"rotated-master-pw").expect("open rotated");
        assert!(reopened.has_pin());
        assert_eq!(reopened.config().auto_lock_secs, 60);
        drop(reopened);

        // Encrypted backup & verified restore.
        let size = create_encrypted_backup(&dir_src, &backup_file).expect("backup");
        assert!(size >= (VAULT_HEADER_LEN + MIN_CIPHERTEXT_LEN) as u64);

        // Wrong password must fail without creating a vault in dir_dst.
        assert!(restore_encrypted_backup(&backup_file, &dir_dst, b"bad-pw", None).is_err());
        assert!(!has_vault(&dir_dst));

        let restored = restore_encrypted_backup(
            &backup_file,
            &dir_dst,
            b"rotated-master-pw",
            Some("Restored".to_owned()),
        )
        .expect("restore");
        assert!(restored.has_pin());
        assert_eq!(restored.config().label, "Restored");

        let _ = fs::remove_dir_all(&dir_src);
        let _ = fs::remove_dir_all(&dir_dst);
    }

    #[test]
    fn ed25519_hmac_secret_rollback_recovery_and_reset() {
        let dir = temp_dir("ed25519-bak");
        let mut vault = UnlockedVault::init(
            &dir,
            b"recovery-pw",
            Some("Backup Test".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init");

        let kp = pass2key_crypto::Ed25519KeyPair::generate();
        let secret = random_bytes::<32>();
        let cred = StoredCredential {
            id: random_bytes::<32>().to_vec(),
            rp_id: "ssh:server.internal".to_owned(),
            rp_name: Some("SSH".to_owned()),
            rp_id_hash: sha256(b"ssh:server.internal"),
            user_id: b"root".to_vec(),
            user_name: Some("root@server".to_owned()),
            user_display_name: Some("Root".to_owned()),
            note: Some("Production SSH".to_owned()),
            algorithm: CredentialAlgorithm::Ed25519,
            private_key: *kp.private_bytes(),
            hmac_secret: Some(secret),
            discoverable: true,
            sign_count: 0,
            created_at_unix: now_unix(),
            last_used_at_unix: None,
        };
        let cred_id = cred.id.clone();
        vault.add_credential(cred).expect("add ed25519 cred");
        // Second save ensures vault.p2k.bak contains the credential too.
        vault.increment_sign_count(&cred_id).expect("inc signCount");
        vault
            .update_credential_user(
                &cred_id,
                b"root",
                Some("admin@server".to_owned()),
                Some("Admin".to_owned()),
            )
            .expect("update user");
        drop(vault);

        assert!(vault_backup_path(&dir).is_file());

        // Corrupt the primary vault.p2k to simulate an interrupted USB unplug.
        fs::write(vault_file_path(&dir), b"P2KVtruncated").expect("corrupt primary");

        let ver = verify_vault_integrity(&dir, b"recovery-pw").expect("verify via bak");
        assert!(ver.recovered_from_backup);
        assert!(ver.has_rollback_backup);
        assert_eq!(ver.credential_count, 1);

        // Opening automatically recovers from vault.p2k.bak and heals vault.p2k.
        let mut recovered = UnlockedVault::open(&dir, b"recovery-pw").expect("auto recover");
        let list = recovered.discoverable_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].algorithm, CredentialAlgorithm::Ed25519);
        assert_eq!(list[0].hmac_secret, Some(secret));
        assert_eq!(list[0].sign_count, 1);

        // Factory reset clears credentials and PIN.
        recovered.set_pin(b"1234").expect("set pin");
        assert!(recovered.has_pin());
        recovered.reset_vault().expect("reset");
        assert_eq!(recovered.credential_count(), 0);
        assert!(!recovered.has_pin());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_edit_and_bidirectional_usb_vault_sync() {
        let dir_a = temp_dir("sync-a");
        let dir_b = temp_dir("sync-b");

        let mut vault_a = UnlockedVault::init(
            &dir_a,
            b"sync-master-pw",
            Some("USB A".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init a");

        let kp1 = Es256KeyPair::generate();
        let cred1_id = random_bytes::<32>().to_vec();
        vault_a
            .add_credential(StoredCredential {
                id: cred1_id.clone(),
                rp_id: "github.com".to_owned(),
                rp_name: Some("GitHub".to_owned()),
                rp_id_hash: sha256(b"github.com"),
                user_id: b"u1".to_vec(),
                user_name: Some("dev@example.com".to_owned()),
                user_display_name: None,
                note: None,
                algorithm: CredentialAlgorithm::Es256,
                private_key: *kp1.private_bytes(),
                hmac_secret: None,
                discoverable: true,
                sign_count: 2,
                created_at_unix: now_unix(),
                last_used_at_unix: Some(1_700_000_000),
            })
            .expect("add cred1");

        // Update metadata (user_name + note).
        let id_hex = encode_hex(&cred1_id);
        assert!(
            vault_a
                .update_credential_metadata(
                    &id_hex[..12],
                    Some("dev-work@example.com".to_owned()),
                    Some("Work GitHub".to_owned()),
                )
                .expect("update metadata")
        );
        assert_eq!(
            vault_a.list_credentials()[0].note.as_deref(),
            Some("Work GitHub")
        );

        // First sync initializes dir_b and copies cred1.
        let r1 = vault_a
            .sync_with_target(&dir_b, b"sync-master-pw")
            .expect("sync 1");
        assert!(r1.target_initialized);
        assert_eq!(r1.added_to_target, 1);
        assert_eq!(r1.added_to_source, 0);

        // Modify dir_b independently: add cred2 and advance cred1 sign_count to 5.
        {
            let mut vault_b = UnlockedVault::open(&dir_b, b"sync-master-pw").expect("open b");
            let kp2 = pass2key_crypto::Ed25519KeyPair::generate();
            vault_b
                .add_credential(StoredCredential {
                    id: random_bytes::<32>().to_vec(),
                    rp_id: "google.com".to_owned(),
                    rp_name: Some("Google".to_owned()),
                    rp_id_hash: sha256(b"google.com"),
                    user_id: b"u2".to_vec(),
                    user_name: Some("me@gmail.com".to_owned()),
                    user_display_name: None,
                    note: Some("Personal".to_owned()),
                    algorithm: CredentialAlgorithm::Ed25519,
                    private_key: *kp2.private_bytes(),
                    hmac_secret: None,
                    discoverable: true,
                    sign_count: 1,
                    created_at_unix: now_unix(),
                    last_used_at_unix: None,
                })
                .expect("add cred2");
            for _ in 0..3 {
                vault_b.increment_sign_count(&cred1_id).expect("inc b");
            }
        }

        // Second sync merges google.com back into A and raises A's github sign_count to 5!
        let r2 = vault_a
            .sync_with_target(&dir_b, b"sync-master-pw")
            .expect("sync 2");
        assert!(!r2.target_initialized);
        assert_eq!(r2.added_to_source, 1);
        assert_eq!(r2.updated_on_source, 1);
        assert_eq!(vault_a.credential_count(), 2);
        assert_eq!(vault_a.current_sign_count(&cred1_id), Some(5));

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn optional_24_word_recovery_kit_unlock_reset_and_revocation() {
        let dir = temp_dir("recovery-v2");
        let mut vault = UnlockedVault::init(
            &dir,
            b"original-master-pw",
            Some("Recovery Vault".to_owned()),
            KdfParams::fast_for_tests(),
        )
        .expect("init v1");
        assert!(!vault.has_recovery_key());

        let kp = Es256KeyPair::generate();
        vault
            .add_credential(StoredCredential {
                id: random_bytes::<32>().to_vec(),
                rp_id: "github.com".to_owned(),
                rp_name: Some("GitHub".to_owned()),
                rp_id_hash: sha256(b"github.com"),
                user_id: b"u1".to_vec(),
                user_name: Some("alice@example.com".to_owned()),
                user_display_name: None,
                note: Some("Primary".to_owned()),
                algorithm: CredentialAlgorithm::Es256,
                private_key: *kp.private_bytes(),
                hmac_secret: None,
                discoverable: true,
                sign_count: 3,
                created_at_unix: now_unix(),
                last_used_at_unix: None,
            })
            .expect("add cred");

        let phrase = vault.enable_recovery_key().expect("enable recovery");
        assert!(vault.has_recovery_key());
        assert_eq!(phrase.split_whitespace().count(), 24);
        drop(vault);

        let opened = UnlockedVault::open(&dir, b"original-master-pw").expect("open v2");
        assert!(opened.has_recovery_key());
        assert_eq!(opened.credential_count(), 1);
        drop(opened);

        let recovered = UnlockedVault::recover_with_phrase(&dir, &phrase, b"brand-new-master-pw")
            .expect("recover with phrase");
        assert_eq!(recovered.credential_count(), 1);
        assert_eq!(
            recovered.list_credentials()[0].note.as_deref(),
            Some("Primary")
        );
        drop(recovered);

        assert!(UnlockedVault::open(&dir, b"original-master-pw").is_err());
        let mut reopened = UnlockedVault::open(&dir, b"brand-new-master-pw").expect("open new pw");

        reopened.disable_recovery_key().expect("disable recovery");
        assert!(!reopened.has_recovery_key());
        drop(reopened);
        assert!(
            UnlockedVault::recover_with_phrase(&dir, &phrase, b"attacker-pw").is_err(),
            "revoked recovery phrase must be rejected"
        );
        let final_open = UnlockedVault::open(&dir, b"brand-new-master-pw").expect("still works");
        assert_eq!(final_open.credential_count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    const PW: &[u8] = b"super-secret-passphrase";

    fn new_vault(name: &str) -> (PathBuf, UnlockedVault) {
        let dir = temp_dir(name);
        let vault = UnlockedVault::init(&dir, PW, None, KdfParams::fast_for_tests()).expect("init");
        (dir, vault)
    }

    fn test_credential(user: &[u8]) -> StoredCredential {
        StoredCredential {
            id: random_bytes::<32>().to_vec(),
            rp_id: "example.com".to_owned(),
            rp_name: None,
            rp_id_hash: sha256(b"example.com"),
            user_id: user.to_vec(),
            user_name: None,
            user_display_name: None,
            note: None,
            algorithm: CredentialAlgorithm::Es256,
            private_key: *Es256KeyPair::generate().private_bytes(),
            hmac_secret: None,
            discoverable: true,
            sign_count: 0,
            created_at_unix: now_unix(),
            last_used_at_unix: None,
        }
    }

    fn history_files(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(pass2key_dir(dir).join(HISTORY_DIRNAME))
            .map(|d| d.map(|e| e.expect("entry").path()).collect())
            .unwrap_or_default()
    }

    #[test]
    fn init_never_overwrites_a_lone_rollback_copy() {
        let (dir, mut vault) = new_vault("lone-bak");
        vault.add_credential(test_credential(b"u")).expect("add");
        drop(vault);
        fs::rename(vault_file_path(&dir), vault_backup_path(&dir)).expect("simulate crash");
        let again = UnlockedVault::init(&dir, b"other", None, KdfParams::fast_for_tests());
        assert!(matches!(again, Err(VaultError::AlreadyExists(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_session_refuses_to_overwrite_newer_data() {
        let (dir, mut first) = new_vault("stale");
        let mut second = UnlockedVault::open(&dir, PW).expect("second session");
        second.add_credential(test_credential(b"b")).expect("add");
        let result = first.add_credential(test_credential(b"a"));
        assert!(matches!(result, Err(VaultError::ChangedOnDisk)));
        assert_eq!(first.credential_count(), 0, "failed write is rolled back");
        let reopened = UnlockedVault::open(&dir, PW).expect("reopen");
        assert_eq!(reopened.credential_count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn destructive_operations_keep_an_encrypted_copy() {
        let (dir, mut vault) = new_vault("history");
        let cred = test_credential(b"u");
        let id = cred.id.clone();
        vault.add_credential(cred).expect("add");
        assert_eq!(history_files(&dir), Vec::<PathBuf>::new());
        vault.remove_credential_by_id(&id).expect("delete");
        assert_eq!(history_files(&dir).len(), 1);
        vault.add_credential(test_credential(b"u")).expect("add");
        vault.reset_vault().expect("reset");
        assert_eq!(history_files(&dir).len(), 2);
        assert!(vault_backup_path(&dir).is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_over_an_existing_vault_archives_it() {
        let (source, _v) = new_vault("restore-src");
        let backup = source.join("export.p2k");
        create_encrypted_backup(&source, &backup).expect("export");
        let (target, mut existing) = new_vault("restore-dst");
        existing
            .add_credential(test_credential(b"keep"))
            .expect("add");
        let original = fs::read(vault_file_path(&target)).expect("read");
        restore_encrypted_backup(&backup, &target, PW, None).expect("restore");
        assert!(
            history_files(&target)
                .iter()
                .any(|f| fs::read(f).expect("read") == original)
        );
        let _ = fs::remove_dir_all(&source);
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn password_change_leaves_a_backup_under_the_new_password() {
        let (dir, mut vault) = new_vault("rotate");
        vault
            .change_password(PW, b"a-brand-new-passphrase")
            .expect("change");
        assert_eq!(
            fs::read(vault_file_path(&dir)).expect("primary"),
            fs::read(vault_backup_path(&dir)).expect("backup")
        );
        UnlockedVault::open(&dir, b"a-brand-new-passphrase").expect("open");
        let _ = fs::remove_dir_all(&dir);
    }
}
