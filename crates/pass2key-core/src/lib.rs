//! Platform-independent core types, identifiers, and constants for `pass2key`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unique Authenticator Attestation GUID (AAGUID) for `pass2key`.
///
/// This is a dedicated v4 UUID (`7a9e41c3-8b2f-4d6a-915c-3e7204d8f619`) that
/// truthfully identifies `pass2key` as a software authenticator without
/// impersonating any certified hardware vendor.
pub const PASS2KEY_AAGUID: [u8; 16] = [
    0x7a, 0x9e, 0x41, 0xc3, 0x8b, 0x2f, 0x4d, 0x6a, 0x91, 0x5c, 0x3e, 0x72, 0x04, 0xd8, 0xf6, 0x19,
];

/// Default maximum CTAP2 message size advertised by `authenticatorGetInfo`.
pub const DEFAULT_MAX_MSG_SIZE: u32 = 1200;

/// Default USB Vendor ID for the virtual UHID device.
///
/// Uses the open-source `pid.codes` VID (`0x1209`) with a development PID so
/// `pass2key` never impersonates a commercial certified FIDO2 vendor.
pub const DEFAULT_USB_VENDOR_ID: u32 = 0x1209;

/// Development USB Product ID under `0x1209`.
pub const DEFAULT_USB_PRODUCT_ID: u32 = 0x0001;

/// Virtual device version reported over UHID.
pub const DEFAULT_DEVICE_VERSION: u32 = 0x0001;

/// Identity metadata advertised by the virtual HID authenticator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    /// Human-readable device name exposed to the OS and `libfido2`.
    pub name: String,
    /// Physical location string exposed via UHID.
    pub phys: String,
    /// Unique device string exposed via UHID.
    pub uniq: String,
    /// USB Vendor ID.
    pub vendor_id: u32,
    /// USB Product ID.
    pub product_id: u32,
    /// Device release version.
    pub version: u32,
}

impl Default for DeviceIdentity {
    fn default() -> Self {
        Self {
            name: "pass2key Virtual FIDO2".to_owned(),
            phys: "pass2key/uhid0".to_owned(),
            uniq: "pass2key-v1".to_owned(),
            vendor_id: DEFAULT_USB_VENDOR_ID,
            product_id: DEFAULT_USB_PRODUCT_ID,
            version: DEFAULT_DEVICE_VERSION,
        }
    }
}

/// Core domain errors shared across `pass2key` crates.
#[derive(Debug, Error)]
pub enum CoreError {
    /// An invalid configuration or parameter value was supplied.
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),
}

/// Apply OS-level process memory hardening for a software authenticator.
///
/// On Linux, disables core dumps (`RLIMIT_CORE = 0`), marks the process
/// non-dumpable (`PR_SET_DUMPABLE = 0`) to block non-root `ptrace` attachment,
/// and attempts `mlockall(MCL_CURRENT | MCL_FUTURE)` best-effort to keep
/// unlocked secret material out of swap when `RLIMIT_MEMLOCK` permits.
pub fn harden_process_memory() {
    #[cfg(target_os = "linux")]
    {
        let _ = nix::sys::prctl::set_dumpable(false);
        let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
        let _ = nix::sys::mman::mlockall(
            nix::sys::mman::MlockAllFlags::MCL_CURRENT | nix::sys::mman::MlockAllFlags::MCL_FUTURE,
        );
    }
}

/// Format an AAGUID byte array in canonical UUID hyphenated form.
#[must_use]
pub fn format_aaguid(aaguid: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        aaguid[0],
        aaguid[1],
        aaguid[2],
        aaguid[3],
        aaguid[4],
        aaguid[5],
        aaguid[6],
        aaguid[7],
        aaguid[8],
        aaguid[9],
        aaguid[10],
        aaguid[11],
        aaguid[12],
        aaguid[13],
        aaguid[14],
        aaguid[15],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aaguid_formats_as_uuid_v4() {
        let formatted = format_aaguid(&PASS2KEY_AAGUID);
        assert_eq!(formatted, "7a9e41c3-8b2f-4d6a-915c-3e7204d8f619");
        // Verify RFC 4122 version 4 and variant bits.
        assert_eq!(PASS2KEY_AAGUID[6] >> 4, 4);
        assert_eq!(PASS2KEY_AAGUID[8] >> 6, 0b10);
    }
}
