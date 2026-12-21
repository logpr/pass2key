//! Standard FIDO Alliance HID Report Descriptor.

/// Standard CTAPHID report payload size in bytes (full-speed USB HID packet).
pub const HID_REPORT_SIZE: usize = 64;

/// FIDO Alliance HID Usage Page (`0xF1D0`).
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;

/// FIDO Alliance U2F/CTAP HID Authenticator Usage (`0x01`).
pub const FIDO_USAGE_AUTHENTICATOR: u8 = 0x01;

/// Standard 34-byte FIDO Alliance HID Report Descriptor.
///
/// Advertises Usage Page `0xF1D0`, Usage `0x01`, with unnumbered 64-byte Input
/// (`0x20`) and Output (`0x21`) reports. Linux `systemd-udevd` (`fido_id`),
/// `libfido2`, Chromium, and Firefox all match this descriptor to discover
/// native FIDO2 HID authenticators.
pub const FIDO_REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance, 0xF1D0)
    0x09, 0x01, //       Usage (FIDO HID Authenticator Device, 0x01)
    0xA1, 0x01, //       Collection (Application)
    0x09, 0x20, //         Usage (Input Report Data, 0x20)
    0x15, 0x00, //         Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //         Report Size (8 bits)
    0x95, 0x40, //         Report Count (64 bytes)
    0x81, 0x02, //         Input (Data, Var, Abs)
    0x09, 0x21, //         Usage (Output Report Data, 0x21)
    0x15, 0x00, //         Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //         Report Size (8 bits)
    0x95, 0x40, //         Report Count (64 bytes)
    0x91, 0x02, //         Output (Data, Var, Abs)
    0xC0, //             End Collection
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fido_report_descriptor_matches_standard_header_and_size() {
        assert_eq!(FIDO_REPORT_DESCRIPTOR.len(), 34);
        // Usage Page (0xF1D0, little-endian)
        assert_eq!(&FIDO_REPORT_DESCRIPTOR[0..3], &[0x06, 0xD0, 0xF1]);
        // Usage (0x01)
        assert_eq!(&FIDO_REPORT_DESCRIPTOR[3..5], &[0x09, 0x01]);
        // End Collection
        assert_eq!(FIDO_REPORT_DESCRIPTOR[33], 0xC0);
    }
}
