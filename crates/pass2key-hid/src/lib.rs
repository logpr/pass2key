//! CTAPHID transport layer and Linux UHID virtual FIDO2 device implementation.

pub mod ctaphid;
pub mod descriptor;

#[cfg(target_os = "linux")]
pub mod session;
#[cfg(target_os = "linux")]
pub mod uhid;

pub use ctaphid::{
    BROADCAST_CID, CAPABILITY_CBOR, CAPABILITY_NMSG, CAPABILITY_WINK, CtapHidCommand,
    CtapHidDevice, CtapHidError, FramingError, KeepAliveStatus, MAX_PAYLOAD_LEN,
    PASS2KEY_CAPABILITIES, TRANSACTION_TIMEOUT, encode_error, encode_keepalive, encode_message,
};
pub use descriptor::{FIDO_REPORT_DESCRIPTOR, HID_REPORT_SIZE};
