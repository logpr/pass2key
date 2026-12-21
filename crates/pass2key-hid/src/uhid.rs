//! Zero-`unsafe` Linux UHID (`/dev/uhid`) virtual HID device backend.
//!
//! Wire structures match `/usr/include/linux/uhid.h` byte-for-byte using explicit
//! little-endian encoding, avoiding `unsafe` transmutation of packed C unions.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use pass2key_core::DeviceIdentity;
use thiserror::Error;
use tracing::{debug, trace, warn};

use crate::descriptor::{FIDO_REPORT_DESCRIPTOR, HID_REPORT_SIZE};

/// Default Linux UHID character device path.
pub const UHID_DEVICE_PATH: &str = "/dev/uhid";

/// `BUS_USB` from `<linux/input.h>`.
const BUS_USB: u16 = 0x0003;

/// `UHID_DATA_MAX` / `HID_MAX_DESCRIPTOR_SIZE` from `<linux/uhid.h>` and `<linux/hid.h>`.
const UHID_DATA_MAX: usize = 4096;

/// Exact byte size of `struct uhid_event` on Linux `x86_64`/`arm64` (`4380` bytes).
///
/// `struct uhid_create2_req` is 4372 bytes, while `struct uhid_start_req` is
/// un-packed with 8-byte alignment, rounding the union `u` to 4376 bytes plus
/// the 4-byte `type` prefix = 4380 bytes. Linux `uhid_char_read()` requires
/// callers to pass at least `sizeof(struct uhid_event)` bytes (or it returns
/// `EINVAL`).
pub const UHID_EVENT_SIZE: usize = 4380;

const UHID_DESTROY: u32 = 1;
const UHID_START: u32 = 2;
const UHID_STOP: u32 = 3;
const UHID_OPEN: u32 = 4;
const UHID_CLOSE: u32 = 5;
const UHID_OUTPUT: u32 = 6;
const UHID_GET_REPORT: u32 = 9;
const UHID_GET_REPORT_REPLY: u32 = 10;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_SET_REPORT: u32 = 13;
const UHID_SET_REPORT_REPLY: u32 = 14;

/// `UHID_OUTPUT_REPORT` from `enum uhid_report_type`.
const UHID_OUTPUT_REPORT: u8 = 1;

/// POSIX `EIO` returned for unsupported `GET_REPORT`/`SET_REPORT` requests.
const ERRNO_EIO: u16 = 5;

/// Errors produced by the Linux UHID transport.
#[derive(Debug, Error)]
pub enum UhidError {
    /// Could not open `/dev/uhid` (often missing permissions or kernel module).
    #[error("failed to open {path}: {source}")]
    Open {
        /// Path attempted.
        path: String,
        /// Underlying OS I/O error.
        source: io::Error,
    },
    /// Failed to write a UHID event to the kernel.
    #[error("UHID write failed: {0}")]
    Write(#[source] io::Error),
    /// Failed to read a UHID event from the kernel.
    #[error("UHID read failed: {0}")]
    Read(#[source] io::Error),
    /// Polling `/dev/uhid` failed.
    #[error("UHID poll failed: {0}")]
    Poll(#[source] nix::errno::Errno),
    /// Device configuration exceeds UHID field limits.
    #[error("invalid UHID configuration: {0}")]
    InvalidConfig(String),
}

/// Decoded kernel-to-userspace UHID event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UhidEvent {
    /// Kernel started the HID device (`dev_flags` bitmask).
    Start { dev_flags: u64 },
    /// Kernel stopped the HID device.
    Stop,
    /// A client opened the corresponding `/dev/hidrawN` node.
    Open,
    /// A client closed the corresponding `/dev/hidrawN` node.
    Close,
    /// Outbound 64-byte CTAPHID packet written by a client to `/dev/hidrawN`.
    OutputPacket([u8; HID_REPORT_SIZE]),
    /// Malformed or non-CTAPHID output report (ignored after logging).
    OutputIgnored { rtype: u8, size: u16 },
    /// Kernel requested a `GET_REPORT` reply with request ID `id`.
    GetReport { id: u32, rnum: u8, rtype: u8 },
    /// Kernel requested a `SET_REPORT` reply with request ID `id`.
    SetReport { id: u32, rnum: u8, rtype: u8 },
    /// Unrecognized UHID event type.
    Unknown(u32),
}

/// Active Linux UHID virtual FIDO2 device handle.
///
/// Automatically sends `UHID_DESTROY` on drop so the virtual `/dev/hidrawN`
/// device is cleanly removed from the kernel on shutdown.
#[derive(Debug)]
pub struct UhidDevice {
    file: File,
    destroyed: bool,
}

impl UhidDevice {
    /// Open `/dev/uhid` and register a virtual FIDO2 HID authenticator.
    pub fn create(identity: &DeviceIdentity) -> Result<Self, UhidError> {
        Self::create_at(
            Path::new(UHID_DEVICE_PATH),
            identity,
            &FIDO_REPORT_DESCRIPTOR,
        )
    }

    /// Open a UHID device node at `path` and register a virtual HID device with
    /// the given `identity` and `report_descriptor`.
    pub fn create_at(
        path: &Path,
        identity: &DeviceIdentity,
        report_descriptor: &[u8],
    ) -> Result<Self, UhidError> {
        let create_buf = encode_create2_event(identity, report_descriptor)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|source| UhidError::Open {
                path: path.display().to_string(),
                source,
            })?;

        file.write_all(&create_buf).map_err(UhidError::Write)?;
        debug!(
            name = %identity.name,
            vendor = format_args!("0x{:04x}", identity.vendor_id),
            product = format_args!("0x{:04x}", identity.product_id),
            "created Linux UHID virtual FIDO2 device"
        );

        Ok(Self {
            file,
            destroyed: false,
        })
    }

    /// Poll `/dev/uhid` for up to `timeout` and read the next kernel event, if any.
    ///
    /// Returns `Ok(None)` if `timeout` elapses or if `poll` is interrupted by `EINTR`.
    pub fn poll_event(&mut self, timeout: Duration) -> Result<Option<UhidEvent>, UhidError> {
        let poll_timeout = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::MAX);
        let mut fds = [PollFd::new(self.file.as_fd(), PollFlags::POLLIN)];

        let ready = match poll(&mut fds, poll_timeout) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => return Ok(None),
            Err(err) => return Err(UhidError::Poll(err)),
        };

        if ready == 0 {
            return Ok(None);
        }

        let mut buf = [0u8; UHID_EVENT_SIZE];
        let n = self.file.read(&mut buf).map_err(UhidError::Read)?;
        if n < 4 {
            return Ok(None);
        }

        let event = decode_kernel_event(&buf[..n]);
        match event {
            UhidEvent::GetReport { id, rnum, rtype } => {
                trace!(id, rnum, rtype, "replying EIO to UHID_GET_REPORT");
                self.write_raw(&encode_get_report_reply(id, ERRNO_EIO))?;
            }
            UhidEvent::SetReport { id, rnum, rtype } => {
                trace!(id, rnum, rtype, "replying EIO to UHID_SET_REPORT");
                self.write_raw(&encode_set_report_reply(id, ERRNO_EIO))?;
            }
            _ => {}
        }

        Ok(Some(event))
    }

    /// Send a 64-byte CTAPHID input report packet to the kernel (`UHID_INPUT2`).
    pub fn send_packet(&mut self, packet: &[u8; HID_REPORT_SIZE]) -> Result<(), UhidError> {
        let buf = encode_input2_event(packet);
        self.write_raw(&buf)
    }

    /// Explicitly destroy the UHID device. Safe to call multiple times.
    pub fn destroy(&mut self) -> Result<(), UhidError> {
        if self.destroyed {
            return Ok(());
        }
        self.destroyed = true;
        let buf = encode_destroy_event();
        self.write_raw(&buf)?;
        debug!("destroyed Linux UHID virtual FIDO2 device");
        Ok(())
    }

    fn write_raw(&mut self, buf: &[u8]) -> Result<(), UhidError> {
        self.file.write_all(buf).map_err(UhidError::Write)
    }
}

impl Drop for UhidDevice {
    fn drop(&mut self) {
        if let Err(err) = self.destroy() {
            warn!(error = %err, "failed to send UHID_DESTROY on drop");
        }
    }
}

/// Write a NUL-terminated UTF-8 string into a fixed-size UHID byte array.
fn write_c_string(dst: &mut [u8], value: &str, field: &str) -> Result<(), UhidError> {
    let bytes = value.as_bytes();
    if bytes.len() >= dst.len() {
        return Err(UhidError::InvalidConfig(format!(
            "{field} exceeds maximum {} bytes",
            dst.len() - 1
        )));
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    dst[bytes.len()] = 0;
    Ok(())
}

/// Serialize a `UHID_CREATE2` event matching `struct uhid_event` in `<linux/uhid.h>`.
pub fn encode_create2_event(
    identity: &DeviceIdentity,
    report_descriptor: &[u8],
) -> Result<[u8; UHID_EVENT_SIZE], UhidError> {
    if report_descriptor.is_empty() || report_descriptor.len() > UHID_DATA_MAX {
        return Err(UhidError::InvalidConfig(format!(
            "report descriptor length {} out of range 1..={UHID_DATA_MAX}",
            report_descriptor.len()
        )));
    }

    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_CREATE2.to_le_bytes());
    write_c_string(&mut buf[4..132], &identity.name, "name")?;
    write_c_string(&mut buf[132..196], &identity.phys, "phys")?;
    write_c_string(&mut buf[196..260], &identity.uniq, "uniq")?;

    let rd_size = u16::try_from(report_descriptor.len())
        .map_err(|_| UhidError::InvalidConfig("report descriptor too large".to_owned()))?;
    buf[260..262].copy_from_slice(&rd_size.to_le_bytes());
    buf[262..264].copy_from_slice(&BUS_USB.to_le_bytes());
    buf[264..268].copy_from_slice(&identity.vendor_id.to_le_bytes());
    buf[268..272].copy_from_slice(&identity.product_id.to_le_bytes());
    buf[272..276].copy_from_slice(&identity.version.to_le_bytes());
    // country = 0 (offset 276..280 already zeroed)
    buf[280..280 + report_descriptor.len()].copy_from_slice(report_descriptor);
    Ok(buf)
}

/// Serialize a `UHID_INPUT2` event carrying a 64-byte CTAPHID packet.
#[must_use]
pub fn encode_input2_event(packet: &[u8; HID_REPORT_SIZE]) -> [u8; 6 + HID_REPORT_SIZE] {
    let mut buf = [0u8; 6 + HID_REPORT_SIZE];
    buf[0..4].copy_from_slice(&UHID_INPUT2.to_le_bytes());
    let size = u16::try_from(HID_REPORT_SIZE).expect("64 fits in u16");
    buf[4..6].copy_from_slice(&size.to_le_bytes());
    buf[6..6 + HID_REPORT_SIZE].copy_from_slice(packet);
    buf
}

/// Serialize a `UHID_DESTROY` event.
#[must_use]
pub fn encode_destroy_event() -> [u8; 4] {
    UHID_DESTROY.to_le_bytes()
}

/// Serialize a `UHID_GET_REPORT_REPLY` event.
#[must_use]
pub fn encode_get_report_reply(id: u32, err: u16) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&UHID_GET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&id.to_le_bytes());
    buf[8..10].copy_from_slice(&err.to_le_bytes());
    // size = 0 at 10..12
    buf
}

/// Serialize a `UHID_SET_REPORT_REPLY` event.
#[must_use]
pub fn encode_set_report_reply(id: u32, err: u16) -> [u8; 10] {
    let mut buf = [0u8; 10];
    buf[0..4].copy_from_slice(&UHID_SET_REPORT_REPLY.to_le_bytes());
    buf[4..8].copy_from_slice(&id.to_le_bytes());
    buf[8..10].copy_from_slice(&err.to_le_bytes());
    buf
}

/// Decode a raw kernel `uhid_event` buffer (short reads are zero-extended per kernel ABI).
#[must_use]
pub fn decode_kernel_event(raw: &[u8]) -> UhidEvent {
    let mut buf = [0u8; UHID_EVENT_SIZE];
    let copy_len = raw.len().min(UHID_EVENT_SIZE);
    buf[..copy_len].copy_from_slice(&raw[..copy_len]);

    let ev_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match ev_type {
        UHID_START => {
            let dev_flags = u64::from_le_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]);
            UhidEvent::Start { dev_flags }
        }
        UHID_STOP => UhidEvent::Stop,
        UHID_OPEN => UhidEvent::Open,
        UHID_CLOSE => UhidEvent::Close,
        UHID_OUTPUT => {
            let size = u16::from_le_bytes([buf[4100], buf[4101]]);
            let rtype = buf[4102];
            if rtype == UHID_OUTPUT_REPORT {
                if usize::from(size) == HID_REPORT_SIZE {
                    let mut pkt = [0u8; HID_REPORT_SIZE];
                    pkt.copy_from_slice(&buf[4..4 + HID_REPORT_SIZE]);
                    return UhidEvent::OutputPacket(pkt);
                }
                // Linux hidraw clients prepend report ID 0x00 for unnumbered reports.
                if usize::from(size) == HID_REPORT_SIZE + 1 && buf[4] == 0x00 {
                    let mut pkt = [0u8; HID_REPORT_SIZE];
                    pkt.copy_from_slice(&buf[5..5 + HID_REPORT_SIZE]);
                    return UhidEvent::OutputPacket(pkt);
                }
            }
            UhidEvent::OutputIgnored { rtype, size }
        }
        UHID_GET_REPORT => {
            let id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            UhidEvent::GetReport {
                id,
                rnum: buf[8],
                rtype: buf[9],
            }
        }
        UHID_SET_REPORT => {
            let id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            UhidEvent::SetReport {
                id,
                rnum: buf[8],
                rtype: buf[9],
            }
        }
        other => UhidEvent::Unknown(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create2_event_matches_linux_uhid_abi_offsets() {
        let id = DeviceIdentity::default();
        let buf = encode_create2_event(&id, &FIDO_REPORT_DESCRIPTOR).expect("encode create2");
        assert_eq!(buf.len(), 4380);
        assert_eq!(
            u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            UHID_CREATE2
        );
        assert!(buf[4..132].starts_with(b"pass2key Virtual FIDO2\0"));
        assert!(buf[132..196].starts_with(b"pass2key/uhid0\0"));
        assert!(buf[196..260].starts_with(b"pass2key-v1\0"));
        assert_eq!(u16::from_le_bytes(buf[260..262].try_into().unwrap()), 34);
        assert_eq!(
            u16::from_le_bytes(buf[262..264].try_into().unwrap()),
            BUS_USB
        );
        assert_eq!(
            u32::from_le_bytes(buf[264..268].try_into().unwrap()),
            id.vendor_id
        );
        assert_eq!(
            u32::from_le_bytes(buf[268..272].try_into().unwrap()),
            id.product_id
        );
        assert_eq!(
            u32::from_le_bytes(buf[272..276].try_into().unwrap()),
            id.version
        );
        assert_eq!(&buf[280..314], &FIDO_REPORT_DESCRIPTOR);
    }

    #[test]
    fn decode_output_handles_raw_64_and_prefixed_65_byte_reports() {
        let mut expected = [0u8; HID_REPORT_SIZE];
        expected[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        expected[4] = 0x86;

        // 64-byte raw report
        let mut raw64 = [0u8; UHID_EVENT_SIZE];
        raw64[0..4].copy_from_slice(&UHID_OUTPUT.to_le_bytes());
        raw64[4..68].copy_from_slice(&expected);
        raw64[4100..4102].copy_from_slice(&64u16.to_le_bytes());
        raw64[4102] = UHID_OUTPUT_REPORT;
        assert_eq!(
            decode_kernel_event(&raw64),
            UhidEvent::OutputPacket(expected)
        );

        // 65-byte report with leading 0x00 report ID
        let mut raw65 = [0u8; UHID_EVENT_SIZE];
        raw65[0..4].copy_from_slice(&UHID_OUTPUT.to_le_bytes());
        raw65[4] = 0x00;
        raw65[5..69].copy_from_slice(&expected);
        raw65[4100..4102].copy_from_slice(&65u16.to_le_bytes());
        raw65[4102] = UHID_OUTPUT_REPORT;
        assert_eq!(
            decode_kernel_event(&raw65),
            UhidEvent::OutputPacket(expected)
        );
    }

    #[test]
    fn input2_event_encodes_64_byte_packet() {
        let pkt = [0xAAu8; HID_REPORT_SIZE];
        let buf = encode_input2_event(&pkt);
        assert_eq!(
            u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            UHID_INPUT2
        );
        assert_eq!(u16::from_le_bytes(buf[4..6].try_into().unwrap()), 64);
        assert_eq!(&buf[6..70], &pkt);
    }
}
