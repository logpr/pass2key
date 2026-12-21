//! Platform-independent CTAPHID framing, channel management, reassembly, and timeouts.
//!
//! Implements FIDO CTAP 2.1 Section 11.2.9 (USB Human Interface Device / CTAPHID):
//! - 64-byte packets (Initialization + Continuation frames)
//! - Channel allocation (`CTAPHID_INIT`) with bounded channel table
//! - Request fragmentation and reassembly (up to 7609 bytes)
//! - `CTAPHID_INIT`, `CTAPHID_PING`, `CTAPHID_CBOR`, `CTAPHID_CANCEL`,
//!   `CTAPHID_KEEPALIVE`, and `CTAPHID_ERROR`
//! - Transaction timeout enforcement (`500 ms` per spec)

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use pass2key_ctap::CtapHandler;
use thiserror::Error;
use tracing::{debug, trace, warn};

use crate::descriptor::HID_REPORT_SIZE;

/// Reserved broadcast channel identifier used for `CTAPHID_INIT`.
pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;

/// Reserved invalid channel identifier.
pub const INVALID_CID: u32 = 0x0000_0000;

/// Maximum payload length in a single initialization packet (`64 - 7`).
pub const INIT_DATA_LEN: usize = 57;

/// Maximum payload length in a single continuation packet (`64 - 5`).
pub const CONT_DATA_LEN: usize = 59;

/// Maximum CTAPHID message payload length (`57 + 128 * 59 = 7609`).
pub const MAX_PAYLOAD_LEN: usize = INIT_DATA_LEN + 128 * CONT_DATA_LEN;

/// CTAPHID protocol version reported in `CTAPHID_INIT` responses.
pub const CTAPHID_PROTOCOL_VERSION: u8 = 2;

/// Maximum time allowed between packets of a fragmented CTAPHID request.
pub const TRANSACTION_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum number of active allocated channels tracked simultaneously.
const MAX_ALLOCATED_CHANNELS: usize = 64;

/// `CTAPHID_INIT` capability flag: implements `CTAPHID_WINK`.
pub const CAPABILITY_WINK: u8 = 0x01;
/// `CTAPHID_INIT` capability flag: implements `CTAPHID_CBOR`.
pub const CAPABILITY_CBOR: u8 = 0x04;
/// `CTAPHID_INIT` capability flag: does NOT implement legacy CTAP1 `CTAPHID_MSG`.
pub const CAPABILITY_NMSG: u8 = 0x08;

/// Truthful capabilities advertised by pass2key (CTAP2 over CBOR, no legacy U2F MSG).
pub const PASS2KEY_CAPABILITIES: u8 = CAPABILITY_CBOR | CAPABILITY_NMSG;

/// CTAPHID command identifiers (7-bit values without the `0x80` init bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtapHidCommand {
    /// Echo data through the authenticator (`0x01`).
    Ping = 0x01,
    /// Allocate or synchronize a channel (`0x06`).
    Init = 0x06,
    /// Encapsulated CTAP2 CBOR message (`0x10`).
    Cbor = 0x10,
    /// Cancel outstanding request on channel (`0x11`).
    Cancel = 0x11,
    /// Periodic status update while processing or awaiting UP (`0x3B`).
    KeepAlive = 0x3B,
    /// Protocol error response (`0x3F`).
    Error = 0x3F,
}

impl CtapHidCommand {
    /// Wire byte for an initialization packet (`cmd | 0x80`).
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        (self as u8) | 0x80
    }

    /// Parse a command byte (with the `0x80` initialization bit already cleared).
    #[must_use]
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Ping),
            0x06 => Some(Self::Init),
            0x10 => Some(Self::Cbor),
            0x11 => Some(Self::Cancel),
            0x3B => Some(Self::KeepAlive),
            0x3F => Some(Self::Error),
            _ => None,
        }
    }
}

/// CTAPHID error codes carried in `CTAPHID_ERROR` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtapHidError {
    /// The command in the request is invalid (`0x01`).
    InvalidCmd = 0x01,
    /// The parameter(s) in the request is invalid (`0x02`).
    InvalidPar = 0x02,
    /// The length field (`BCNT`) is invalid for the request (`0x03`).
    InvalidLen = 0x03,
    /// The sequence does not match expected value (`0x04`).
    InvalidSeq = 0x04,
    /// The message has timed out (`0x05`).
    MsgTimeout = 0x05,
    /// The device is busy for the requesting channel (`0x06`).
    ChannelBusy = 0x06,
    /// Command requires channel lock (`0x0A`).
    LockRequired = 0x0A,
    /// CID is not valid (`0x0B`).
    InvalidChannel = 0x0B,
    /// Unspecified error (`0x7F`).
    Other = 0x7F,
}

/// Status byte carried in `CTAPHID_KEEPALIVE` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeepAliveStatus {
    /// Authenticator is still processing the current request (`0x01`).
    Processing = 0x01,
    /// Authenticator is waiting for User Presence confirmation (`0x02`).
    UpNeeded = 0x02,
}

/// Errors produced by CTAPHID encoding helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FramingError {
    /// Payload exceeds the CTAPHID specification maximum of 7609 bytes.
    #[error("CTAPHID payload length {0} exceeds maximum {MAX_PAYLOAD_LEN}")]
    PayloadTooLarge(usize),
}

/// Encode a CTAPHID response or message into one or more 64-byte HID packets.
pub fn encode_message(
    cid: u32,
    cmd: CtapHidCommand,
    payload: &[u8],
) -> Result<Vec<[u8; HID_REPORT_SIZE]>, FramingError> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(FramingError::PayloadTooLarge(payload.len()));
    }

    let total_len =
        u16::try_from(payload.len()).map_err(|_| FramingError::PayloadTooLarge(payload.len()))?;
    let cid_bytes = cid.to_be_bytes();

    let mut packets = Vec::new();
    let mut init_pkt = [0u8; HID_REPORT_SIZE];
    init_pkt[0..4].copy_from_slice(&cid_bytes);
    init_pkt[4] = cmd.to_wire();
    init_pkt[5..7].copy_from_slice(&total_len.to_be_bytes());

    let first_chunk = payload.len().min(INIT_DATA_LEN);
    init_pkt[7..7 + first_chunk].copy_from_slice(&payload[..first_chunk]);
    packets.push(init_pkt);

    let mut offset = first_chunk;
    let mut seq: u8 = 0;
    while offset < payload.len() {
        let mut cont_pkt = [0u8; HID_REPORT_SIZE];
        cont_pkt[0..4].copy_from_slice(&cid_bytes);
        cont_pkt[4] = seq;
        let chunk_len = (payload.len() - offset).min(CONT_DATA_LEN);
        cont_pkt[5..5 + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);
        packets.push(cont_pkt);

        offset += chunk_len;
        seq = seq.wrapping_add(1);
    }

    Ok(packets)
}

/// Encode a single 64-byte `CTAPHID_ERROR` packet.
#[must_use]
pub fn encode_error(cid: u32, err: CtapHidError) -> [u8; HID_REPORT_SIZE] {
    let mut pkt = [0u8; HID_REPORT_SIZE];
    pkt[0..4].copy_from_slice(&cid.to_be_bytes());
    pkt[4] = CtapHidCommand::Error.to_wire();
    pkt[5..7].copy_from_slice(&1u16.to_be_bytes());
    pkt[7] = err as u8;
    pkt
}

/// Encode a single 64-byte `CTAPHID_KEEPALIVE` packet.
#[must_use]
pub fn encode_keepalive(cid: u32, status: KeepAliveStatus) -> [u8; HID_REPORT_SIZE] {
    let mut pkt = [0u8; HID_REPORT_SIZE];
    pkt[0..4].copy_from_slice(&cid.to_be_bytes());
    pkt[4] = CtapHidCommand::KeepAlive.to_wire();
    pkt[5..7].copy_from_slice(&1u16.to_be_bytes());
    pkt[7] = status as u8;
    pkt
}

/// In-progress fragmented CTAPHID request awaiting continuation packets.
#[derive(Debug)]
struct PendingTransaction {
    cid: u32,
    cmd: CtapHidCommand,
    total_len: usize,
    next_seq: u8,
    buffer: Vec<u8>,
    last_packet_at: Instant,
}

/// Platform-independent CTAPHID state machine wrapping a [`CtapHandler`].
#[derive(Debug)]
pub struct CtapHidDevice<H: CtapHandler> {
    handler: H,
    next_cid: u32,
    allocated_channels: VecDeque<u32>,
    pending: Option<PendingTransaction>,
    capabilities: u8,
    version_major: u8,
    version_minor: u8,
    version_build: u8,
}

impl<H: CtapHandler> CtapHidDevice<H> {
    /// Create a new CTAPHID protocol state machine backed by `handler`.
    #[must_use]
    pub const fn new(handler: H) -> Self {
        Self {
            handler,
            next_cid: 1,
            allocated_channels: VecDeque::new(),
            pending: None,
            capabilities: PASS2KEY_CAPABILITIES,
            version_major: 0,
            version_minor: 1,
            version_build: 0,
        }
    }

    /// Borrow the underlying CTAP2 handler.
    #[must_use]
    pub const fn handler(&self) -> &H {
        &self.handler
    }

    /// Mutably borrow the underlying CTAP2 handler.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// Return the instant when the active fragmented transaction (if any) will time out.
    #[must_use]
    pub fn next_timeout_deadline(&self) -> Option<Instant> {
        self.pending
            .as_ref()
            .map(|tx| tx.last_packet_at + TRANSACTION_TIMEOUT)
    }

    /// Expire any timed-out fragmented transaction and return `CTAPHID_ERROR(ERR_MSG_TIMEOUT)`.
    pub fn poll_timeout(&mut self, now: Instant) -> Vec<[u8; HID_REPORT_SIZE]> {
        let timed_out_cid = self.pending.as_ref().and_then(|tx| {
            if now.saturating_duration_since(tx.last_packet_at) >= TRANSACTION_TIMEOUT {
                Some(tx.cid)
            } else {
                None
            }
        });

        if let Some(cid) = timed_out_cid {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                "CTAPHID transaction timed out"
            );
            self.pending = None;
            return vec![encode_error(cid, CtapHidError::MsgTimeout)];
        }

        Vec::new()
    }

    /// Process one incoming 64-byte CTAPHID packet and return any outgoing 64-byte packets.
    pub fn handle_packet(
        &mut self,
        packet: &[u8; HID_REPORT_SIZE],
        now: Instant,
    ) -> Vec<[u8; HID_REPORT_SIZE]> {
        let mut out = self.poll_timeout(now);

        let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        if cid == INVALID_CID {
            warn!("rejecting CTAPHID packet on reserved CID 0x00000000");
            out.push(encode_error(cid, CtapHidError::InvalidChannel));
            return out;
        }

        let is_init = (packet[4] & 0x80) != 0;
        if is_init {
            out.extend(self.handle_init_packet(cid, packet, now));
        } else {
            out.extend(self.handle_cont_packet(cid, packet, now));
        }
        out
    }

    fn is_allocated(&self, cid: u32) -> bool {
        self.allocated_channels.contains(&cid)
    }

    fn allocate_channel(&mut self) -> u32 {
        loop {
            let candidate = self.next_cid;
            self.next_cid = self.next_cid.wrapping_add(1);
            if candidate == INVALID_CID || candidate == BROADCAST_CID {
                continue;
            }
            if self.is_allocated(candidate) {
                continue;
            }
            if self.allocated_channels.len() >= MAX_ALLOCATED_CHANNELS {
                self.allocated_channels.pop_front();
            }
            self.allocated_channels.push_back(candidate);
            return candidate;
        }
    }

    fn handle_init_packet(
        &mut self,
        cid: u32,
        packet: &[u8; HID_REPORT_SIZE],
        now: Instant,
    ) -> Vec<[u8; HID_REPORT_SIZE]> {
        let raw_cmd = packet[4] & 0x7F;
        let bcnt = usize::from(u16::from_be_bytes([packet[5], packet[6]]));

        let Some(cmd) = CtapHidCommand::from_raw(raw_cmd) else {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                cmd = format_args!("0x{raw_cmd:02x}"),
                "unsupported CTAPHID command"
            );
            return vec![encode_error(cid, CtapHidError::InvalidCmd)];
        };

        // CTAPHID_INIT is valid on BROADCAST_CID or on an already-allocated CID.
        if cmd == CtapHidCommand::Init {
            return self.handle_ctaphid_init(cid, bcnt, &packet[7..]);
        }

        // All other commands are forbidden on BROADCAST_CID and require an allocated CID.
        if cid == BROADCAST_CID || !self.is_allocated(cid) {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                cmd = ?cmd,
                "CTAPHID command received on unallocated or broadcast channel"
            );
            return vec![encode_error(cid, CtapHidError::InvalidChannel)];
        }

        // CTAPHID_CANCEL aborts any pending fragmented transaction on the same channel.
        if cmd == CtapHidCommand::Cancel {
            if bcnt != 0 {
                return vec![encode_error(cid, CtapHidError::InvalidLen)];
            }
            if let Some(ref pending) = self.pending
                && pending.cid == cid
            {
                debug!(
                    cid = format_args!("0x{cid:08x}"),
                    "cancelling pending CTAPHID transaction"
                );
                self.pending = None;
            }
            return Vec::new();
        }

        // Check channel lock / busy state.
        if let Some(ref pending) = self.pending {
            if pending.cid != cid {
                debug!(
                    active_cid = format_args!("0x{:08x}", pending.cid),
                    requesting_cid = format_args!("0x{cid:08x}"),
                    "channel busy"
                );
                return vec![encode_error(cid, CtapHidError::ChannelBusy)];
            }
            // A new initialization packet on the same channel while awaiting
            // continuation packets violates sequencing (ERR_INVALID_SEQ).
            warn!(
                cid = format_args!("0x{cid:08x}"),
                "unexpected init packet during active transaction on same channel"
            );
            self.pending = None;
            return vec![encode_error(cid, CtapHidError::InvalidSeq)];
        }

        if bcnt > MAX_PAYLOAD_LEN {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                bcnt, "CTAPHID payload length exceeds specification limit"
            );
            return vec![encode_error(cid, CtapHidError::InvalidLen)];
        }

        let first_chunk = bcnt.min(INIT_DATA_LEN);
        let mut buffer = Vec::with_capacity(bcnt);
        buffer.extend_from_slice(&packet[7..7 + first_chunk]);

        if buffer.len() == bcnt {
            self.dispatch_complete_message(cid, cmd, &buffer)
        } else {
            trace!(
                cid = format_args!("0x{cid:08x}"),
                cmd = ?cmd,
                received = buffer.len(),
                total = bcnt,
                "started fragmented CTAPHID request"
            );
            self.pending = Some(PendingTransaction {
                cid,
                cmd,
                total_len: bcnt,
                next_seq: 0,
                buffer,
                last_packet_at: now,
            });
            Vec::new()
        }
    }

    fn handle_cont_packet(
        &mut self,
        cid: u32,
        packet: &[u8; HID_REPORT_SIZE],
        now: Instant,
    ) -> Vec<[u8; HID_REPORT_SIZE]> {
        let seq = packet[4];

        let Some(ref mut pending) = self.pending else {
            // Per CTAPHID spec 11.2.9.1.2, spurious continuation packets on an
            // idle channel are silently ignored.
            trace!(
                cid = format_args!("0x{cid:08x}"),
                seq, "ignoring spurious CTAPHID continuation packet"
            );
            return Vec::new();
        };

        if pending.cid != cid {
            if cid == BROADCAST_CID || !self.is_allocated(cid) {
                return vec![encode_error(cid, CtapHidError::InvalidChannel)];
            }
            return vec![encode_error(cid, CtapHidError::ChannelBusy)];
        }

        if seq != pending.next_seq {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                expected = pending.next_seq,
                actual = seq,
                "CTAPHID sequence number mismatch"
            );
            self.pending = None;
            return vec![encode_error(cid, CtapHidError::InvalidSeq)];
        }

        let remaining = pending.total_len - pending.buffer.len();
        let chunk_len = remaining.min(CONT_DATA_LEN);
        pending.buffer.extend_from_slice(&packet[5..5 + chunk_len]);
        pending.next_seq = pending.next_seq.wrapping_add(1);
        pending.last_packet_at = now;

        if pending.buffer.len() == pending.total_len {
            let completed = self.pending.take().expect("pending checked above");
            self.dispatch_complete_message(completed.cid, completed.cmd, &completed.buffer)
        } else {
            Vec::new()
        }
    }

    fn handle_ctaphid_init(
        &mut self,
        cid: u32,
        bcnt: usize,
        data: &[u8],
    ) -> Vec<[u8; HID_REPORT_SIZE]> {
        if bcnt != 8 {
            warn!(
                cid = format_args!("0x{cid:08x}"),
                bcnt, "CTAPHID_INIT requires exactly 8-byte nonce"
            );
            return vec![encode_error(cid, CtapHidError::InvalidLen)];
        }

        let assigned_cid = if cid == BROADCAST_CID {
            self.allocate_channel()
        } else if self.is_allocated(cid) {
            // Re-synchronizing an existing channel aborts any in-flight
            // fragmented transaction on that same channel.
            if let Some(ref pending) = self.pending
                && pending.cid == cid
            {
                debug!(
                    cid = format_args!("0x{cid:08x}"),
                    "aborting pending transaction due to CTAPHID_INIT resync"
                );
                self.pending = None;
            }
            cid
        } else {
            return vec![encode_error(cid, CtapHidError::InvalidChannel)];
        };

        let mut payload = [0u8; 17];
        payload[0..8].copy_from_slice(&data[0..8]);
        payload[8..12].copy_from_slice(&assigned_cid.to_be_bytes());
        payload[12] = CTAPHID_PROTOCOL_VERSION;
        payload[13] = self.version_major;
        payload[14] = self.version_minor;
        payload[15] = self.version_build;
        payload[16] = self.capabilities;

        debug!(
            request_cid = format_args!("0x{cid:08x}"),
            assigned_cid = format_args!("0x{assigned_cid:08x}"),
            caps = format_args!("0x{:02x}", self.capabilities),
            "handled CTAPHID_INIT"
        );

        encode_message(cid, CtapHidCommand::Init, &payload)
            .unwrap_or_else(|_| vec![encode_error(cid, CtapHidError::Other)])
    }

    fn dispatch_complete_message(
        &mut self,
        cid: u32,
        cmd: CtapHidCommand,
        payload: &[u8],
    ) -> Vec<[u8; HID_REPORT_SIZE]> {
        match cmd {
            CtapHidCommand::Ping => {
                debug!(
                    cid = format_args!("0x{cid:08x}"),
                    len = payload.len(),
                    "handled CTAPHID_PING"
                );
                encode_message(cid, CtapHidCommand::Ping, payload)
                    .unwrap_or_else(|_| vec![encode_error(cid, CtapHidError::Other)])
            }
            CtapHidCommand::Cbor => {
                let response = self.handler.handle_cbor(payload);
                debug!(
                    cid = format_args!("0x{cid:08x}"),
                    req_len = payload.len(),
                    resp_len = response.len(),
                    "handled CTAPHID_CBOR"
                );
                encode_message(cid, CtapHidCommand::Cbor, &response)
                    .unwrap_or_else(|_| vec![encode_error(cid, CtapHidError::Other)])
            }
            CtapHidCommand::Init
            | CtapHidCommand::Cancel
            | CtapHidCommand::KeepAlive
            | CtapHidCommand::Error => vec![encode_error(cid, CtapHidError::InvalidCmd)],
        }
    }
}

#[cfg(test)]
mod tests {
    use pass2key_ctap::{CtapCommand, CtapStatus, Phase1Authenticator, cbor::decode_cbor};

    use super::*;

    fn init_channel<H: CtapHandler>(dev: &mut CtapHidDevice<H>, now: Instant) -> u32 {
        let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let req = encode_message(BROADCAST_CID, CtapHidCommand::Init, &nonce).expect("encode init");
        let resp = dev.handle_packet(&req[0], now);
        assert_eq!(resp.len(), 1);
        assert_eq!(&resp[0][0..4], &BROADCAST_CID.to_be_bytes());
        assert_eq!(resp[0][4], CtapHidCommand::Init.to_wire());
        assert_eq!(u16::from_be_bytes([resp[0][5], resp[0][6]]), 17);
        assert_eq!(&resp[0][7..15], &nonce);
        assert_eq!(resp[0][19], CTAPHID_PROTOCOL_VERSION);
        assert_eq!(resp[0][23], PASS2KEY_CAPABILITIES);
        u32::from_be_bytes([resp[0][15], resp[0][16], resp[0][17], resp[0][18]])
    }

    fn reassemble_response(packets: &[[u8; HID_REPORT_SIZE]]) -> (u32, u8, Vec<u8>) {
        assert_ne!(packets.len(), 0);
        let first = packets[0];
        let cid = u32::from_be_bytes([first[0], first[1], first[2], first[3]]);
        let cmd = first[4];
        let total_len = usize::from(u16::from_be_bytes([first[5], first[6]]));
        let mut payload = Vec::with_capacity(total_len);
        let first_take = total_len.min(INIT_DATA_LEN);
        payload.extend_from_slice(&first[7..7 + first_take]);
        for (idx, pkt) in packets.iter().skip(1).enumerate() {
            assert_eq!(pkt[4], u8::try_from(idx).expect("seq fits u8"));
            let take = (total_len - payload.len()).min(CONT_DATA_LEN);
            payload.extend_from_slice(&pkt[5..5 + take]);
        }
        assert_eq!(payload.len(), total_len);
        (cid, cmd, payload)
    }

    #[test]
    fn ctaphid_init_allocates_distinct_channels_and_supports_get_info() {
        let now = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());
        let cid1 = init_channel(&mut dev, now);
        let cid2 = init_channel(&mut dev, now);
        assert_ne!(cid1, cid2);
        assert_ne!(cid1, INVALID_CID);
        assert_ne!(cid1, BROADCAST_CID);

        // Send CTAP2 authenticatorGetInfo over CTAPHID_CBOR.
        let req = encode_message(cid1, CtapHidCommand::Cbor, &[CtapCommand::GetInfo as u8])
            .expect("encode cbor");
        let resp_packets = dev.handle_packet(&req[0], now);
        let (reply_channel, reply_command, payload) = reassemble_response(&resp_packets);
        assert_eq!(reply_channel, cid1);
        assert_eq!(reply_command, CtapHidCommand::Cbor.to_wire());
        assert_eq!(payload[0], CtapStatus::Ok.as_u8());

        let cbor = decode_cbor(&payload[1..]).expect("valid getInfo CBOR");
        assert!(cbor.as_map().is_some());
    }

    #[test]
    fn fragmented_ping_roundtrips_across_multiple_packets() {
        let now = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());
        let cid = init_channel(&mut dev, now);

        // 200 bytes spans 1 init packet (57) + 3 continuation packets (59 + 59 + 25).
        let payload: Vec<u8> = (0u8..200).collect();
        let packets = encode_message(cid, CtapHidCommand::Ping, &payload).expect("encode ping");
        assert_eq!(packets.len(), 4);

        assert_eq!(dev.handle_packet(&packets[0], now).len(), 0);
        assert_eq!(dev.handle_packet(&packets[1], now).len(), 0);
        assert_eq!(dev.handle_packet(&packets[2], now).len(), 0);
        let resp = dev.handle_packet(&packets[3], now);

        let (reply_channel, reply_command, resp_payload) = reassemble_response(&resp);
        assert_eq!(reply_channel, cid);
        assert_eq!(reply_command, CtapHidCommand::Ping.to_wire());
        assert_eq!(resp_payload, payload);
    }

    #[test]
    fn sequence_error_and_channel_busy_are_reported() {
        let now = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());
        let cid1 = init_channel(&mut dev, now);
        let cid2 = init_channel(&mut dev, now);

        let packets = encode_message(cid1, CtapHidCommand::Ping, &[0xAB; 120]).expect("encode");
        assert_eq!(dev.handle_packet(&packets[0], now).len(), 0);

        // cid2 attempts a command while cid1 has an active transaction -> ERR_CHANNEL_BUSY.
        let busy_req = encode_message(cid2, CtapHidCommand::Ping, &[1, 2, 3]).expect("encode");
        let busy_resp = dev.handle_packet(&busy_req[0], now);
        assert_eq!(busy_resp.len(), 1);
        assert_eq!(busy_resp[0][4], CtapHidCommand::Error.to_wire());
        assert_eq!(busy_resp[0][7], CtapHidError::ChannelBusy as u8);

        // cid1 sends wrong sequence number (seq 1 instead of 0) -> ERR_INVALID_SEQ.
        let mut bad_cont = packets[1];
        bad_cont[4] = 1;
        let seq_resp = dev.handle_packet(&bad_cont, now);
        assert_eq!(seq_resp.len(), 1);
        assert_eq!(seq_resp[0][4], CtapHidCommand::Error.to_wire());
        assert_eq!(seq_resp[0][7], CtapHidError::InvalidSeq as u8);
    }

    #[test]
    fn transaction_times_out_after_500ms() {
        let t0 = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());
        let cid = init_channel(&mut dev, t0);

        let packets = encode_message(cid, CtapHidCommand::Ping, &[0x42; 120]).expect("encode");
        assert_eq!(dev.handle_packet(&packets[0], t0).len(), 0);
        assert!(dev.next_timeout_deadline().is_some());

        // Not timed out yet at +250ms.
        assert_eq!(dev.poll_timeout(t0 + Duration::from_millis(250)).len(), 0);

        // Timed out at +500ms.
        let timeout_resp = dev.poll_timeout(t0 + TRANSACTION_TIMEOUT);
        assert_eq!(timeout_resp.len(), 1);
        assert_eq!(timeout_resp[0][4], CtapHidCommand::Error.to_wire());
        assert_eq!(timeout_resp[0][7], CtapHidError::MsgTimeout as u8);
        assert!(dev.next_timeout_deadline().is_none());
    }

    #[test]
    fn cancel_aborts_pending_fragmented_transaction() {
        let now = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());
        let cid = init_channel(&mut dev, now);

        let packets = encode_message(cid, CtapHidCommand::Ping, &[0x99; 120]).expect("encode");
        assert_eq!(dev.handle_packet(&packets[0], now).len(), 0);

        let cancel = encode_message(cid, CtapHidCommand::Cancel, &[]).expect("cancel");
        assert_eq!(dev.handle_packet(&cancel[0], now).len(), 0);
        assert!(dev.next_timeout_deadline().is_none());

        // A fresh ping now succeeds cleanly.
        let ping = encode_message(cid, CtapHidCommand::Ping, b"ok").expect("ping");
        let resp = dev.handle_packet(&ping[0], now);
        let (_, _, data) = reassemble_response(&resp);
        assert_eq!(data, b"ok");
    }

    #[test]
    fn rejects_invalid_channel_and_oversized_payload() {
        let now = Instant::now();
        let mut dev = CtapHidDevice::new(Phase1Authenticator::default());

        // CID 0 -> ERR_INVALID_CHANNEL.
        let zero_pkt = [0u8; HID_REPORT_SIZE];
        let resp = dev.handle_packet(&zero_pkt, now);
        assert_eq!(resp[0][7], CtapHidError::InvalidChannel as u8);

        // Oversized BCNT (> 7609) -> ERR_INVALID_LEN.
        let cid = init_channel(&mut dev, now);
        let mut huge = [0u8; HID_REPORT_SIZE];
        huge[0..4].copy_from_slice(&cid.to_be_bytes());
        huge[4] = CtapHidCommand::Ping.to_wire();
        huge[5..7].copy_from_slice(&8000u16.to_be_bytes());
        let resp = dev.handle_packet(&huge, now);
        assert_eq!(resp[0][7], CtapHidError::InvalidLen as u8);

        // Helper rejects > MAX_PAYLOAD_LEN too.
        assert_eq!(
            encode_message(cid, CtapHidCommand::Ping, &vec![0u8; MAX_PAYLOAD_LEN + 1]),
            Err(FramingError::PayloadTooLarge(MAX_PAYLOAD_LEN + 1))
        );
    }

    #[test]
    fn keepalive_packet_format_matches_spec() {
        let pkt = encode_keepalive(0x0102_0304, KeepAliveStatus::UpNeeded);
        assert_eq!(&pkt[0..4], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(pkt[4], CtapHidCommand::KeepAlive.to_wire());
        assert_eq!(&pkt[5..7], &[0x00, 0x01]);
        assert_eq!(pkt[7], 0x02);
        assert!(pkt[8..].iter().all(|&b| b == 0));
    }
}
