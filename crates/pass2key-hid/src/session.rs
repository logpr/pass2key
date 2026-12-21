//! Keepalive- and cancellation-aware Linux UHID authenticator runtime.
//!
//! Runs the CTAP2 handler on a dedicated worker thread so that while a request
//! is blocked waiting for explicit User Presence confirmation (in a terminal or
//! native GUI dialog), the UHID loop continues:
//! - Emitting `CTAPHID_KEEPALIVE(UPNEEDED)` every `100 ms` so Chromium/Firefox
//!   and `libfido2` never time out.
//! - Listening for `CTAPHID_CANCEL` and forwarding cancellation immediately.
//! - Returning `ERR_CHANNEL_BUSY` to other channels while a request is active.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use pass2key_core::DeviceIdentity;
use pass2key_ctap::CtapHandler;
use tracing::{debug, info, warn};

use crate::ctaphid::{
    BROADCAST_CID, CtapHidCommand, CtapHidDevice, CtapHidError, KeepAliveStatus, encode_error,
    encode_keepalive, encode_message,
};
use crate::descriptor::HID_REPORT_SIZE;
use crate::uhid::{UhidDevice, UhidError, UhidEvent};

/// Interval between `CTAPHID_KEEPALIVE` frames while a CTAP2 request is in flight.
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);

/// Internal stub handler that captures completed `CTAPHID_CBOR` requests without
/// executing them synchronously on the UHID I/O thread.
#[derive(Debug, Default)]
struct CaptureCborHandler {
    captured: Option<Vec<u8>>,
}

impl CtapHandler for CaptureCborHandler {
    fn handle_cbor(&mut self, request: &[u8]) -> Vec<u8> {
        self.captured = Some(request.to_vec());
        Vec::new()
    }
}

/// Active Linux UHID authenticator loop driven by a `CtapHandler`.
#[derive(Debug)]
pub struct UhidSessionConfig {
    /// Device identity exposed over `/dev/uhid`.
    pub identity: DeviceIdentity,
    /// Optional automatic stop deadline.
    pub duration: Option<Duration>,
}

/// Run a live Linux UHID FIDO2 authenticator until `shutdown` is set or `duration` elapses.
///
/// `cancel_flag` is set to `true` whenever a client sends `CTAPHID_CANCEL` on the
/// channel with an active CTAP2 operation, or when `shutdown` is triggered.
pub fn run_uhid_session<H: CtapHandler + Send + 'static>(
    config: &UhidSessionConfig,
    mut handler: H,
    shutdown: &AtomicBool,
    cancel_flag: &AtomicBool,
) -> Result<(), UhidError> {
    let mut uhid = UhidDevice::create(&config.identity)?;
    let mut framer = CtapHidDevice::new(CaptureCborHandler::default());
    let deadline = config.duration.map(|d| Instant::now() + d);

    let (req_tx, req_rx) = mpsc::channel::<Vec<u8>>();
    let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>();

    let worker = std::thread::Builder::new()
        .name("pass2key-ctap-worker".to_owned())
        .spawn(move || {
            while let Ok(request) = req_rx.recv() {
                let response = handler.handle_cbor(&request);
                if resp_tx.send(response).is_err() {
                    break;
                }
            }
        });
    let worker_handle = match worker {
        Ok(h) => h,
        Err(err) => {
            let _ = uhid.destroy();
            return Err(UhidError::Write(err));
        }
    };

    let mut active_cbor: Option<(u32, Instant)> = None;
    let max_idle_poll = Duration::from_millis(50);

    info!(
        device = %config.identity.name,
        "virtual UHID FIDO2 authenticator session active"
    );

    while !shutdown.load(Ordering::SeqCst) {
        let now = Instant::now();
        if let Some(end) = deadline
            && now >= end
        {
            info!("session duration elapsed; shutting down");
            break;
        }

        // 1. Check if the in-flight CTAP2 worker produced a response.
        if let Some((active_cid, _)) = active_cbor
            && let Ok(cbor_resp) = resp_rx.try_recv()
        {
            active_cbor = None;
            cancel_flag.store(false, Ordering::SeqCst);
            let packets = encode_message(active_cid, CtapHidCommand::Cbor, &cbor_resp)
                .unwrap_or_else(|_| vec![encode_error(active_cid, CtapHidError::Other)]);
            for pkt in packets {
                uhid.send_packet(&pkt)?;
            }
        }

        // 2. Send periodic CTAPHID_KEEPALIVE while waiting on user confirmation.
        if let Some((active_cid, ref mut next_ka)) = active_cbor
            && now >= *next_ka
        {
            let ka_pkt = encode_keepalive(active_cid, KeepAliveStatus::UpNeeded);
            uhid.send_packet(&ka_pkt)?;
            *next_ka = now + KEEPALIVE_INTERVAL;
        }

        // 3. Flush fragmented-request timeouts.
        for pkt in framer.poll_timeout(now) {
            uhid.send_packet(&pkt)?;
        }

        let mut poll_wait = max_idle_poll;
        if let Some((_, next_ka)) = active_cbor {
            poll_wait = poll_wait.min(next_ka.saturating_duration_since(now));
        }
        if let Some(tx_deadline) = framer.next_timeout_deadline() {
            poll_wait = poll_wait.min(tx_deadline.saturating_duration_since(now));
        }
        if let Some(end) = deadline {
            poll_wait = poll_wait.min(end.saturating_duration_since(now));
        }

        match uhid.poll_event(poll_wait)? {
            Some(UhidEvent::Start { dev_flags }) => {
                debug!(dev_flags = format_args!("0x{dev_flags:x}"), "UHID_START");
            }
            Some(UhidEvent::Stop) => debug!("UHID_STOP"),
            Some(UhidEvent::Open) => debug!("UHID_OPEN"),
            Some(UhidEvent::Close) => debug!("UHID_CLOSE"),
            Some(UhidEvent::OutputPacket(packet)) => {
                handle_inbound_packet(
                    &packet,
                    &mut framer,
                    &mut uhid,
                    &mut active_cbor,
                    &req_tx,
                    cancel_flag,
                )?;
            }
            Some(UhidEvent::OutputIgnored { rtype, size }) => {
                warn!(rtype, size, "ignoring unexpected UHID_OUTPUT report");
            }
            None | Some(UhidEvent::GetReport { .. } | UhidEvent::SetReport { .. }) => {}
            Some(UhidEvent::Unknown(ev_type)) => {
                debug!(ev_type, "ignoring unrecognized UHID event");
            }
        }
    }

    // Cancel any pending user prompt so worker thread exits cleanly.
    cancel_flag.store(true, Ordering::SeqCst);
    drop(req_tx);
    let _ = worker_handle.join();
    uhid.destroy()?;
    info!("virtual UHID FIDO2 authenticator session stopped cleanly");
    Ok(())
}

fn handle_inbound_packet(
    packet: &[u8; HID_REPORT_SIZE],
    framer: &mut CtapHidDevice<CaptureCborHandler>,
    uhid: &mut UhidDevice,
    active_cbor: &mut Option<(u32, Instant)>,
    req_tx: &mpsc::Sender<Vec<u8>>,
    cancel_flag: &AtomicBool,
) -> Result<(), UhidError> {
    let cid = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
    let is_init = (packet[4] & 0x80) != 0;
    let raw_cmd = packet[4] & 0x7F;

    if let Some((active_cid, _)) = *active_cbor {
        // Allow CTAPHID_CANCEL on the active channel to abort waiting prompts.
        if is_init && raw_cmd == CtapHidCommand::Cancel as u8 && cid == active_cid {
            debug!(
                cid = format_args!("0x{cid:08x}"),
                "forwarding CTAPHID_CANCEL to active CTAP2 operation"
            );
            cancel_flag.store(true, Ordering::SeqCst);
            return Ok(());
        }
        // Per CTAPHID spec, CTAPHID_INIT on the active channel resyncs/aborts it.
        if is_init && raw_cmd == CtapHidCommand::Init as u8 && cid == active_cid {
            debug!(
                cid = format_args!("0x{cid:08x}"),
                "aborting active CTAP2 operation due to same-channel CTAPHID_INIT"
            );
            cancel_flag.store(true, Ordering::SeqCst);
            let responses = framer.handle_packet(packet, Instant::now());
            for resp in responses {
                uhid.send_packet(&resp)?;
            }
            return Ok(());
        }
        // Allow broadcast CTAPHID_INIT while busy (expected during browser enumeration).
        if !(is_init && raw_cmd == CtapHidCommand::Init as u8 && cid == BROADCAST_CID) {
            let busy = encode_error(cid, CtapHidError::ChannelBusy);
            uhid.send_packet(&busy)?;
            return Ok(());
        }
    }

    let now = Instant::now();
    let responses = framer.handle_packet(packet, now);

    // If a complete CTAPHID_CBOR request was captured, dispatch it to the worker
    // instead of sending the empty placeholder response.
    if let Some(cbor_request) = framer.take_captured_cbor() {
        cancel_flag.store(false, Ordering::SeqCst);
        if req_tx.send(cbor_request).is_ok() {
            *active_cbor = Some((cid, Instant::now() + KEEPALIVE_INTERVAL));
            // Send an initial PROCESSING keepalive right away if needed on slow ops.
            let ka = encode_keepalive(cid, KeepAliveStatus::Processing);
            uhid.send_packet(&ka)?;
        } else {
            let err = encode_error(cid, CtapHidError::Other);
            uhid.send_packet(&err)?;
        }
        return Ok(());
    }

    for resp in responses {
        uhid.send_packet(&resp)?;
    }
    Ok(())
}

impl CtapHidDevice<CaptureCborHandler> {
    fn take_captured_cbor(&mut self) -> Option<Vec<u8>> {
        self.handler_mut().captured.take()
    }
}
