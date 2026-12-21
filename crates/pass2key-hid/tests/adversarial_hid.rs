//! Deterministic adversarial fuzzing suite for the CTAPHID packet framer and
//! channel state machine.
//!
//! Feeds 2,500+ malformed, fragmented, interleaved, and boundary 64-byte HID
//! packets through `CtapHidDevice::handle_packet` to prove zero panics and
//! strict 64-byte wire invariants.

use std::time::{Duration, Instant};

use pass2key_ctap::Phase1Authenticator;
use pass2key_hid::{BROADCAST_CID, CtapHidDevice, HID_REPORT_SIZE};

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = self.next_u8();
        }
    }
}

#[test]
fn ctaphid_state_machine_never_panics_on_adversarial_packets() {
    let mut device = CtapHidDevice::new(Phase1Authenticator::default());
    let mut rng = XorShift64::new(0x0BAD_F00D_FACE_FEED);
    let mut now = Instant::now();

    // First allocate one legitimate channel via CTAPHID_INIT so both active
    // and unknown CIDs are exercised during fuzzing.
    let mut init_pkt = [0u8; HID_REPORT_SIZE];
    init_pkt[0..4].copy_from_slice(&BROADCAST_CID.to_be_bytes());
    init_pkt[4] = 0x86; // CTAPHID_INIT
    init_pkt[5..7].copy_from_slice(&8u16.to_be_bytes());
    init_pkt[7..15].copy_from_slice(b"12345678");
    let init_resp = device.handle_packet(&init_pkt, now);
    assert_eq!(init_resp.len(), 1);
    let valid_cid = u32::from_be_bytes(init_resp[0][15..19].try_into().unwrap());

    // Crafted boundary packets: zero CID, max bcnt (0xFFFF), invalid cmd on broadcast,
    // stray continuation packets, oversized CTAPHID_PING, rapid CTAPHID_CANCEL.
    let boundary_packets: Vec<[u8; HID_REPORT_SIZE]> = vec![
        [0u8; HID_REPORT_SIZE],
        [0xFF; HID_REPORT_SIZE],
        {
            let mut p = [0u8; HID_REPORT_SIZE];
            p[0..4].copy_from_slice(&valid_cid.to_be_bytes());
            p[4] = 0x90; // CTAPHID_CBOR
            p[5..7].copy_from_slice(&0xFFFFu16.to_be_bytes()); // oversized > 7609
            p
        },
        {
            let mut p = [0u8; HID_REPORT_SIZE];
            p[0..4].copy_from_slice(&valid_cid.to_be_bytes());
            p[4] = 0x00; // stray continuation packet seq=0 without init
            p
        },
        {
            let mut p = [0u8; HID_REPORT_SIZE];
            p[0..4].copy_from_slice(&valid_cid.to_be_bytes());
            p[4] = 0x91; // CTAPHID_CANCEL
            p
        },
        {
            let mut p = [0u8; HID_REPORT_SIZE];
            p[0..4].copy_from_slice(&BROADCAST_CID.to_be_bytes());
            p[4] = 0x90; // CTAPHID_CBOR on broadcast CID (invalid)
            p[5..7].copy_from_slice(&1u16.to_be_bytes());
            p[7] = 0x04;
            p
        },
    ];

    for pkt in &boundary_packets {
        let out = device.handle_packet(pkt, now);
        for frame in &out {
            assert_eq!(frame.len(), HID_REPORT_SIZE);
        }
    }

    // 2,500 adversarial packets mixing valid CID, broadcast CID, unknown CIDs,
    // init & continuation frames, and simulated transaction timeouts.
    for i in 0..2500usize {
        let mut pkt = [0u8; HID_REPORT_SIZE];
        rng.fill_bytes(&mut pkt);
        match i % 5 {
            0 => pkt[0..4].copy_from_slice(&valid_cid.to_be_bytes()),
            1 => pkt[0..4].copy_from_slice(&BROADCAST_CID.to_be_bytes()),
            2 => pkt[0..4].copy_from_slice(&0u32.to_be_bytes()),
            _ => {}
        }
        if i % 3 == 0 {
            // Exercise valid CTAPHID init commands with semi-valid lengths.
            let cmds = [0x81u8, 0x86, 0x88, 0x90, 0x91, 0xBF];
            pkt[4] = cmds[i % cmds.len()];
            let len = u16::from(rng.next_u8()) + 44;
            pkt[5..7].copy_from_slice(&len.to_be_bytes());
        } else if i % 3 == 1 {
            // Continuation frame (MSB = 0).
            pkt[4] &= 0x7F;
        }
        if i % 50 == 0 {
            now += Duration::from_millis(900);
        }
        let out = device.handle_packet(&pkt, now);
        for frame in &out {
            assert_eq!(frame.len(), HID_REPORT_SIZE);
        }
    }

    // Confirm the device remains healthy and answers CTAPHID_PING after the storm.
    now += Duration::from_secs(2);
    let _ = device.poll_timeout(now);
    let mut ping_pkt = [0u8; HID_REPORT_SIZE];
    ping_pkt[0..4].copy_from_slice(&valid_cid.to_be_bytes());
    ping_pkt[4] = 0x81; // CTAPHID_PING
    ping_pkt[5..7].copy_from_slice(&4u16.to_be_bytes());
    ping_pkt[7..11].copy_from_slice(b"PING");
    let reply = device.handle_packet(&ping_pkt, now);
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0][4], 0x81);
    assert_eq!(&reply[0][7..11], b"PING");
}
