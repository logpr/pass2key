//! End-to-end Phase 1 integration tests across CTAPHID framing, UHID wire codec,
//! canonical CBOR encoding, and CTAP2 `authenticatorGetInfo`.

use std::time::Instant;

use pass2key_core::{DEFAULT_MAX_MSG_SIZE, DeviceIdentity, PASS2KEY_AAGUID};
use pass2key_ctap::cbor::decode_cbor;
use pass2key_ctap::{CtapCommand, CtapStatus, Phase1Authenticator};
use pass2key_hid::uhid::{
    UHID_EVENT_SIZE, UhidEvent, decode_kernel_event, encode_create2_event, encode_input2_event,
};
use pass2key_hid::{
    BROADCAST_CID, CtapHidCommand, CtapHidDevice, FIDO_REPORT_DESCRIPTOR, HID_REPORT_SIZE,
    PASS2KEY_CAPABILITIES, encode_message,
};

#[test]
fn full_phase1_discovery_flow_simulated_over_uhid_wire_format() {
    // 1. Build UHID_CREATE2 descriptor payload and verify FIDO usage page.
    let identity = DeviceIdentity::default();
    let create_event =
        encode_create2_event(&identity, &FIDO_REPORT_DESCRIPTOR).expect("create2 encode");
    assert_eq!(create_event.len(), UHID_EVENT_SIZE);

    let mut device = CtapHidDevice::new(Phase1Authenticator::default());
    let now = Instant::now();

    // 2. Simulate client sending CTAPHID_INIT with 65-byte hidraw report (0x00 prefix).
    let nonce = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let init_packets =
        encode_message(BROADCAST_CID, CtapHidCommand::Init, &nonce).expect("init packet");
    assert_eq!(init_packets.len(), 1);

    let mut kernel_output = [0u8; UHID_EVENT_SIZE];
    kernel_output[0..4].copy_from_slice(&6u32.to_le_bytes()); // UHID_OUTPUT
    kernel_output[4] = 0x00; // unnumbered hidraw report ID prefix
    kernel_output[5..5 + HID_REPORT_SIZE].copy_from_slice(&init_packets[0]);
    kernel_output[4100..4102].copy_from_slice(&65u16.to_le_bytes());
    kernel_output[4102] = 1; // UHID_OUTPUT_REPORT

    let UhidEvent::OutputPacket(parsed_init) = decode_kernel_event(&kernel_output) else {
        panic!("expected UhidEvent::OutputPacket");
    };

    let init_resp = device.handle_packet(&parsed_init, now);
    assert_eq!(init_resp.len(), 1);
    let input2 = encode_input2_event(&init_resp[0]);
    assert_eq!(u16::from_le_bytes([input2[4], input2[5]]), 64);

    // Extract allocated channel ID and verify capabilities.
    assert_eq!(&init_resp[0][7..15], &nonce);
    let cid = u32::from_be_bytes([
        init_resp[0][15],
        init_resp[0][16],
        init_resp[0][17],
        init_resp[0][18],
    ]);
    assert_eq!(init_resp[0][23], PASS2KEY_CAPABILITIES);

    // 3. Simulate client requesting CTAP2 authenticatorGetInfo over CTAPHID_CBOR.
    let info_req =
        encode_message(cid, CtapHidCommand::Cbor, &[CtapCommand::GetInfo as u8]).expect("cbor");
    let info_resp_packets = device.handle_packet(&info_req[0], now);
    assert_ne!(info_resp_packets, [] as [[u8; HID_REPORT_SIZE]; 0]);

    // Reassemble response packets just as libfido2 / Chromium do.
    let total_len = usize::from(u16::from_be_bytes([
        info_resp_packets[0][5],
        info_resp_packets[0][6],
    ]));
    let mut payload = Vec::with_capacity(total_len);
    let first_take = total_len.min(57);
    payload.extend_from_slice(&info_resp_packets[0][7..7 + first_take]);
    for (seq, pkt) in info_resp_packets.iter().skip(1).enumerate() {
        assert_eq!(pkt[4], u8::try_from(seq).unwrap());
        let take = (total_len - payload.len()).min(59);
        payload.extend_from_slice(&pkt[5..5 + take]);
    }
    assert_eq!(payload.len(), total_len);
    assert_eq!(payload[0], CtapStatus::Ok.as_u8());

    let value = decode_cbor(&payload[1..]).expect("valid canonical CBOR");
    let map = value.as_map().expect("CBOR map");
    assert_eq!(map.len(), 4);
    assert_eq!(
        map[1].1.as_bytes().map(Vec::as_slice),
        Some(PASS2KEY_AAGUID.as_slice())
    );
    assert_eq!(
        i128::from(map[3].1.as_integer().unwrap()),
        i128::from(DEFAULT_MAX_MSG_SIZE)
    );
}
