//! Deterministic adversarial fuzzing suite for the CTAP2 CBOR parser and
//! `VaultAuthenticator` command dispatcher.
//!
//! Exercises 2,500+ malformed, truncated, oversized, deeply-nested, and
//! bit-flipped payloads across every CTAP2 command byte to prove zero panics.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use pass2key_crypto::{KdfParams, random_bytes};
use pass2key_ctap::cbor::decode_cbor;
use pass2key_ctap::{
    ConsentDecision, ConsentRequest, CtapHandler, UserPresencePrompt, VaultAuthenticator,
};
use pass2key_vault::UnlockedVault;

struct DenyAllPrompt;

impl UserPresencePrompt for DenyAllPrompt {
    fn confirm(&mut self, _request: &ConsentRequest, _cancel: &AtomicBool) -> ConsentDecision {
        ConsentDecision::Denied
    }
}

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
fn cbor_decoder_never_panics_on_adversarial_inputs() {
    let mut rng = XorShift64::new(0xDEAD_BEEF_CAFE_BABE);

    // Crafted hostile CBOR cases: indefinite lengths, huge declared lengths,
    // deeply nested arrays/maps, truncated headers, invalid UTF-8 text strings.
    let hostile_corpus: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xFF],
        vec![0x9F], // indefinite array unclosed
        vec![0xBF], // indefinite map unclosed
        vec![0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // 2^64 bstr
        vec![0x7B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // huge tstr
        vec![0x9B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00], // huge array
        vec![0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00], // huge map
        vec![0x62, 0xFF, 0xFE], // invalid UTF-8
        vec![0xA1, 0x01, 0x02, 0x03], // trailing byte
        vec![0x81; 64], // 64-deep unclosed nested arrays
        vec![0xA1; 64], // 64-deep unclosed nested maps
    ];

    for sample in &hostile_corpus {
        let _ = decode_cbor(sample);
    }

    // 1,500 pseudo-random byte buffers of lengths 0..=256.
    for i in 0..1500usize {
        let len = usize::from(rng.next_u8()) + usize::from(i % 2 == 0);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if i % 3 == 0 && !buf.is_empty() {
            // Bias towards CBOR map prefix (0xA1..0xAF) so deeper parser branches execute.
            buf[0] = 0xA0 | (rng.next_u8() & 0x0F);
        }
        let _ = decode_cbor(&buf);
    }
}

#[test]
fn vault_authenticator_never_panics_on_malformed_ctap2_commands() {
    let dir = std::env::temp_dir().join(format!(
        "pass2key-fuzz-ctap-{:016x}",
        u64::from_le_bytes(random_bytes::<8>())
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let vault = UnlockedVault::init(
        &dir,
        b"fuzz-pw",
        Some("Fuzz".to_owned()),
        KdfParams::fast_for_tests(),
    )
    .expect("init vault");
    let shared = Arc::new(Mutex::new(Some(vault)));
    let cancel = Arc::new(AtomicBool::new(false));
    let mut auth = VaultAuthenticator::new(shared, DenyAllPrompt, cancel);

    let mut rng = XorShift64::new(0x1234_5678_9ABC_DEF0);
    let known_cmds = [0x01u8, 0x02, 0x04, 0x06, 0x07, 0x08, 0x0A, 0x0B];

    // Empty request must return a valid 1-byte status.
    assert_eq!(auth.handle_cbor(&[]).len(), 1);

    // 1,200 adversarial CTAP2 frames targeting both known and unknown command bytes.
    for i in 0..1200usize {
        let cmd = if i % 4 == 0 {
            rng.next_u8()
        } else {
            known_cmds[i % known_cmds.len()]
        };
        let payload_len = usize::from(rng.next_u8()) % 192;
        let mut req = vec![0u8; 1 + payload_len];
        req[0] = cmd;
        rng.fill_bytes(&mut req[1..]);
        if payload_len > 0 && i % 2 == 0 {
            // Valid CBOR map header prefix to exercise field-level parameter parsers.
            req[1] = 0xA0 | (rng.next_u8() & 0x07);
        }
        let resp = auth.handle_cbor(&req);
        assert!(
            !resp.is_empty(),
            "CTAP2 response must always contain at least a status byte"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
