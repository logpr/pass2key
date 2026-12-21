//! Live end-to-end verification of `pass2key` over real Linux `/dev/uhid`
//! against real `libfido2` (`fido2-token`, `fido2-cred`, `fido2-assert`).
//!
//! Verifies:
//! 1. Linux kernel `hidraw` enumeration via `fido2-token -L`
//! 2. CTAP 2.1 `authenticatorGetInfo` parsing via `fido2-token -I`
//! 3. `authenticatorClientPIN` `setPIN` (`fido2-token -S`) & `changePIN` (`fido2-token -C`)
//! 4. GitHub/Google-style discoverable + PIN-verified + `credProtect=2`
//!    passkey registration (`fido2-cred -M -r -v -c 2`)
//! 5. Wrong PIN rejection + persistent retry counter decrement (`8 -> 7`)
//! 6. PIN-verified discoverable login (`fido2-assert -G -r -v`) AND OpenSSL/libfido2
//!    ES256 signature + UV flag verification (`fido2-assert -V -v`)
//! 7. Encrypted vault persistence (passkey, `sign_count`, PIN, `auto_lock_secs`)
//!    across lock/reopen and zero plaintext leak on disk

#![cfg(target_os = "linux")]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pass2key_core::DeviceIdentity;
use pass2key_crypto::random_bytes;
use pass2key_ctap::{ConsentDecision, ConsentRequest, UserPresencePrompt, VaultAuthenticator};
use pass2key_hid::session::{UhidSessionConfig, run_uhid_session};
use pass2key_vault::{UnlockedVault, VaultKdfParams, vault_file_path};

struct TestAutoApprovePrompt;

impl UserPresencePrompt for TestAutoApprovePrompt {
    fn confirm(&mut self, _request: &ConsentRequest, _cancel: &AtomicBool) -> ConsentDecision {
        ConsentDecision::Approved
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let n = random_bytes::<6>();
    let mut hex = String::with_capacity(12);
    for b in n {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let dir = std::env::temp_dir().join(format!("pass2key-live-{name}-{hex}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn find_pass2key_hidraw(marker: &str, deadline: Instant) -> Option<String> {
    while Instant::now() < deadline {
        if let Ok(out) = Command::new("fido2-token").arg("-L").output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if line.contains(marker)
                    && let Some((dev, _)) = line.split_once(':')
                {
                    return Some(dev.trim().to_owned());
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
}

fn run_with_stdin(bin: &str, args: &[&str], stdin_data: &str) -> (bool, String, String) {
    // Detach from controlling `/dev/tty` via `setsid -w` so libfido2 CLI tools
    // read PIN inputs deterministically from piped `stdin`.
    let mut full_args = Vec::with_capacity(args.len() + 2);
    full_args.push("-w");
    full_args.push(bin);
    full_args.extend_from_slice(args);
    let mut child = Command::new("setsid")
        .args(&full_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn setsid {bin}: {e}"));
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_data.as_bytes());
    }
    let out = child.wait_with_output().expect("wait child");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
#[ignore = "requires writable /dev/uhid and libfido2 CLI tools on the Linux host"]
#[allow(clippy::too_many_lines)]
fn live_uhid_libfido2_ctap21_pin_github_passkey_e2e() {
    assert!(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/uhid")
            .is_ok(),
        "/dev/uhid must be readable/writable"
    );

    let workdir = temp_dir("e2e");
    let vault_root = workdir.join("usb");
    fs::create_dir_all(&vault_root).expect("mkdir usb");

    let master_pw = b"live-e2e-master-password-2026";
    let mut vault = UnlockedVault::init(
        &vault_root,
        master_pw,
        Some("LiveTestUSB".to_owned()),
        VaultKdfParams::fast_for_tests(),
    )
    .expect("init vault");
    vault.set_auto_lock_secs(900).expect("persist auto_lock");

    let shared_vault = Arc::new(Mutex::new(Some(vault)));
    let shutdown = Arc::new(AtomicBool::new(false));
    let cancel = Arc::new(AtomicBool::new(false));

    let t_vault = Arc::clone(&shared_vault);
    let t_shutdown = Arc::clone(&shutdown);
    let t_cancel = Arc::clone(&cancel);

    let test_marker = "pass2key E2E Test";
    let uhid_handle = std::thread::spawn(move || {
        let auth = VaultAuthenticator::new(t_vault, TestAutoApprovePrompt, Arc::clone(&t_cancel));
        let identity = DeviceIdentity {
            name: test_marker.to_owned(),
            ..DeviceIdentity::default()
        };
        run_uhid_session(
            &UhidSessionConfig {
                identity,
                duration: Some(Duration::from_secs(30)),
            },
            auth,
            &t_shutdown,
            &t_cancel,
        )
        .expect("run_uhid_session");
    });

    // 1. Discover virtual UHID FIDO2 device via libfido2 (`fido2-token -L`).
    let dev = find_pass2key_hidraw(test_marker, Instant::now() + Duration::from_secs(5))
        .expect("fido2-token -L did not discover pass2key E2E hidraw device");
    eprintln!("[E2E] 1. Discovered UHID device: {dev}");

    // 2. Inspect CTAP 2.1 GetInfo via `fido2-token -I`.
    let (ok, info_out, info_err) = run_with_stdin("fido2-token", &["-I", &dev], "");
    assert!(ok, "fido2-token -I failed: {info_err}");
    assert!(info_out.contains("FIDO_2_1"), "expected FIDO_2_1");
    assert!(info_out.contains("credProtect"), "expected credProtect");
    assert!(info_out.contains("hmac-secret"), "expected hmac-secret");
    assert!(info_out.contains("credMgmt"), "expected credMgmt");
    assert!(info_out.contains("eddsa"), "expected eddsa (-8)");
    assert!(info_out.contains("noclientPin"), "expected clientPin unset");
    assert!(
        info_out.contains("pinUvAuthToken"),
        "expected pinUvAuthToken"
    );
    eprintln!(
        "[E2E] 2. CTAP 2.1 GetInfo (ES256 + Ed25519 + hmac-secret + credMgmt) verified by libfido2"
    );

    // 3. Configure CTAP2 PIN (`123456`) via `fido2-token -S`, then change to `654321` via `-C`.
    let (ok, _, pin_err) = run_with_stdin("fido2-token", &["-S", &dev], "123456\n123456\n");
    assert!(ok, "fido2-token -S (setPIN) failed: {pin_err}");

    let (ok, _, chg_err) = run_with_stdin("fido2-token", &["-C", &dev], "123456\n654321\n654321\n");
    assert!(ok, "fido2-token -C (changePIN) failed: {chg_err}");

    let (ok, after_pin_out, after_pin_err) = run_with_stdin("fido2-token", &["-I", &dev], "");
    assert!(ok, "fido2-token -I after changePIN failed: {after_pin_err}");
    assert!(
        after_pin_out.contains("clientPin") && !after_pin_out.contains("noclientPin"),
        "expected clientPin=true after setPIN/changePIN"
    );
    eprintln!("[E2E] 3. CTAP 2.1 setPIN + changePIN verified by libfido2");

    // 4. Register a GitHub-style discoverable + PIN-verified + credProtect=2 passkey,
    // then verify its packed self-attestation & extract the ES256 pubkey via `fido2-cred -V`!
    let cred_in = workdir.join("cred_in");
    let cred_out = workdir.join("cred_out");
    let pubkey_out = workdir.join("pubkey_out");
    fs::write(
        &cred_in,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngithub.com\noctocat@github.com\nAQIDBAUGBwg=\n",
    )
    .expect("write cred_in");

    let (ok, _, mc_err) = run_with_stdin(
        "fido2-cred",
        &[
            "-M",
            "-r",
            "-v",
            "-c",
            "2",
            "-i",
            cred_in.to_str().unwrap(),
            "-o",
            cred_out.to_str().unwrap(),
            &dev,
            "es256",
        ],
        "654321\n",
    );
    assert!(ok, "fido2-cred -M -r -v -c 2 failed: {mc_err}");

    let (ok, _, ver_err) = run_with_stdin(
        "fido2-cred",
        &[
            "-V",
            "-v",
            "-c",
            "2",
            "-i",
            cred_out.to_str().unwrap(),
            "-o",
            pubkey_out.to_str().unwrap(),
            "es256",
        ],
        "",
    );
    assert!(
        ok,
        "fido2-cred -V -v -c 2 self-attestation verification failed: {ver_err}"
    );

    let pubkey_lines: Vec<String> = fs::read_to_string(&pubkey_out)
        .expect("read pubkey_out")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let pem_start = pubkey_lines
        .iter()
        .position(|l| l.contains("BEGIN PUBLIC KEY"))
        .expect("PEM start in pubkey_out");
    let pem_file = workdir.join("pubkey.pem");
    fs::write(&pem_file, pubkey_lines[pem_start..].join("\n") + "\n").expect("write pubkey.pem");
    eprintln!(
        "[E2E] 4. GitHub discoverable + UV + credProtect=2 + packed self-attestation verified by fido2-cred -V!"
    );

    // 5. Wrong PIN must be rejected and decrement retries (`8 -> 7`).
    let assert_in = workdir.join("assert_in");
    let assert_out = workdir.join("assert_out");
    fs::write(
        &assert_in,
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\ngithub.com\n",
    )
    .expect("write assert_in");

    let (ok_bad, _, _) = run_with_stdin(
        "fido2-assert",
        &[
            "-G",
            "-r",
            "-v",
            "-i",
            assert_in.to_str().unwrap(),
            "-o",
            assert_out.to_str().unwrap(),
            &dev,
        ],
        "000000\n",
    );
    assert!(!ok_bad, "wrong PIN must be rejected by authenticator");

    let (ok, info_retry, _) = run_with_stdin("fido2-token", &["-I", &dev], "");
    assert!(ok && info_retry.contains("pin retries: 7"));
    eprintln!("[E2E] 5. Wrong PIN rejected and retry counter decremented (8 -> 7)");

    // 6. Correct PIN (`654321`) succeeds for discoverable GitHub login and resets retries -> 8.
    let (ok, _, ga_err) = run_with_stdin(
        "fido2-assert",
        &[
            "-G",
            "-r",
            "-v",
            "-i",
            assert_in.to_str().unwrap(),
            "-o",
            assert_out.to_str().unwrap(),
            &dev,
        ],
        "654321\n",
    );
    assert!(ok, "fido2-assert -G -r -v failed: {ga_err}");

    let (ok, _, av_err) = run_with_stdin(
        "fido2-assert",
        &[
            "-V",
            "-v",
            "-i",
            assert_out.to_str().unwrap(),
            pem_file.to_str().unwrap(),
            "es256",
        ],
        "",
    );
    assert!(
        ok,
        "fido2-assert -V -v signature verification failed: {av_err}"
    );

    let (ok, info_reset, _) = run_with_stdin("fido2-token", &["-I", &dev], "");
    assert!(ok && info_reset.contains("pin retries: 8"));
    eprintln!("[E2E] 6. GitHub discoverable + PIN login & ES256 signature verified by libfido2!");

    // 7. Register and verify an Ed25519 (`eddsa`) + `hmac-secret` (`-h`) discoverable passkey!
    let ed_in = workdir.join("ed_in");
    let ed_cred_out = workdir.join("ed_cred_out");
    let ed_pub_out = workdir.join("ed_pub_out");
    fs::write(
        &ed_in,
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nssh.example.org\ndev@ssh.example.org\nCQkJCQkJCQk=\n",
    )
    .expect("write ed_in");

    let (ok, _, ed_mc_err) = run_with_stdin(
        "fido2-cred",
        &[
            "-M",
            "-r",
            "-v",
            "-h",
            "-i",
            ed_in.to_str().unwrap(),
            "-o",
            ed_cred_out.to_str().unwrap(),
            &dev,
            "eddsa",
        ],
        "654321\n",
    );
    assert!(ok, "fido2-cred -M -r -v -h eddsa failed: {ed_mc_err}");

    let (ok, _, ed_ver_err) = run_with_stdin(
        "fido2-cred",
        &[
            "-V",
            "-v",
            "-h",
            "-i",
            ed_cred_out.to_str().unwrap(),
            "-o",
            ed_pub_out.to_str().unwrap(),
            "eddsa",
        ],
        "",
    );
    assert!(ok, "fido2-cred -V -v -h eddsa failed: {ed_ver_err}");

    let ed_pub_lines: Vec<String> = fs::read_to_string(&ed_pub_out)
        .expect("read ed_pub_out")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let ed_pem_start = ed_pub_lines
        .iter()
        .position(|l| l.contains("BEGIN PUBLIC KEY"))
        .expect("Ed25519 PEM start");
    let ed_pem = workdir.join("ed_pub.pem");
    fs::write(&ed_pem, ed_pub_lines[ed_pem_start..].join("\n") + "\n").expect("write ed_pub.pem");

    let ed_assert_in = workdir.join("ed_assert_in");
    let ed_assert_out = workdir.join("ed_assert_out");
    fs::write(
        &ed_assert_in,
        "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\nssh.example.org\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n",
    )
    .expect("write ed_assert_in");
    let (ok, _, ed_ga_err) = run_with_stdin(
        "fido2-assert",
        &[
            "-G",
            "-r",
            "-v",
            "-h",
            "-i",
            ed_assert_in.to_str().unwrap(),
            "-o",
            ed_assert_out.to_str().unwrap(),
            &dev,
        ],
        "654321\n",
    );
    assert!(ok, "fido2-assert -G -r -v -h eddsa failed: {ed_ga_err}");

    let (ok, _, ed_av_err) = run_with_stdin(
        "fido2-assert",
        &[
            "-V",
            "-v",
            "-h",
            "-i",
            ed_assert_out.to_str().unwrap(),
            ed_pem.to_str().unwrap(),
            "eddsa",
        ],
        "",
    );
    assert!(ok, "fido2-assert -V -v -h eddsa failed: {ed_av_err}");
    eprintln!(
        "[E2E] 7. Ed25519 (-8) + hmac-secret (PRF) registration & login verified by libfido2!"
    );

    // 8. Verify CTAP 2.1 CredentialManagement (`0x0A`) via `fido2-token -L -r`, `-L -k`, and `-D`.
    let (ok, rps_out, rps_err) = run_with_stdin("fido2-token", &["-L", "-r", &dev], "654321\n");
    assert!(ok, "fido2-token -L -r failed: {rps_err}");
    assert!(
        rps_out.contains("github.com"),
        "missing github.com in RPs: {rps_out}"
    );
    assert!(
        rps_out.contains("ssh.example.org"),
        "missing ssh.example.org in RPs: {rps_out}"
    );

    let (ok, rk_out, rk_err) =
        run_with_stdin("fido2-token", &["-L", "-k", "github.com", &dev], "654321\n");
    assert!(ok, "fido2-token -L -k github.com failed: {rk_err}");
    assert!(
        rk_out.contains("AQIDBAUGBwg=") && rk_out.contains("es256"),
        "missing expected github.com credential in fido2-token -L -k output: {rk_out}"
    );
    // Extract base64 credential ID from the first line (`00: <cred_id_b64> ...`).
    let cred_id_b64 = rk_out
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .expect("cred id b64 in fido2-token -L -k output");

    let (ok, _, del_err) =
        run_with_stdin("fido2-token", &["-D", "-i", cred_id_b64, &dev], "654321\n");
    assert!(ok, "fido2-token -D (deleteCredential) failed: {del_err}");
    eprintln!(
        "[E2E] 8. CTAP 2.1 CredentialManagement (list RPs, list creds, delete cred) verified by libfido2!"
    );

    // 9. Shut down UHID, drop & zeroize vault, verify encryption + full persistence across reopen.
    shutdown.store(true, Ordering::SeqCst);
    uhid_handle.join().expect("join uhid thread");
    if let Ok(mut guard) = shared_vault.lock() {
        *guard = None;
    }

    let raw_disk = fs::read(vault_file_path(&vault_root)).expect("read vault.p2k");
    assert!(
        !raw_disk.windows(15).any(|w| w == b"ssh.example.org"),
        "PLAINTEXT LEAK: ssh.example.org found in vault.p2k!"
    );
    assert!(
        !raw_disk.windows(6).any(|w| w == b"654321"),
        "PLAINTEXT LEAK: PIN found in vault.p2k!"
    );

    assert!(UnlockedVault::open(&vault_root, b"wrong-password").is_err());
    let reopened = UnlockedVault::open(&vault_root, master_pw).expect("reopen persisted vault");
    assert!(reopened.has_pin(), "PIN must persist across reopen");
    assert_eq!(
        reopened.config().auto_lock_secs,
        900,
        "auto_lock_secs must persist across reopen"
    );
    let creds = reopened.list_credentials();
    assert_eq!(
        creds.len(),
        1,
        "github.com was deleted via CredMgmt; ssh.example.org must remain"
    );
    assert_eq!(creds[0].rp_id, "ssh.example.org");
    assert_eq!(creds[0].user_name.as_deref(), Some("dev@ssh.example.org"));
    assert_eq!(
        creds[0].algorithm,
        pass2key_vault::CredentialAlgorithm::Ed25519
    );
    assert!(creds[0].has_hmac_secret);
    assert!(creds[0].discoverable);
    assert_eq!(creds[0].sign_count, 1);

    let _ = fs::remove_dir_all(&workdir);
    eprintln!("[E2E] 9. Encrypted vault persistence & zero plaintext leak verified!");
}
