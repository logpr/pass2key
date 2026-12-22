//! Foreground UHID authenticator runners for Phase 1 (discovery) and Phase 2 (vault-backed).

#[cfg(target_os = "linux")]
mod linux_runner {
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use pass2key_core::{DeviceIdentity, PASS2KEY_AAGUID, format_aaguid};
    use pass2key_ctap::{
        ConsentDecision, ConsentOperation, ConsentRequest, Phase1Authenticator, UserPresencePrompt,
        VaultAuthenticator,
    };
    use pass2key_hid::session::{UhidSessionConfig, run_uhid_session};
    use pass2key_usb::is_vault_still_present;
    use pass2key_vault::UnlockedVault;
    use tracing::{info, warn};

    fn spawn_signal_watcher() -> Result<Arc<AtomicBool>> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::clone(&shutdown);

        std::thread::Builder::new()
            .name("pass2key-signal".to_owned())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let mut sigint =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                            .ok();
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .ok();
                    std::future::poll_fn(|cx| {
                        if let Some(ref mut s) = sigint
                            && s.poll_recv(cx).is_ready()
                        {
                            return std::task::Poll::Ready(());
                        }
                        if let Some(ref mut s) = sigterm
                            && s.poll_recv(cx).is_ready()
                        {
                            return std::task::Poll::Ready(());
                        }
                        std::task::Poll::Pending
                    })
                    .await;
                    shutdown_flag.store(true, Ordering::SeqCst);
                });
            })
            .context("failed to spawn signal watcher thread")?;

        Ok(shutdown)
    }

    /// Terminal User Presence prompt for headless / CLI usage.
    ///
    /// Never auto-approves requests. Displays Relying Party ID, operation type, and
    /// account metadata and requires explicit `y` confirmation.
    #[derive(Debug)]
    struct TerminalPrompt;

    impl UserPresencePrompt for TerminalPrompt {
        fn confirm(&mut self, request: &ConsentRequest, cancel: &AtomicBool) -> ConsentDecision {
            let op_label = match request.operation {
                ConsentOperation::MakeCredential => "REGISTER NEW PASSKEY (MakeCredential)",
                ConsentOperation::GetAssertion => "AUTHENTICATE WITH PASSKEY (GetAssertion)",
                ConsentOperation::ExcludeListCheck => "VERIFY EXISTING PASSKEY (ExcludeList)",
                ConsentOperation::Selection => "SELECT SECURITY KEY (authenticatorSelection)",
                ConsentOperation::Reset => "FACTORY RESET VAULT (WIPES ALL PASSKEYS + PIN!)",
            };

            eprintln!();
            eprintln!("========================================================");
            eprintln!("  pass2key — WebAuthn Confirmation Required");
            eprintln!("  Operation:     {op_label}");
            eprintln!("  Relying Party: {}", request.rp_id);
            if let Some(ref rp_name) = request.rp_name {
                eprintln!("  Site Name:     {rp_name}");
            }
            if let Some(ref user) = request.user_name {
                eprintln!("  Account:       {user}");
            }
            eprintln!(
                "  Discoverable:  {}",
                if request.discoverable { "yes" } else { "no" }
            );
            eprintln!("========================================================");
            if request.operation == ConsentOperation::Reset {
                eprint!("TYPE 'RESET' TO WIPE ALL PASSKEYS AND PIN (anything else cancels): ");
            } else {
                eprint!("Approve this request? [y/N]: ");
            }
            let _ = io::stderr().flush();

            // Read response on a helper thread so we can honor CTAPHID_CANCEL and a 30s timeout.
            let (tx, rx) = std::sync::mpsc::channel::<String>();
            let _ = std::thread::Builder::new()
                .name("pass2key-tty-prompt".to_owned())
                .spawn(move || {
                    let mut line = String::new();
                    if io::stdin().read_line(&mut line).is_ok() {
                        let _ = tx.send(line);
                    }
                });

            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if cancel.load(Ordering::SeqCst) {
                    eprintln!("\nRequest cancelled by browser/client.");
                    return ConsentDecision::Cancelled;
                }
                if Instant::now() >= deadline {
                    eprintln!("\nConfirmation timed out.");
                    return ConsentDecision::TimedOut;
                }
                if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
                    if request.operation == ConsentOperation::Reset {
                        return if line.trim() == "RESET" {
                            ConsentDecision::Approved
                        } else {
                            ConsentDecision::Denied
                        };
                    }
                    let trimmed = line.trim().to_ascii_lowercase();
                    return if trimmed == "y" || trimmed == "yes" {
                        ConsentDecision::Approved
                    } else {
                        ConsentDecision::Denied
                    };
                }
            }
        }
    }

    /// Run the Phase 1 discovery-only virtual authenticator (no vault required).
    pub fn run_phase1_authenticator(
        device_name: Option<String>,
        duration_secs: Option<u64>,
    ) -> Result<()> {
        let mut identity = DeviceIdentity::default();
        if let Some(name) = device_name {
            identity.name = name;
        }

        let shutdown = spawn_signal_watcher()?;
        let cancel_flag = Arc::new(AtomicBool::new(false));

        info!(
            device = %identity.name,
            aaguid = %format_aaguid(&PASS2KEY_AAGUID),
            "starting Phase 1 discovery-only virtual FIDO2 authenticator (Ctrl+C to stop)"
        );

        run_uhid_session(
        &UhidSessionConfig {
            identity,
            duration: duration_secs.map(Duration::from_secs),
        },
        Phase1Authenticator::default(),
        &shutdown,
        &cancel_flag,
    )
    .with_context(|| {
        "failed to run virtual UHID device (run `pass2key doctor` to check /dev/uhid permissions)"
    })
    }

    /// Run the Phase 2 vault-backed virtual FIDO2 authenticator with live USB
    /// removal protection and explicit terminal User Presence prompts.
    pub fn run_phase2_authenticator(
        vault: UnlockedVault,
        device_name: Option<String>,
        duration_secs: Option<u64>,
    ) -> Result<()> {
        let mut identity = DeviceIdentity::default();
        if let Some(name) = device_name {
            identity.name = name;
        }

        let usb_root: PathBuf = vault.usb_root().to_path_buf();
        let label = vault.config().label.clone();
        let cred_count = vault.credential_count();

        let shared_vault = Arc::new(Mutex::new(Some(vault)));
        let shutdown = spawn_signal_watcher()?;
        let cancel_flag = Arc::new(AtomicBool::new(false));

        // Monitor USB vault presence so unexpected USB unplug immediately cancels
        // pending requests, destroys the virtual UHID device, and zeroizes memory.
        let unplug_shutdown = Arc::clone(&shutdown);
        let unplug_cancel = Arc::clone(&cancel_flag);
        let unplug_vault = Arc::clone(&shared_vault);
        let watched_root = usb_root.clone();
        let watcher_thread = std::thread::Builder::new()
        .name("pass2key-usb-guard".to_owned())
        .spawn(move || {
            while !unplug_shutdown.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(500));
                if !is_vault_still_present(&watched_root) {
                    warn!(
                        path = %watched_root.display(),
                        "USB vault removed unexpectedly — locking vault and deactivating authenticator"
                    );
                    unplug_cancel.store(true, Ordering::SeqCst);
                    unplug_shutdown.store(true, Ordering::SeqCst);
                    if let Ok(mut guard) = unplug_vault.lock() {
                        *guard = None; // Drop zeroizes KEK and private keys.
                    }
                    break;
                }
            }
        })
        .context("failed to spawn USB presence monitor")?;

        info!(
            device = %identity.name,
            vault = %usb_root.display(),
            label = %label,
            credentials = cred_count,
            aaguid = %format_aaguid(&PASS2KEY_AAGUID),
            "pass2key virtual FIDO2 authenticator ACTIVE (Ctrl+C or unplug USB to lock)"
        );

        let authenticator = VaultAuthenticator::new(
            Arc::clone(&shared_vault),
            TerminalPrompt,
            Arc::clone(&cancel_flag),
        );

        let result = run_uhid_session(
        &UhidSessionConfig {
            identity,
            duration: duration_secs.map(Duration::from_secs),
        },
        authenticator,
        &shutdown,
        &cancel_flag,
    )
    .with_context(|| {
        "failed to run virtual UHID device (run `pass2key doctor` to check /dev/uhid permissions)"
    });

        // Guarantee vault lock + memory zeroization on exit.
        shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = shared_vault.lock() {
            *guard = None;
        }
        let _ = watcher_thread.join();

        result
    }
}

#[cfg(target_os = "linux")]
pub use linux_runner::{run_phase1_authenticator, run_phase2_authenticator};

#[cfg(not(target_os = "linux"))]
pub fn run_phase1_authenticator(
    _device_name: Option<String>,
    _duration_secs: Option<u64>,
) -> anyhow::Result<()> {
    anyhow::bail!(
        "virtual FIDO2 UHID mode requires Linux `/dev/uhid`. On {}, use `pass2key` vault commands (init, credentials, backup, restore, sync, recovery, verify, config) or `pass2key-ui`.",
        std::env::consts::OS
    )
}

#[cfg(not(target_os = "linux"))]
pub fn run_phase2_authenticator(
    _vault: pass2key_vault::UnlockedVault,
    _device_name: Option<String>,
    _duration_secs: Option<u64>,
) -> anyhow::Result<()> {
    anyhow::bail!(
        "virtual FIDO2 UHID mode requires Linux `/dev/uhid`. On {}, your vault unlocked successfully, and all portable management/sync/backup/recovery features are supported.",
        std::env::consts::OS
    )
}
