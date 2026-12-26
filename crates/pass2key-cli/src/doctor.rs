//! System diagnostics for `pass2key doctor`.

use std::env;
#[cfg(target_os = "linux")]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use std::path::Path;

use serde::Serialize;

/// Severity / outcome of an individual diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Requirement satisfied.
    Ok,
    /// Non-fatal warning or optional dependency missing.
    Warn,
    /// Blocking issue that prevents native UHID operation.
    Fail,
}

/// Result of a single host diagnostic check.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticCheck {
    /// Short identifier for the check.
    pub name: &'static str,
    /// Pass/warn/fail status.
    pub status: CheckStatus,
    /// Observed state summary.
    pub detail: String,
    /// Optional remediation guidance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Complete report emitted by `pass2key doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    /// Whether all blocking checks succeeded.
    pub ready_for_phase1: bool,
    /// Individual diagnostic check results.
    pub checks: Vec<DiagnosticCheck>,
}

/// Run all system diagnostics for the current host OS.
#[must_use]
pub fn run_diagnostics() -> DoctorReport {
    #[cfg(target_os = "linux")]
    let checks = vec![
        check_uhid_device(),
        check_uhid_udev_rule(),
        check_systemd_fido_rules(),
        check_libfido2(),
        check_browsers(),
        check_desktop_session(),
    ];

    #[cfg(not(target_os = "linux"))]
    let checks = vec![check_non_linux_platform(), check_browsers()];

    let ready_for_phase1 = !checks.iter().any(|c| c.status == CheckStatus::Fail);
    DoctorReport {
        ready_for_phase1,
        checks,
    }
}

#[cfg(not(target_os = "linux"))]
fn check_non_linux_platform() -> DiagnosticCheck {
    let os = env::consts::OS;
    let detail = if os == "windows" {
        "Windows detected: portable USB vault management, backup, sync, and 24-word recovery work natively. Virtual FIDO2 HID requires a Microsoft-signed VHF driver (not yet bundled)."
    } else if os == "macos" {
        "macOS detected: portable USB vault management, backup, sync, and 24-word recovery work natively. Virtual FIDO2 HID requires an Apple-signed IOHIDUserDevice entitlement."
    } else {
        "Non-Linux platform: portable USB vault management works natively; virtual FIDO2 UHID requires Linux /dev/uhid."
    };
    DiagnosticCheck {
        name: "virtual_fido2_hid",
        status: CheckStatus::Warn,
        detail: detail.to_owned(),
        remediation: None,
    }
}

#[cfg(target_os = "linux")]
fn check_uhid_device() -> DiagnosticCheck {
    let path = Path::new("/dev/uhid");
    let Ok(meta) = fs::metadata(path) else {
        return DiagnosticCheck {
            name: "uhid_device",
            status: CheckStatus::Fail,
            detail: "/dev/uhid does not exist (kernel uhid module may not be loaded)".to_owned(),
            remediation: Some("Load the kernel module now and at boot: echo uhid | sudo tee /etc/modules-load.d/pass2key.conf && sudo modprobe uhid".to_owned()),
        };
    };

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o006) != 0 {
        return DiagnosticCheck {
            name: "uhid_device",
            status: CheckStatus::Warn,
            detail: format!(
                "/dev/uhid is world-accessible (mode {mode:04o}); this allows any local process to emulate HID keyboards"
            ),
            remediation: Some(
                "Restrict /dev/uhid to group pass2key (0660) using packaging/udev/70-pass2key-uhid.rules"
                    .to_owned(),
            ),
        };
    }

    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => DiagnosticCheck {
            name: "uhid_device",
            status: CheckStatus::Ok,
            detail: format!("/dev/uhid is readable and writable (mode {mode:04o})"),
            remediation: None,
        },
        Err(err) => DiagnosticCheck {
            name: "uhid_device",
            status: CheckStatus::Fail,
            detail: format!("/dev/uhid exists (mode {mode:04o}) but cannot be opened R/W: {err}"),
            remediation: Some(
                "Install packaging/udev/70-pass2key-uhid.rules, add your user to the `pass2key` group, reload udev, and re-login."
                    .to_owned(),
            ),
        },
    }
}

#[cfg(target_os = "linux")]
fn check_uhid_udev_rule() -> DiagnosticCheck {
    let rule_path = Path::new("/etc/udev/rules.d/70-pass2key-uhid.rules");
    if rule_path.exists() {
        DiagnosticCheck {
            name: "pass2key_udev_rule",
            status: CheckStatus::Ok,
            detail: format!("Installed at {}", rule_path.display()),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            name: "pass2key_udev_rule",
            status: CheckStatus::Warn,
            detail: format!("Not installed at {}", rule_path.display()),
            remediation: Some(
                "sudo install -Dm644 packaging/udev/70-pass2key-uhid.rules /etc/udev/rules.d/70-pass2key-uhid.rules && sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uhid"
                    .to_owned(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
fn check_systemd_fido_rules() -> DiagnosticCheck {
    let fido_id = Path::new("/usr/lib/udev/rules.d/60-fido-id.rules").exists();
    let uaccess = Path::new("/usr/lib/udev/rules.d/70-uaccess.rules").exists();

    if fido_id && uaccess {
        DiagnosticCheck {
            name: "systemd_fido_uaccess",
            status: CheckStatus::Ok,
            detail: "systemd 60-fido-id.rules and 70-uaccess.rules present (auto-tags 0xF1D0 hidraw devices for user access)".to_owned(),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            name: "systemd_fido_uaccess",
            status: CheckStatus::Warn,
            detail: format!("60-fido-id.rules={fido_id}, 70-uaccess.rules={uaccess}"),
            remediation: Some(
                "Ensure systemd-udevd FIDO rules are installed so browsers can access virtual /dev/hidraw* nodes."
                    .to_owned(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
fn check_libfido2() -> DiagnosticCheck {
    if find_in_path("fido2-token").is_some() {
        DiagnosticCheck {
            name: "libfido2_tools",
            status: CheckStatus::Ok,
            detail: "`fido2-token` found in PATH".to_owned(),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            name: "libfido2_tools",
            status: CheckStatus::Warn,
            detail: "`fido2-token` not found in PATH".to_owned(),
            remediation: Some("Install libfido2 on Arch Linux: sudo pacman -S libfido2".to_owned()),
        }
    }
}

fn check_browsers() -> DiagnosticCheck {
    let candidates = [
        ("chromium", "Chromium"),
        ("google-chrome-stable", "Google Chrome"),
        ("google-chrome", "Google Chrome"),
        ("firefox", "Firefox"),
    ];

    let mut found = Vec::new();
    for (bin, label) in candidates {
        if find_in_path(bin).is_some() && !found.contains(&label) {
            found.push(label);
        }
    }

    if found.is_empty() {
        DiagnosticCheck {
            name: "browsers",
            status: CheckStatus::Warn,
            detail: "No supported target browsers (Chromium, Chrome, Firefox) found in PATH"
                .to_owned(),
            remediation: Some(
                "Install Chromium or Firefox for browser WebAuthn verification.".to_owned(),
            ),
        }
    } else {
        DiagnosticCheck {
            name: "browsers",
            status: CheckStatus::Ok,
            detail: format!("Detected: {}", found.join(", ")),
            remediation: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn check_desktop_session() -> DiagnosticCheck {
    let wayland = env::var("WAYLAND_DISPLAY").ok();
    let hypr = env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
    let xdg_desktop = env::var("XDG_CURRENT_DESKTOP").ok();

    let detail = format!(
        "WAYLAND_DISPLAY={}, XDG_CURRENT_DESKTOP={}, hyprland={}",
        wayland.as_deref().unwrap_or("<unset>"),
        xdg_desktop.as_deref().unwrap_or("<unset>"),
        hypr.is_some()
    );

    DiagnosticCheck {
        name: "desktop_session",
        status: CheckStatus::Ok,
        detail,
        remediation: None,
    }
}

fn find_in_path(binary: &str) -> Option<std::path::PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
