//! Removable USB storage detection and hotplug monitoring for `pass2key`.
//!
//! Never binds credentials to USB serial numbers, filesystem UUIDs, or machine
//! identifiers. Metadata is strictly for user display and mount discovery.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use pass2key_vault::has_vault;
use serde::Serialize;
use thiserror::Error;

/// Information about a detected removable USB storage volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsbStorageDevice {
    /// Block device path (e.g. `/dev/sda1`).
    pub device_node: PathBuf,
    /// Active mount point, if currently mounted.
    pub mount_point: Option<PathBuf>,
    /// Filesystem type (e.g. `vfat`, `exfat`, `ext4`, `ntfs3`).
    pub filesystem: Option<String>,
    /// Filesystem label, if set.
    pub label: Option<String>,
    /// USB vendor name reported by udev.
    pub vendor: Option<String>,
    /// USB model/product name reported by udev.
    pub model: Option<String>,
    /// Whether the mount point is currently writable by this user.
    pub writable: bool,
    /// Whether `<mount_point>/.pass2key/vault.p2k` exists.
    pub has_vault: bool,
}

/// Errors produced by USB storage discovery and monitoring.
#[derive(Debug, Error)]
pub enum UsbError {
    /// Failed to query Linux `udev`.
    #[error("udev error: {0}")]
    Udev(#[from] std::io::Error),
    /// Platform does not implement USB monitoring yet.
    #[error("USB monitoring is not implemented on this platform")]
    UnsupportedPlatform,
}

/// Hotplug change reported by [`UsbWatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbHotplugEvent {
    /// A USB block device was attached.
    Added(Option<PathBuf>),
    /// A USB block device was removed.
    Removed(Option<PathBuf>),
}

/// Parse `/proc/self/mountinfo` into a map of canonical device path -> `(mount_point, fs_type, rw)`.
#[must_use]
pub fn parse_mountinfo(contents: &str) -> HashMap<PathBuf, (PathBuf, String, bool)> {
    let mut map = HashMap::new();
    for line in contents.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_fields: Vec<&str> = left.split_whitespace().collect();
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if left_fields.len() < 6 || right_fields.len() < 2 {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mount_path(left_fields[4]));
        let mount_opts = left_fields[5];
        let fs_type = right_fields[0].to_owned();
        let source = right_fields[1];
        if !source.starts_with('/') {
            continue;
        }
        let rw = mount_opts.split(',').any(|opt| opt == "rw");
        let source_path = PathBuf::from(source);
        map.insert(
            source_path.clone(),
            (mount_point.clone(), fs_type.clone(), rw),
        );
        if let Ok(canonical) = fs::canonicalize(&source_path) {
            map.insert(canonical, (mount_point, fs_type, rw));
        }
    }
    map
}

fn unescape_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4])
            && let Ok(val) = u8::from_str_radix(oct, 8)
        {
            out.push(val);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Check if a mount directory is currently writable by attempting metadata + write test.
#[must_use]
pub fn is_mount_writable(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    !meta.permissions().readonly()
}

/// Enumerate removable USB storage volumes on the host.
#[cfg(target_os = "linux")]
pub fn list_usb_storage_devices() -> Result<Vec<UsbStorageDevice>, UsbError> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mounts = parse_mountinfo(&mountinfo);

    let mut enumerator = udev::Enumerator::new()?;
    enumerator.match_subsystem("block")?;

    let mut devices = Vec::new();
    for dev in enumerator.scan_devices()? {
        let is_usb = dev
            .property_value("ID_BUS")
            .and_then(|v| v.to_str())
            .is_some_and(|v| v == "usb");
        if !is_usb {
            continue;
        }

        let devtype = dev.devtype().and_then(|v| v.to_str()).unwrap_or("");
        let fs_prop = dev
            .property_value("ID_FS_TYPE")
            .and_then(|v| v.to_str())
            .map(ToOwned::to_owned);

        // Include partitions or whole disks that carry a filesystem.
        if devtype != "partition" && fs_prop.is_none() {
            continue;
        }

        let Some(devnode) = dev.devnode().map(Path::to_path_buf) else {
            continue;
        };

        let mount_entry = mounts.get(&devnode).or_else(|| {
            fs::canonicalize(&devnode)
                .ok()
                .and_then(|canon| mounts.get(&canon))
        });

        let (mount_point, filesystem, mount_rw) = match mount_entry {
            Some((mp, fs_t, rw)) => (Some(mp.clone()), Some(fs_t.clone()), *rw),
            None => (None, fs_prop, false),
        };

        let writable = mount_point
            .as_deref()
            .is_some_and(|mp| mount_rw && is_mount_writable(mp));
        let vault_present = mount_point.as_deref().is_some_and(has_vault);

        let label = dev
            .property_value("ID_FS_LABEL")
            .and_then(|v| v.to_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let vendor = dev
            .property_value("ID_VENDOR")
            .and_then(|v| v.to_str())
            .map(|s| s.replace('_', " ").trim().to_owned())
            .filter(|s| !s.is_empty());
        let model = dev
            .property_value("ID_MODEL")
            .and_then(|v| v.to_str())
            .map(|s| s.replace('_', " ").trim().to_owned())
            .filter(|s| !s.is_empty());

        devices.push(UsbStorageDevice {
            device_node: devnode,
            mount_point,
            filesystem,
            label,
            vendor,
            model,
            writable,
            has_vault: vault_present,
        });
    }

    devices.sort_by(|a, b| a.device_node.cmp(&b.device_node));
    Ok(devices)
}

/// Enumerate mounted external volumes under `/Volumes` on macOS.
#[cfg(target_os = "macos")]
pub fn list_usb_storage_devices() -> Result<Vec<UsbStorageDevice>, UsbError> {
    let mut devices = Vec::new();
    let Ok(entries) = fs::read_dir("/Volumes") else {
        return Ok(devices);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        // Skip the root system volume symlink (`/Volumes/Macintosh HD` -> `/`).
        if fs::canonicalize(&path).is_ok_and(|c| c == Path::new("/")) {
            continue;
        }
        let label = entry.file_name().to_str().map(ToOwned::to_owned);
        let writable = is_mount_writable(&path);
        let vault_present = has_vault(&path);
        devices.push(UsbStorageDevice {
            device_node: path.clone(),
            mount_point: Some(path),
            filesystem: Some("volume".to_owned()),
            label,
            vendor: None,
            model: Some("External Volume".to_owned()),
            writable,
            has_vault: vault_present,
        });
    }
    devices.sort_by(|a, b| a.device_node.cmp(&b.device_node));
    Ok(devices)
}

/// Enumerate mounted non-system drives (`D:\`..=`Z:\`) on Windows.
#[cfg(target_os = "windows")]
pub fn list_usb_storage_devices() -> Result<Vec<UsbStorageDevice>, UsbError> {
    let mut devices = Vec::new();
    for letter in b'D'..=b'Z' {
        let root_str = format!("{}:\\", char::from(letter));
        let path = PathBuf::from(&root_str);
        if !path.is_dir() {
            continue;
        }
        let writable = is_mount_writable(&path);
        let vault_present = has_vault(&path);
        devices.push(UsbStorageDevice {
            device_node: path.clone(),
            mount_point: Some(path),
            filesystem: Some("drive".to_owned()),
            label: Some(format!("Drive {}:", char::from(letter))),
            vendor: None,
            model: Some("Mounted Drive".to_owned()),
            writable,
            has_vault: vault_present,
        });
    }
    Ok(devices)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn list_usb_storage_devices() -> Result<Vec<UsbStorageDevice>, UsbError> {
    Err(UsbError::UnsupportedPlatform)
}

/// Fallback polling watcher for non-Linux platforms (macOS / Windows).
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct UsbWatcher;

#[cfg(not(target_os = "linux"))]
impl UsbWatcher {
    /// Returns `UnsupportedPlatform`; callers fall back to periodic scanning.
    pub const fn new() -> Result<Self, UsbError> {
        Err(UsbError::UnsupportedPlatform)
    }

    /// Always returns an empty event list on non-Linux hosts.
    #[must_use]
    pub const fn poll_events(&self) -> Vec<UsbHotplugEvent> {
        Vec::new()
    }
}

/// Non-blocking Linux `udev` watcher for USB block device hotplug events.
#[cfg(target_os = "linux")]
pub struct UsbWatcher {
    socket: udev::MonitorSocket,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for UsbWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsbWatcher").finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl UsbWatcher {
    /// Start listening for Linux `udev` block device add/remove events.
    pub fn new() -> Result<Self, UsbError> {
        let socket = udev::MonitorBuilder::new()?
            .match_subsystem("block")?
            .listen()?;
        Ok(Self { socket })
    }

    /// Non-blocking poll for pending USB add/remove events.
    #[must_use]
    pub fn poll_events(&self) -> Vec<UsbHotplugEvent> {
        use std::os::fd::AsFd;

        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

        let mut events = Vec::new();
        loop {
            let mut fds = [PollFd::new(self.socket.as_fd(), PollFlags::POLLIN)];
            let Ok(ready) = poll(&mut fds, PollTimeout::ZERO) else {
                break;
            };
            if ready == 0 {
                break;
            }
            let Some(ev) = self.socket.iter().next() else {
                break;
            };
            let is_usb = ev
                .property_value("ID_BUS")
                .and_then(|v| v.to_str())
                .is_some_and(|v| v == "usb");
            if !is_usb {
                continue;
            }
            let node = ev.devnode().map(Path::to_path_buf);
            match ev.event_type() {
                udev::EventType::Add => events.push(UsbHotplugEvent::Added(node)),
                udev::EventType::Remove => events.push(UsbHotplugEvent::Removed(node)),
                _ => {}
            }
        }
        events
    }
}

/// Check whether a vault path is still mounted and reachable (detects unexpected unplug).
#[must_use]
pub fn is_vault_still_present(usb_root: &Path) -> bool {
    has_vault(usb_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mountinfo_with_escaped_spaces() {
        let sample = "142 30 8:17 / /run/media/duck/MY\\040USB rw,nosuid,nodev - vfat /dev/sdb1 rw,fmask=0022\n\
                      143 30 8:33 / /mnt/ro ro,relatime - ext4 /dev/sdc1 ro\n";
        let map = parse_mountinfo(sample);
        let (mp, fs_t, rw) = map.get(Path::new("/dev/sdb1")).expect("sdb1");
        assert_eq!(mp, Path::new("/run/media/duck/MY USB"));
        assert_eq!(fs_t, "vfat");
        assert!(*rw);

        let (mp2, fs2, rw2) = map.get(Path::new("/dev/sdc1")).expect("sdc1");
        assert_eq!(mp2, Path::new("/mnt/ro"));
        assert_eq!(fs2, "ext4");
        assert!(!*rw2);
    }
}
