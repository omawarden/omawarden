//! Stable device identity presented to Bitwarden identity endpoints.
//!
//! Bitwarden binds a new-device verification OTP to the `deviceIdentifier` of
//! the request that triggered the challenge. The identifier must therefore be
//! the same for the challenge and for the OTP submission, and stable across
//! process restarts.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rand_core::RngCore;

pub(crate) const DEVICE_ID_FILENAME: &str = "device-id";

const MACHINE_ID_PATHS: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

static CACHED_IDENTIFIER: Mutex<Option<String>> = Mutex::new(None);

/// Inputs to identifier resolution, kept injectable so every fallback path can
/// be exercised on any host.
#[derive(Clone)]
struct DeviceSources {
    machine_id_paths: Vec<PathBuf>,
    native_uuid: Option<fn() -> Option<String>>,
    persist_path: Option<PathBuf>,
}

/// Returns the stable device identifier used by every Bitwarden identity call.
pub fn get_device_identifier() -> String {
    {
        let cached = CACHED_IDENTIFIER
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(id) = cached.as_ref() {
            return id.clone();
        }
    }

    let resolved = resolve(&sources());
    let mut cached = CACHED_IDENTIFIER
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cached.get_or_insert(resolved).clone()
}

fn sources() -> DeviceSources {
    #[cfg(test)]
    if let Some(override_sources) = TEST_SOURCES
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
    {
        return override_sources.clone();
    }

    DeviceSources {
        machine_id_paths: MACHINE_ID_PATHS.iter().map(PathBuf::from).collect(),
        native_uuid: native_uuid_probe(),
        persist_path: config_dir().map(|dir| dir.join(DEVICE_ID_FILENAME)),
    }
}

fn native_uuid_probe() -> Option<fn() -> Option<String>> {
    #[cfg(target_os = "macos")]
    {
        Some(macos_host_uuid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
fn macos_host_uuid() -> Option<String> {
    let mut bytes = [0u8; 16];
    let timeout = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let result = unsafe { libc::gethostuuid(bytes.as_mut_ptr(), &timeout) };
    if result != 0 {
        crate::log_warn!(
            "omawarden:device",
            "gethostuuid failed: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }
    Some(format_uuid(&bytes))
}

fn resolve(sources: &DeviceSources) -> String {
    if let Some(path) = &sources.persist_path {
        if let Some(id) = read_uuid_file(path) {
            return id;
        }
    }

    let id = sources
        .machine_id_paths
        .iter()
        .find_map(|path| machine_id_uuid(path))
        .or_else(|| sources.native_uuid.and_then(|probe| probe()))
        .unwrap_or_else(random_uuid);

    if let Some(path) = &sources.persist_path {
        persist(path, &id);
    }
    id
}

fn persist(path: &Path, id: &str) {
    if let Some(parent) = path.parent() {
        if let Err(error) = crate::fs_util::create_secure_dir_all(parent, 0o700) {
            crate::log_warn!(
                "omawarden:device",
                "Cannot create device id directory: {}",
                error
            );
            return;
        }
    }
    if let Err(error) = crate::fs_util::atomic_write_str(path, id, 0o600) {
        crate::log_warn!("omawarden:device", "Cannot persist device id: {}", error);
    }
}

fn read_uuid_file(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let id = content.trim();
    if is_canonical_uuid(id) {
        Some(id.to_ascii_lowercase())
    } else {
        None
    }
}

fn machine_id_uuid(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let id = content.trim();
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &id[0..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..32]
    ))
}

fn is_canonical_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    })
}

fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format_uuid(&bytes)
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn config_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("OMAWARDEN_CONFIG_DIR") {
        let dir = dir.trim();
        if !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    if let Ok(base) = std::env::var("XDG_CONFIG_HOME") {
        let base = base.trim();
        if !base.is_empty() {
            return Some(PathBuf::from(base).join("omawarden"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home = home.trim();
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".config").join("omawarden"));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let profile = profile.trim();
        if !profile.is_empty() {
            return Some(
                PathBuf::from(profile)
                    .join("AppData")
                    .join("Roaming")
                    .join("omawarden"),
            );
        }
    }
    None
}

#[cfg(test)]
static TEST_SOURCES: Mutex<Option<DeviceSources>> = Mutex::new(None);

/// Forces the no-machine-id fallback path for tests and clears any cached id.
#[cfg(test)]
pub(crate) fn use_fallback_device_sources_for_test(persist_dir: &Path) {
    {
        let mut override_sources = TEST_SOURCES
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *override_sources = Some(DeviceSources {
            machine_id_paths: Vec::new(),
            native_uuid: None,
            persist_path: Some(persist_dir.join(DEVICE_ID_FILENAME)),
        });
    }
    let mut cached = CACHED_IDENTIFIER
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    *cached = None;
}

#[cfg(test)]
pub(crate) fn clear_device_sources_for_test() {
    {
        let mut override_sources = TEST_SOURCES
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *override_sources = None;
    }
    let mut cached = CACHED_IDENTIFIER
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    *cached = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fallback_sources(root: &Path) -> DeviceSources {
        DeviceSources {
            machine_id_paths: Vec::new(),
            native_uuid: None,
            persist_path: Some(root.join(DEVICE_ID_FILENAME)),
        }
    }

    #[test]
    fn test_fallback_identifier_is_stable_without_machine_id() {
        let root = tempfile::tempdir().unwrap();
        let sources = fallback_sources(root.path());

        let first = resolve(&sources);
        let second = resolve(&sources);

        assert_eq!(first, second);
        assert!(is_canonical_uuid(&first));
        assert_eq!(
            std::fs::read_to_string(root.path().join(DEVICE_ID_FILENAME)).unwrap(),
            first
        );
    }

    #[test]
    fn test_persisted_identifier_is_reused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(DEVICE_ID_FILENAME);
        let expected = "4e9d64b0-1111-4222-8333-9d67c83b1234";
        crate::fs_util::atomic_write_str(&path, expected, 0o600).unwrap();

        assert_eq!(resolve(&fallback_sources(root.path())), expected);
    }

    #[test]
    fn test_invalid_persisted_identifier_is_replaced() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(DEVICE_ID_FILENAME);
        crate::fs_util::atomic_write_str(&path, "not-a-uuid", 0o600).unwrap();

        let resolved = resolve(&fallback_sources(root.path()));

        assert!(is_canonical_uuid(&resolved));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), resolved);
    }

    #[test]
    fn test_machine_id_is_converted_to_uuid() {
        let root = tempfile::tempdir().unwrap();
        let machine_id = root.path().join("machine-id");
        std::fs::write(&machine_id, "4e9d64b01111422283339d67c83b1234\n").unwrap();

        let sources = DeviceSources {
            machine_id_paths: vec![machine_id],
            native_uuid: None,
            persist_path: Some(root.path().join(DEVICE_ID_FILENAME)),
        };

        assert_eq!(resolve(&sources), "4e9d64b0-1111-4222-8333-9d67c83b1234");
    }

    #[test]
    fn test_platform_uuid_is_persisted_for_reuse() {
        let root = tempfile::tempdir().unwrap();
        let expected = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let sources = DeviceSources {
            machine_id_paths: Vec::new(),
            native_uuid: Some(|| Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_string())),
            persist_path: Some(root.path().join(DEVICE_ID_FILENAME)),
        };

        assert_eq!(resolve(&sources), expected);
        assert_eq!(
            std::fs::read_to_string(root.path().join(DEVICE_ID_FILENAME)).unwrap(),
            expected
        );
    }

    #[test]
    fn test_persisted_identifier_file_is_private() {
        let root = tempfile::tempdir().unwrap();
        resolve(&fallback_sources(root.path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.path().join(DEVICE_ID_FILENAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_get_device_identifier_is_stable_across_calls() {
        let root = tempfile::tempdir().unwrap();
        let _env = crate::test_support::TestEnv::isolated();
        use_fallback_device_sources_for_test(root.path());

        let first = get_device_identifier();
        let second = get_device_identifier();
        assert_eq!(first, second);
        assert!(is_canonical_uuid(&first));

        crate::device::clear_device_sources_for_test();
    }

    #[test]
    fn test_default_resolution_persists_in_omawarden_config_dir() {
        let mut env = crate::test_support::TestEnv::isolated();
        let root = tempfile::tempdir().unwrap();
        env.set_var("OMAWARDEN_CONFIG_DIR", root.path());
        clear_device_sources_for_test();

        let id = get_device_identifier();

        assert!(is_canonical_uuid(&id));
        assert_eq!(
            std::fs::read_to_string(root.path().join(DEVICE_ID_FILENAME)).unwrap(),
            id
        );
        clear_device_sources_for_test();
    }
}
