//! Pluggable **System Auth Provider** architecture for **Quick Unlock** (ADR 0025, ADR 0043).
//!
//! Platform adapters implement [`SystemAuthProvider`] so **Omawarden Engine** can verify
//! user presence inside the resident daemon without coupling daemon state to Linux Polkit
//! or invoking real OS dialogs in automated tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub mod macos;

/// Default interactive authentication prompt timeout shared across platforms.
pub const DEFAULT_AUTH_TIMEOUT: Duration = crate::polkit::DEFAULT_CHECK_TIMEOUT;

/// Default localized reason presented when prompting for **Quick Unlock**.
pub const DEFAULT_AUTH_REASON: &str = "Unlock your Omawarden vault";

/// Outcome of a **System Auth Provider** verification attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemAuthOutcome {
    /// User presence was verified.
    Authorized,
    /// User explicitly cancelled/denied or authentication failed; counts toward 3-strike wipe.
    Denied,
    /// System authentication infrastructure or interactive session is unavailable;
    /// does not count toward the 3-strike wipe and falls back to **Master Password**.
    Unavailable(String),
}

/// Platform-specific system authentication adapter used by **Omawarden Engine**
/// to gate **Quick Unlock** (ADR 0025, ADR 0043).
pub trait SystemAuthProvider: Send + Sync {
    /// Short stable identifier for diagnostics and logging (e.g. `"polkit"`, `"macos-local-auth"`).
    fn name(&self) -> &'static str;

    /// Passive readiness check: must perform zero writes and zero user prompts.
    fn is_available(&self) -> bool;

    /// Optional human-readable reason when [`Self::is_available`] returns `false`.
    fn unavailable_reason(&self) -> Option<String> {
        None
    }

    /// Prompts the operating system to verify user presence within `timeout`.
    fn authenticate(&self, reason: &str, timeout: Duration) -> SystemAuthOutcome;
}

/// Resolve `pkcheck` from trusted root-owned system locations only.
///
/// A plain `PATH` lookup would let a same-UID process plant a fake `pkcheck`
/// in `~/.local/bin` that authorizes every quick unlock without a dialog.
pub fn resolve_trusted_pkcheck() -> Option<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for candidate in ["/usr/bin/pkcheck", "/usr/sbin/pkcheck"] {
        let path = Path::new(candidate);
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        if meta.uid() != 0 {
            continue;
        }
        if meta.permissions().mode() & 0o022 != 0 {
            continue;
        }
        return Some(path.to_path_buf());
    }
    None
}

/// Linux Polkit **System Auth Provider** backed by `pkcheck` (ADR 0025).
#[derive(Debug, Clone)]
pub struct PolkitAuthProvider {
    binary: PathBuf,
    policy_registered: bool,
}

impl PolkitAuthProvider {
    /// Constructs a provider with explicit `pkcheck` binary path and policy registration state.
    pub fn new(binary: PathBuf, policy_registered: bool) -> Self {
        Self {
            binary,
            policy_registered,
        }
    }

    /// Detects host `pkcheck` and packaged Polkit policy registration once at daemon startup.
    pub fn detect() -> Self {
        let binary = resolve_trusted_pkcheck().unwrap_or_default();
        let policy_registered = crate::polkit::policy_registered(crate::polkit::POLKIT_ACTION_ID);
        Self::new(binary, policy_registered)
    }
}

impl SystemAuthProvider for PolkitAuthProvider {
    fn name(&self) -> &'static str {
        "polkit"
    }

    fn is_available(&self) -> bool {
        !self.binary.as_os_str().is_empty() && self.policy_registered
    }

    fn unavailable_reason(&self) -> Option<String> {
        if self.binary.as_os_str().is_empty() {
            Some("Trusted pkcheck binary not found.".to_string())
        } else if !self.policy_registered {
            Some("Polkit unlock policy is not registered.".to_string())
        } else {
            None
        }
    }

    fn authenticate(&self, _reason: &str, timeout: Duration) -> SystemAuthOutcome {
        if !self.is_available() {
            return SystemAuthOutcome::Unavailable(
                self.unavailable_reason()
                    .unwrap_or_else(|| "Polkit is unavailable.".to_string()),
            );
        }
        match crate::polkit::check(crate::polkit::POLKIT_ACTION_ID, &self.binary, timeout) {
            crate::polkit::PolkitOutcome::Authorized => SystemAuthOutcome::Authorized,
            crate::polkit::PolkitOutcome::Denied => SystemAuthOutcome::Denied,
            crate::polkit::PolkitOutcome::Unavailable(reason) => {
                SystemAuthOutcome::Unavailable(reason)
            }
        }
    }
}

/// Fail-closed fallback provider for platforms without a supported **System Auth Provider**.
#[derive(Debug, Clone)]
pub struct UnavailableSystemAuthProvider {
    reason: String,
}

impl UnavailableSystemAuthProvider {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl SystemAuthProvider for UnavailableSystemAuthProvider {
    fn name(&self) -> &'static str {
        "unavailable"
    }

    fn is_available(&self) -> bool {
        false
    }

    fn unavailable_reason(&self) -> Option<String> {
        Some(self.reason.clone())
    }

    fn authenticate(&self, _reason: &str, _timeout: Duration) -> SystemAuthOutcome {
        SystemAuthOutcome::Unavailable(self.reason.clone())
    }
}

/// Resolves the platform-default **System Auth Provider** for the current target OS.
pub fn resolve_default_provider() -> Arc<dyn SystemAuthProvider> {
    #[cfg(target_os = "linux")]
    {
        Arc::new(PolkitAuthProvider::detect())
    }
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsLocalAuthProvider::new())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Arc::new(UnavailableSystemAuthProvider::new(
            "System authentication is not supported on this platform.",
        ))
    }
}

/// Deterministic in-memory mock **System Auth Provider** for unit and daemon tests.
#[cfg(test)]
pub struct MockSystemAuthProvider {
    available: std::sync::atomic::AtomicBool,
    outcomes: std::sync::Mutex<std::collections::VecDeque<SystemAuthOutcome>>,
    fallback: SystemAuthOutcome,
    calls: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl MockSystemAuthProvider {
    pub fn new(available: bool, outcomes: impl IntoIterator<Item = SystemAuthOutcome>) -> Self {
        Self {
            available: std::sync::atomic::AtomicBool::new(available),
            outcomes: std::sync::Mutex::new(outcomes.into_iter().collect()),
            fallback: SystemAuthOutcome::Denied,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn always(available: bool, outcome: SystemAuthOutcome) -> Self {
        Self {
            available: std::sync::atomic::AtomicBool::new(available),
            outcomes: std::sync::Mutex::new(std::collections::VecDeque::new()),
            fallback: outcome,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl SystemAuthProvider for MockSystemAuthProvider {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn is_available(&self) -> bool {
        self.available.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn unavailable_reason(&self) -> Option<String> {
        (!self.is_available()).then(|| "Mock system auth unavailable.".to_string())
    }

    fn authenticate(&self, _reason: &str, _timeout: Duration) -> SystemAuthOutcome {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if !self.is_available() {
            return SystemAuthOutcome::Unavailable("Mock system auth unavailable.".to_string());
        }
        self.outcomes
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or_else(|| self.fallback.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polkit_provider_requires_both_binary_and_policy() {
        let missing_bin = PolkitAuthProvider::new(PathBuf::new(), true);
        assert!(!missing_bin.is_available());
        assert!(missing_bin.unavailable_reason().is_some());

        let missing_policy = PolkitAuthProvider::new(PathBuf::from("/usr/bin/pkcheck"), false);
        assert!(!missing_policy.is_available());
        assert!(missing_policy.unavailable_reason().is_some());

        let ready = PolkitAuthProvider::new(PathBuf::from("/usr/bin/pkcheck"), true);
        assert!(ready.is_available());
        assert_eq!(ready.unavailable_reason(), None);
        assert_eq!(ready.name(), "polkit");
    }

    #[test]
    fn unavailable_provider_always_fails_closed() {
        let provider = UnavailableSystemAuthProvider::new("No platform provider");
        assert!(!provider.is_available());
        assert_eq!(
            provider.unavailable_reason().as_deref(),
            Some("No platform provider")
        );
        assert_eq!(
            provider.authenticate(DEFAULT_AUTH_REASON, DEFAULT_AUTH_TIMEOUT),
            SystemAuthOutcome::Unavailable("No platform provider".to_string())
        );
    }
}
