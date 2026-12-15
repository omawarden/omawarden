//! macOS `LocalAuthentication` **System Auth Provider** (ADR 0043).
//!
//! Uses `LAContext` with `LAPolicy::DeviceOwnerAuthentication` inside the resident
//! daemon so macOS natively prioritizes Touch ID / Apple Watch and automatically
//! falls back to the macOS login password dialog—with zero Keychain writes and
//! zero paid Apple Developer / `DataProtectionKeychain` entitlements.

use super::SystemAuthOutcome;

/// `LAErrorAuthenticationFailed` (`-1`).
pub const LA_ERROR_AUTHENTICATION_FAILED: isize = -1;
/// `LAErrorUserCancel` (`-2`).
pub const LA_ERROR_USER_CANCEL: isize = -2;
/// `LAErrorUserFallback` (`-3`).
pub const LA_ERROR_USER_FALLBACK: isize = -3;
/// `LAErrorSystemCancel` (`-4`).
pub const LA_ERROR_SYSTEM_CANCEL: isize = -4;
/// `LAErrorPasscodeNotSet` (`-5`).
pub const LA_ERROR_PASSCODE_NOT_SET: isize = -5;
/// `LAErrorBiometryNotAvailable` (`-6`).
pub const LA_ERROR_BIOMETRY_NOT_AVAILABLE: isize = -6;
/// `LAErrorBiometryNotEnrolled` (`-7`).
pub const LA_ERROR_BIOMETRY_NOT_ENROLLED: isize = -7;
/// `LAErrorBiometryLockout` (`-8`).
pub const LA_ERROR_BIOMETRY_LOCKOUT: isize = -8;
/// `LAErrorAppCancel` (`-9`).
pub const LA_ERROR_APP_CANCEL: isize = -9;
/// `LAErrorInvalidContext` (`-10`).
pub const LA_ERROR_INVALID_CONTEXT: isize = -10;
/// `LAErrorNotInteractive` (`-1004`).
pub const LA_ERROR_NOT_INTERACTIVE: isize = -1004;

/// Formats a `LocalAuthentication` error code with an optional localized description.
pub fn format_la_error(code: isize, description: Option<&str>) -> String {
    match description.map(str::trim).filter(|s| !s.is_empty()) {
        Some(desc) => format!("macOS LocalAuthentication error (LAError {code}): {desc}"),
        None => format!("macOS LocalAuthentication error (LAError {code})"),
    }
}

/// Maps a macOS `LAError` code to the ADR 0025 / ADR 0043 [`SystemAuthOutcome`].
///
/// - Explicit user denials/failures (`-1`, `-2`, `-3`) map to [`SystemAuthOutcome::Denied`]
///   and count toward the 3-strike **Hard Lock** wipe.
/// - Non-interactive sessions, missing passcode, system/app cancellations, and other
///   framework errors map to [`SystemAuthOutcome::Unavailable`] and never count toward
///   the 3-strike wipe.
pub fn map_la_error(code: isize, description: Option<&str>) -> SystemAuthOutcome {
    match code {
        LA_ERROR_AUTHENTICATION_FAILED | LA_ERROR_USER_CANCEL | LA_ERROR_USER_FALLBACK => {
            SystemAuthOutcome::Denied
        }
        _ => SystemAuthOutcome::Unavailable(format_la_error(code, description)),
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::{format_la_error, map_la_error, LA_ERROR_NOT_INTERACTIVE};
    use crate::system_auth::{SystemAuthOutcome, SystemAuthProvider};
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    const CALLER_SECURITY_SESSION: u32 = 0xffff_ffff;
    const SESSION_HAS_GRAPHIC_ACCESS: u32 = 0x0010;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SessionGetInfo(session: u32, session_id: *mut u32, attributes: *mut u32) -> i32;
    }

    fn has_interactive_aqua_session() -> bool {
        let mut session_id: u32 = 0;
        let mut attrs: u32 = 0;
        let status =
            unsafe { SessionGetInfo(CALLER_SECURITY_SESSION, &mut session_id, &mut attrs) };
        status == 0 && (attrs & SESSION_HAS_GRAPHIC_ACCESS) != 0
    }

    /// macOS **System Auth Provider** backed by `LocalAuthentication.framework`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct MacOsLocalAuthProvider;

    impl MacOsLocalAuthProvider {
        pub fn new() -> Self {
            Self
        }

        fn probe_policy() -> Result<(), (isize, Option<String>)> {
            if !has_interactive_aqua_session() {
                return Err((
                    LA_ERROR_NOT_INTERACTIVE,
                    Some(
                        "macOS LocalAuthentication requires an interactive desktop session.".into(),
                    ),
                ));
            }
            let context = unsafe { LAContext::new() };
            match unsafe { context.canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthentication) } {
                Ok(()) => Ok(()),
                Err(err) => Err((err.code(), Some(err.localizedDescription().to_string()))),
            }
        }
    }

    impl SystemAuthProvider for MacOsLocalAuthProvider {
        fn name(&self) -> &'static str {
            "macos-local-auth"
        }

        fn is_available(&self) -> bool {
            Self::probe_policy().is_ok()
        }

        fn unavailable_reason(&self) -> Option<String> {
            Self::probe_policy()
                .err()
                .map(|(code, desc)| format_la_error(code, desc.as_deref()))
        }

        fn authenticate(&self, reason: &str, timeout: Duration) -> SystemAuthOutcome {
            if let Err((code, desc)) = Self::probe_policy() {
                return map_la_error(code, desc.as_deref());
            }

            let context = unsafe { LAContext::new() };
            let reason_ns = NSString::from_str(reason);
            let (tx, rx) = mpsc::channel();

            let block = RcBlock::new(move |success: Bool, error: *mut NSError| {
                let outcome = if success.as_bool() {
                    SystemAuthOutcome::Authorized
                } else if !error.is_null() {
                    let err_ref = unsafe { &*error };
                    let code = err_ref.code();
                    let desc = err_ref.localizedDescription().to_string();
                    map_la_error(code, Some(&desc))
                } else {
                    SystemAuthOutcome::Unavailable(
                        "macOS LocalAuthentication failed without an error.".to_string(),
                    )
                };
                let _ = tx.send(outcome);
            });

            unsafe {
                context.evaluatePolicy_localizedReason_reply(
                    LAPolicy::DeviceOwnerAuthentication,
                    &reason_ns,
                    &block,
                );
            }

            match rx.recv_timeout(timeout) {
                Ok(outcome) => outcome,
                Err(RecvTimeoutError::Timeout) => {
                    unsafe {
                        context.invalidate();
                    }
                    SystemAuthOutcome::Unavailable(
                        "macOS LocalAuthentication timed out.".to_string(),
                    )
                }
                Err(RecvTimeoutError::Disconnected) => SystemAuthOutcome::Unavailable(
                    "macOS LocalAuthentication reply channel closed.".to_string(),
                ),
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use native::MacOsLocalAuthProvider;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_denials_and_user_cancellations_map_to_denied() {
        for code in [
            LA_ERROR_AUTHENTICATION_FAILED,
            LA_ERROR_USER_CANCEL,
            LA_ERROR_USER_FALLBACK,
        ] {
            assert_eq!(
                map_la_error(code, Some("user canceled")),
                SystemAuthOutcome::Denied,
                "LAError {code} must count as Denied"
            );
        }
    }

    #[test]
    fn infrastructure_and_system_interruptions_map_to_unavailable() {
        for code in [
            LA_ERROR_SYSTEM_CANCEL,
            LA_ERROR_PASSCODE_NOT_SET,
            LA_ERROR_BIOMETRY_NOT_AVAILABLE,
            LA_ERROR_BIOMETRY_NOT_ENROLLED,
            LA_ERROR_BIOMETRY_LOCKOUT,
            LA_ERROR_APP_CANCEL,
            LA_ERROR_INVALID_CONTEXT,
            LA_ERROR_NOT_INTERACTIVE,
            -9999,
        ] {
            match map_la_error(code, Some("detail")) {
                SystemAuthOutcome::Unavailable(msg) => {
                    assert!(msg.contains(&format!("LAError {code}")), "got: {msg}");
                    assert!(msg.contains("detail"), "got: {msg}");
                }
                other => panic!("LAError {code} must map to Unavailable, got {other:?}"),
            }
        }
    }

    #[test]
    fn format_la_error_handles_empty_or_missing_description() {
        assert_eq!(
            format_la_error(LA_ERROR_NOT_INTERACTIVE, None),
            "macOS LocalAuthentication error (LAError -1004)"
        );
        assert_eq!(
            format_la_error(LA_ERROR_PASSCODE_NOT_SET, Some("   ")),
            "macOS LocalAuthentication error (LAError -5)"
        );
    }
}
