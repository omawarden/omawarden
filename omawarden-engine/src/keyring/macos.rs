use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::credential_slots::CredentialSlot;
use crate::logging::sanitize_log_message;

use super::provider::KeyringProvider;
use super::{SCOPED_SERVICE_NAME, SERVICE_NAME};

/// Terminal command that unlocks the macOS default login Keychain in non-interactive sessions.
pub const MACOS_KEYCHAIN_UNLOCK_COMMAND: &str =
    "security unlock-keychain ~/Library/Keychains/login.keychain-db";

/// `Security.framework` `OSStatus` codes referenced by the macOS Keyring Provider.
pub const ERR_SEC_SUCCESS: i32 = 0;
pub const ERR_SEC_USER_CANCELED: i32 = -128;
pub const ERR_SEC_INVALID_OWNER_EDIT: i32 = -25244;
pub const ERR_SEC_AUTH_FAILED: i32 = -25293;
pub const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
pub const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
pub const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
pub const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

/// Mutually exclusive readiness states for the macOS login Keychain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeychainReadinessState {
    #[serde(rename = "ready")]
    Ready,
    #[serde(rename = "locked")]
    Locked,
    #[serde(rename = "interactionNotAllowed")]
    InteractionNotAllowed,
    #[serde(rename = "unsupported")]
    Unsupported,
}

impl KeychainReadinessState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Locked => "locked",
            Self::InteractionNotAllowed => "interactionNotAllowed",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Structured result of a passive macOS Keychain readiness probe or explicit unlock attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainReadiness {
    pub state: KeychainReadinessState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_status: Option<i32>,
    pub detail: String,
}

impl KeychainReadiness {
    pub fn ready(detail: impl Into<String>) -> Self {
        Self {
            state: KeychainReadinessState::Ready,
            os_status: None,
            detail: detail.into(),
        }
    }

    pub fn locked(os_status: Option<i32>, detail: impl Into<String>) -> Self {
        Self {
            state: KeychainReadinessState::Locked,
            os_status,
            detail: detail.into(),
        }
    }

    pub fn interaction_not_allowed(os_status: Option<i32>, detail: impl Into<String>) -> Self {
        Self {
            state: KeychainReadinessState::InteractionNotAllowed,
            os_status,
            detail: detail.into(),
        }
    }

    pub fn unsupported() -> Self {
        Self {
            state: KeychainReadinessState::Unsupported,
            os_status: None,
            detail: "macOS Keychain (Security.framework) is not supported on this host."
                .to_string(),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.state.is_ready()
    }
}

/// Raw passive probe facts collected from `Security.framework` without writing or prompting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum RawKeychainProbe {
    Unsupported,
    CopyDefaultFailed(i32),
    GetStatusFailed(i32),
    Unlocked,
    Locked {
        interaction_allowed: bool,
        has_graphic_access: bool,
    },
}

/// Returns a static fallback description for well-known `Security.framework` `OSStatus` codes.
fn static_os_status_description(status: i32) -> &'static str {
    match status {
        ERR_SEC_SUCCESS => "No error.",
        ERR_SEC_USER_CANCELED => "User canceled the operation.",
        ERR_SEC_INVALID_OWNER_EDIT => "Invalid attempt to change the owner of this item.",
        ERR_SEC_AUTH_FAILED => "The user name or passphrase you entered is not correct.",
        ERR_SEC_DUPLICATE_ITEM => "The specified item already exists in the keychain.",
        ERR_SEC_ITEM_NOT_FOUND => "The specified item could not be found in the keychain.",
        ERR_SEC_NO_DEFAULT_KEYCHAIN => "A default keychain could not be found.",
        ERR_SEC_INTERACTION_NOT_ALLOWED => "User interaction is not allowed.",
        _ => "Unknown Security.framework error.",
    }
}

/// Returns a sanitized human-readable description for a `Security.framework` `OSStatus`.
pub fn describe_os_status(status: i32) -> String {
    let raw = security_ffi::copy_error_message_string(status)
        .unwrap_or_else(|| static_os_status_description(status).to_string());
    sanitize_log_message(raw.trim())
}

/// Formats an `OSStatus` with its numeric code and sanitized description.
pub fn format_os_status(status: i32) -> String {
    format!("OSStatus {status} ({})", describe_os_status(status))
}

/// Canonical guidance for non-interactive background sessions (`OSStatus -25308`).
fn interaction_not_allowed_guidance() -> String {
    format!(
        "macOS Keychain cannot prompt in a non-interactive background session ({}). Unlock it in a terminal with: {}",
        format_os_status(ERR_SEC_INTERACTION_NOT_ALLOWED),
        MACOS_KEYCHAIN_UNLOCK_COMMAND
    )
}

/// Classifies raw passive Keychain probe facts into a structured `KeychainReadiness`.
pub(crate) fn classify_keychain_probe(probe: RawKeychainProbe) -> KeychainReadiness {
    match probe {
        RawKeychainProbe::Unsupported => KeychainReadiness::unsupported(),
        RawKeychainProbe::Unlocked => {
            KeychainReadiness::ready("macOS login Keychain is unlocked and ready.")
        }
        RawKeychainProbe::CopyDefaultFailed(ERR_SEC_INTERACTION_NOT_ALLOWED)
        | RawKeychainProbe::GetStatusFailed(ERR_SEC_INTERACTION_NOT_ALLOWED) => {
            KeychainReadiness::interaction_not_allowed(
                Some(ERR_SEC_INTERACTION_NOT_ALLOWED),
                interaction_not_allowed_guidance(),
            )
        }
        RawKeychainProbe::CopyDefaultFailed(status) => KeychainReadiness::locked(
            Some(status),
            format!(
                "macOS default login Keychain is unavailable ({}).",
                format_os_status(status)
            ),
        ),
        RawKeychainProbe::GetStatusFailed(status) => KeychainReadiness::locked(
            Some(status),
            format!(
                "Could not read macOS login Keychain status ({}).",
                format_os_status(status)
            ),
        ),
        RawKeychainProbe::Locked {
            interaction_allowed,
            has_graphic_access,
        } => {
            if !interaction_allowed || !has_graphic_access {
                KeychainReadiness::interaction_not_allowed(
                    Some(ERR_SEC_INTERACTION_NOT_ALLOWED),
                    interaction_not_allowed_guidance(),
                )
            } else {
                KeychainReadiness::locked(
                    None,
                    "macOS login Keychain is locked. Unlock it to allow Omawarden to store session tokens.",
                )
            }
        }
    }
}

/// Passively probes the macOS default login Keychain without writing items or prompting.
///
/// On non-macOS hosts, returns `KeychainReadinessState::Unsupported`.
pub fn probe_macos_keychain_readiness() -> KeychainReadiness {
    MacOsKeychainProvider::new().probe_readiness()
}

/// Explicitly triggers the native macOS Keychain unlock prompt in an interactive `Aqua` session.
///
/// If the Keychain is already unlocked, returns `Ready` immediately without prompting.
/// If invoked from a non-interactive `Background` session, returns `InteractionNotAllowed`
/// without hanging or prompting. On non-macOS hosts, returns `Unsupported`.
pub fn unlock_macos_keychain() -> KeychainReadiness {
    MacOsKeychainProvider::new().unlock_keychain()
}

/// Unlocks the macOS default login Keychain directly using the caller-supplied login password.
///
/// Unlike [`unlock_macos_keychain`], this invokes `SecKeychainUnlock(..., use_password = true)`
/// without requiring a macOS GUI prompt, so it works in both `Aqua` and non-interactive
/// `Background` sessions. The password buffer is zeroized immediately after the call and never
/// logged. On non-macOS hosts, returns `Unsupported`.
pub fn unlock_macos_keychain_with_password(password: &str) -> KeychainReadiness {
    MacOsKeychainProvider::new().unlock_keychain_with_password(password)
}

/// Low-level Keychain operations abstraction allowing `MacOsKeychainProvider`
/// to use native `Security.framework` FFI on macOS while remaining deterministically
/// testable on non-macOS CI hosts.
pub(crate) trait KeychainBackend: Send + Sync {
    fn probe_readiness(&self) -> KeychainReadiness;
    fn unlock_interactive(&self) -> Result<(), i32>;
    fn unlock_with_password(&self, password: &[u8]) -> Result<(), i32>;
    fn add(&self, service: &str, account: &str, label: &str, secret: &[u8]) -> Result<(), i32>;
    fn update(&self, service: &str, account: &str, label: &str, secret: &[u8]) -> Result<(), i32>;
    fn get(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, i32>;
    fn delete(&self, service: &str, account: Option<&str>) -> Result<(), i32>;
    fn has_any(&self, service: &str) -> Result<bool, i32>;
}

#[cfg(target_os = "macos")]
mod security_ffi {
    use std::ffi::{c_char, c_void, CStr};
    use std::ptr;

    use super::{
        classify_keychain_probe, KeychainBackend, KeychainReadiness, RawKeychainProbe,
        ERR_SEC_AUTH_FAILED, ERR_SEC_ITEM_NOT_FOUND, ERR_SEC_SUCCESS,
    };

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFBooleanRef = *const c_void;
    type CFIndex = isize;
    type OSStatus = i32;
    type SecKeychainRef = *const c_void;
    type SecKeychainStatus = u32;
    type SecuritySessionId = u32;
    type SessionAttributeBits = u32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_SEC_UNLOCK_STATE_STATUS: SecKeychainStatus = 1;
    const CALLER_SECURITY_SESSION: SecuritySessionId = u32::MAX;
    const SESSION_HAS_GRAPHIC_ACCESS: SessionAttributeBits = 0x0010;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        static kCFBooleanTrue: CFBooleanRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> u8;
        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFDictionaryCreateMutable(
            allocator: CFAllocatorRef,
            capacity: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFMutableDictionaryRef;
        fn CFDictionarySetValue(
            the_dict: CFMutableDictionaryRef,
            key: *const c_void,
            value: *const c_void,
        );
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrLabel: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecMatchLimit: CFStringRef;
        static kSecMatchLimitOne: CFStringRef;

        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef)
            -> OSStatus;
        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;

        fn SecKeychainCopyDefault(keychain: *mut SecKeychainRef) -> OSStatus;
        fn SecKeychainGetStatus(
            keychain: SecKeychainRef,
            keychain_status: *mut SecKeychainStatus,
        ) -> OSStatus;
        fn SecKeychainUnlock(
            keychain: SecKeychainRef,
            password_length: u32,
            password: *const c_void,
            use_password: u8,
        ) -> OSStatus;
        fn SecKeychainGetUserInteractionAllowed(state: *mut u8) -> OSStatus;
        fn SecCopyErrorMessageString(status: OSStatus, reserved: *mut c_void) -> CFStringRef;
        fn SessionGetInfo(
            session: SecuritySessionId,
            session_id: *mut SecuritySessionId,
            attributes: *mut SessionAttributeBits,
        ) -> OSStatus;
    }

    struct CfGuard(CFTypeRef);

    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    pub(super) fn copy_error_message_string(status: OSStatus) -> Option<String> {
        unsafe {
            let cf_str = SecCopyErrorMessageString(status, ptr::null_mut());
            if cf_str.is_null() {
                return None;
            }
            let _guard = CfGuard(cf_str);
            let len = CFStringGetLength(cf_str);
            let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
            if max_size <= 1 {
                return None;
            }
            let mut buf = vec![0u8; max_size as usize];
            if CFStringGetCString(
                cf_str,
                buf.as_mut_ptr() as *mut c_char,
                max_size,
                K_CF_STRING_ENCODING_UTF8,
            ) == 0
            {
                return None;
            }
            let cstr = CStr::from_ptr(buf.as_ptr() as *const c_char);
            let text = cstr.to_string_lossy().trim().to_string();
            (!text.is_empty()).then_some(text)
        }
    }

    unsafe fn cf_string(s: &str) -> Option<CfGuard> {
        let ptr = CFStringCreateWithBytes(
            kCFAllocatorDefault,
            s.as_ptr(),
            s.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
            0,
        );
        (!ptr.is_null()).then_some(CfGuard(ptr))
    }

    unsafe fn cf_data(bytes: &[u8]) -> Option<CfGuard> {
        let ptr = CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as CFIndex);
        (!ptr.is_null()).then_some(CfGuard(ptr))
    }

    unsafe fn cf_dict() -> Option<CfGuard> {
        let ptr = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        );
        (!ptr.is_null()).then_some(CfGuard(ptr as CFTypeRef))
    }

    unsafe fn dict_set(dict: &CfGuard, key: CFStringRef, value: CFTypeRef) {
        CFDictionarySetValue(dict.0 as CFMutableDictionaryRef, key, value);
    }

    pub struct NativeMacOsKeychainBackend;

    impl KeychainBackend for NativeMacOsKeychainBackend {
        fn probe_readiness(&self) -> KeychainReadiness {
            unsafe {
                let mut kc: SecKeychainRef = ptr::null();
                let copy_status = SecKeychainCopyDefault(&mut kc);
                if copy_status != ERR_SEC_SUCCESS || kc.is_null() {
                    return classify_keychain_probe(RawKeychainProbe::CopyDefaultFailed(
                        copy_status,
                    ));
                }
                let _kc_guard = CfGuard(kc);

                let mut kc_status: SecKeychainStatus = 0;
                let status = SecKeychainGetStatus(kc, &mut kc_status);
                if status != ERR_SEC_SUCCESS {
                    return classify_keychain_probe(RawKeychainProbe::GetStatusFailed(status));
                }
                if (kc_status & K_SEC_UNLOCK_STATE_STATUS) != 0 {
                    return classify_keychain_probe(RawKeychainProbe::Unlocked);
                }

                let mut allowed: u8 = 1;
                let allowed_status = SecKeychainGetUserInteractionAllowed(&mut allowed);
                let interaction_allowed = allowed_status == ERR_SEC_SUCCESS && allowed != 0;

                let mut sid: SecuritySessionId = 0;
                let mut attrs: SessionAttributeBits = 0;
                let session_status = SessionGetInfo(CALLER_SECURITY_SESSION, &mut sid, &mut attrs);
                let has_graphic_access =
                    session_status == ERR_SEC_SUCCESS && (attrs & SESSION_HAS_GRAPHIC_ACCESS) != 0;

                classify_keychain_probe(RawKeychainProbe::Locked {
                    interaction_allowed,
                    has_graphic_access,
                })
            }
        }

        fn unlock_interactive(&self) -> Result<(), i32> {
            unsafe {
                let mut kc: SecKeychainRef = ptr::null();
                let copy_status = SecKeychainCopyDefault(&mut kc);
                if copy_status != ERR_SEC_SUCCESS || kc.is_null() {
                    return Err(copy_status);
                }
                let _kc_guard = CfGuard(kc);

                let status = SecKeychainUnlock(kc, 0, ptr::null(), 0);
                if status == ERR_SEC_SUCCESS {
                    Ok(())
                } else {
                    Err(status)
                }
            }
        }

        fn unlock_with_password(&self, password: &[u8]) -> Result<(), i32> {
            let Ok(len) = u32::try_from(password.len()) else {
                return Err(ERR_SEC_AUTH_FAILED);
            };
            unsafe {
                let mut kc: SecKeychainRef = ptr::null();
                let copy_status = SecKeychainCopyDefault(&mut kc);
                if copy_status != ERR_SEC_SUCCESS || kc.is_null() {
                    return Err(copy_status);
                }
                let _kc_guard = CfGuard(kc);

                let status = SecKeychainUnlock(kc, len, password.as_ptr() as *const c_void, 1);
                if status == ERR_SEC_SUCCESS {
                    Ok(())
                } else {
                    Err(status)
                }
            }
        }

        fn add(&self, service: &str, account: &str, label: &str, secret: &[u8]) -> Result<(), i32> {
            unsafe {
                let svc = cf_string(service).ok_or(-1)?;
                let acc = cf_string(account).ok_or(-1)?;
                let lbl = cf_string(label).ok_or(-1)?;
                let data = cf_data(secret).ok_or(-1)?;

                let add_query = cf_dict().ok_or(-1)?;
                dict_set(&add_query, kSecClass, kSecClassGenericPassword);
                dict_set(&add_query, kSecAttrService, svc.0);
                dict_set(&add_query, kSecAttrAccount, acc.0);
                dict_set(&add_query, kSecAttrLabel, lbl.0);
                dict_set(&add_query, kSecValueData, data.0);

                let status = SecItemAdd(add_query.0, ptr::null_mut());
                if status == ERR_SEC_SUCCESS {
                    Ok(())
                } else {
                    Err(status)
                }
            }
        }

        fn update(
            &self,
            service: &str,
            account: &str,
            label: &str,
            secret: &[u8],
        ) -> Result<(), i32> {
            unsafe {
                let svc = cf_string(service).ok_or(-1)?;
                let acc = cf_string(account).ok_or(-1)?;
                let lbl = cf_string(label).ok_or(-1)?;
                let data = cf_data(secret).ok_or(-1)?;

                let match_query = cf_dict().ok_or(-1)?;
                dict_set(&match_query, kSecClass, kSecClassGenericPassword);
                dict_set(&match_query, kSecAttrService, svc.0);
                dict_set(&match_query, kSecAttrAccount, acc.0);

                let update_attrs = cf_dict().ok_or(-1)?;
                dict_set(&update_attrs, kSecAttrLabel, lbl.0);
                dict_set(&update_attrs, kSecValueData, data.0);

                let update_status = SecItemUpdate(match_query.0, update_attrs.0);
                if update_status == ERR_SEC_SUCCESS {
                    Ok(())
                } else {
                    Err(update_status)
                }
            }
        }

        fn get(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, i32> {
            unsafe {
                let svc = cf_string(service).ok_or(-1)?;
                let acc = cf_string(account).ok_or(-1)?;

                let query = cf_dict().ok_or(-1)?;
                dict_set(&query, kSecClass, kSecClassGenericPassword);
                dict_set(&query, kSecAttrService, svc.0);
                dict_set(&query, kSecAttrAccount, acc.0);
                dict_set(&query, kSecReturnData, kCFBooleanTrue);
                dict_set(&query, kSecMatchLimit, kSecMatchLimitOne);

                let mut result: CFTypeRef = ptr::null();
                let status = SecItemCopyMatching(query.0, &mut result);
                if status == ERR_SEC_ITEM_NOT_FOUND {
                    return Ok(None);
                }
                if status != ERR_SEC_SUCCESS || result.is_null() {
                    return Err(status);
                }
                let _guard = CfGuard(result);
                let len = CFDataGetLength(result as CFDataRef);
                if len <= 0 {
                    return Ok(None);
                }
                let ptr = CFDataGetBytePtr(result as CFDataRef);
                if ptr.is_null() {
                    return Ok(None);
                }
                let slice = std::slice::from_raw_parts(ptr, len as usize);
                Ok(Some(slice.to_vec()))
            }
        }

        fn delete(&self, service: &str, account: Option<&str>) -> Result<(), i32> {
            unsafe {
                let svc = cf_string(service).ok_or(-1)?;
                let query = cf_dict().ok_or(-1)?;
                dict_set(&query, kSecClass, kSecClassGenericPassword);
                dict_set(&query, kSecAttrService, svc.0);
                let _acc_guard = if let Some(acc) = account {
                    let g = cf_string(acc).ok_or(-1)?;
                    dict_set(&query, kSecAttrAccount, g.0);
                    Some(g)
                } else {
                    None
                };

                // On macOS file-based keychains, `SecItemDelete` does not accept
                // `kSecMatchLimit` (returns errSecParam) and may remove one matching
                // item per call. Loop until `errSecItemNotFound` when erasing a slot.
                if account.is_some() {
                    let status = SecItemDelete(query.0);
                    if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
                        Ok(())
                    } else {
                        Err(status)
                    }
                } else {
                    loop {
                        let status = SecItemDelete(query.0);
                        match status {
                            ERR_SEC_SUCCESS => continue,
                            ERR_SEC_ITEM_NOT_FOUND => return Ok(()),
                            other => return Err(other),
                        }
                    }
                }
            }
        }

        fn has_any(&self, service: &str) -> Result<bool, i32> {
            unsafe {
                let svc = cf_string(service).ok_or(-1)?;
                let query = cf_dict().ok_or(-1)?;
                dict_set(&query, kSecClass, kSecClassGenericPassword);
                dict_set(&query, kSecAttrService, svc.0);
                dict_set(&query, kSecMatchLimit, kSecMatchLimitOne);

                let mut result: CFTypeRef = ptr::null();
                let status = SecItemCopyMatching(query.0, &mut result);
                let _guard = CfGuard(result);
                match status {
                    ERR_SEC_SUCCESS => Ok(true),
                    ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                    other => Err(other),
                }
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod security_ffi {
    use super::{classify_keychain_probe, KeychainBackend, KeychainReadiness, RawKeychainProbe};

    pub(super) fn copy_error_message_string(_status: i32) -> Option<String> {
        None
    }

    pub struct NativeMacOsKeychainBackend;

    impl KeychainBackend for NativeMacOsKeychainBackend {
        fn probe_readiness(&self) -> KeychainReadiness {
            classify_keychain_probe(RawKeychainProbe::Unsupported)
        }

        fn unlock_interactive(&self) -> Result<(), i32> {
            Err(-1)
        }

        fn unlock_with_password(&self, _password: &[u8]) -> Result<(), i32> {
            Err(-1)
        }

        fn add(
            &self,
            _service: &str,
            _account: &str,
            _label: &str,
            _secret: &[u8],
        ) -> Result<(), i32> {
            Err(-1)
        }

        fn update(
            &self,
            _service: &str,
            _account: &str,
            _label: &str,
            _secret: &[u8],
        ) -> Result<(), i32> {
            Err(-1)
        }

        fn get(&self, _service: &str, _account: &str) -> Result<Option<Vec<u8>>, i32> {
            Err(-1)
        }

        fn delete(&self, _service: &str, _account: Option<&str>) -> Result<(), i32> {
            Err(-1)
        }

        fn has_any(&self, _service: &str) -> Result<bool, i32> {
            Err(-1)
        }
    }
}

/// macOS Keychain keyring provider backed by native `Security.framework` C FFI.
///
/// Maps multi-attribute credential keys deterministically onto `kSecClassGenericPassword`:
/// - `kSecAttrService`: `"omarchy-bitwarden-v2.<credential_id>"` for scoped v2 credentials,
///   or `"omarchy-bitwarden"` for legacy v1 entries.
/// - `kSecAttrAccount`: canonically sorted percent-encoded `key=value` pairs for all
///   remaining attributes, enabling O(1) lookup/upsert and atomic per-slot erasure.
#[derive(Clone)]
pub struct MacOsKeychainProvider {
    backend: Arc<dyn KeychainBackend>,
    last_error: Arc<Mutex<Option<String>>>,
}

impl std::fmt::Debug for MacOsKeychainProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let readiness = self.probe_readiness();
        f.debug_struct("MacOsKeychainProvider")
            .field("readiness", &readiness.state)
            .field("is_available", &readiness.is_ready())
            .finish()
    }
}

impl Default for MacOsKeychainProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsKeychainProvider {
    pub fn new() -> Self {
        Self {
            backend: Arc::new(security_ffi::NativeMacOsKeychainBackend),
            last_error: Arc::new(Mutex::new(None)),
        }
    }

    /// Passively probes macOS Keychain readiness without writing items or triggering dialogs.
    pub fn probe_readiness(&self) -> KeychainReadiness {
        self.backend.probe_readiness()
    }

    /// Explicitly triggers the macOS Keychain unlock prompt when locked in an interactive
    /// `Aqua` session, returning the updated `KeychainReadiness`.
    pub fn unlock_keychain(&self) -> KeychainReadiness {
        let current = self.backend.probe_readiness();
        match current.state {
            KeychainReadinessState::Ready
            | KeychainReadinessState::InteractionNotAllowed
            | KeychainReadinessState::Unsupported => return current,
            KeychainReadinessState::Locked => {}
        }

        match self.backend.unlock_interactive() {
            Ok(()) => self.backend.probe_readiness(),
            Err(ERR_SEC_USER_CANCELED) => {
                crate::log_info!(
                    "omawarden:keyring",
                    "macOS Keychain unlock canceled by user: {}",
                    format_os_status(ERR_SEC_USER_CANCELED)
                );
                KeychainReadiness::locked(
                    Some(ERR_SEC_USER_CANCELED),
                    "macOS Keychain unlock was canceled. Unlock the Keychain to continue.",
                )
            }
            Err(ERR_SEC_INTERACTION_NOT_ALLOWED) => {
                crate::log_warn!(
                    "omawarden:keyring",
                    "macOS Keychain unlock blocked in non-interactive session: {}",
                    format_os_status(ERR_SEC_INTERACTION_NOT_ALLOWED)
                );
                KeychainReadiness::interaction_not_allowed(
                    Some(ERR_SEC_INTERACTION_NOT_ALLOWED),
                    interaction_not_allowed_guidance(),
                )
            }
            Err(status) => {
                crate::log_error!(
                    "omawarden:keyring",
                    "macOS Keychain unlock failed: {}",
                    format_os_status(status)
                );
                KeychainReadiness::locked(
                    Some(status),
                    format!(
                        "macOS Keychain unlock failed ({}).",
                        format_os_status(status)
                    ),
                )
            }
        }
    }

    /// Unlocks the macOS default login Keychain using the supplied password without requiring
    /// a system GUI prompt (works in both `Aqua` and non-interactive `Background` sessions).
    pub fn unlock_keychain_with_password(&self, password: &str) -> KeychainReadiness {
        let secret = Zeroizing::new(password.as_bytes().to_vec());
        let current = self.backend.probe_readiness();
        match current.state {
            KeychainReadinessState::Ready | KeychainReadinessState::Unsupported => return current,
            KeychainReadinessState::Locked | KeychainReadinessState::InteractionNotAllowed => {}
        }

        let preserve_state = |os_status: Option<i32>, detail: String| match current.state {
            KeychainReadinessState::InteractionNotAllowed => {
                KeychainReadiness::interaction_not_allowed(os_status, detail)
            }
            _ => KeychainReadiness::locked(os_status, detail),
        };

        if secret.is_empty() {
            return preserve_state(
                current.os_status,
                "Enter your macOS login password to unlock the login Keychain.".to_string(),
            );
        }

        match self.backend.unlock_with_password(&secret) {
            Ok(()) => {
                self.clear_last_error();
                self.backend.probe_readiness()
            }
            Err(ERR_SEC_AUTH_FAILED) => {
                let formatted = format_os_status(ERR_SEC_AUTH_FAILED);
                crate::log_warn!(
                    "omawarden:keyring",
                    "macOS Keychain password unlock failed: {}",
                    formatted
                );
                preserve_state(
                    Some(ERR_SEC_AUTH_FAILED),
                    format!(
                        "Incorrect macOS login password ({formatted}). Try again to unlock the login Keychain."
                    ),
                )
            }
            Err(status) => {
                let formatted = format_os_status(status);
                crate::log_error!(
                    "omawarden:keyring",
                    "macOS Keychain password unlock failed: {}",
                    formatted
                );
                preserve_state(
                    Some(status),
                    format!("macOS Keychain unlock failed ({formatted})."),
                )
            }
        }
    }

    /// Constructs a `MacOsKeychainProvider` with an injected low-level Keychain backend
    /// (for deterministic cross-platform testing).
    #[cfg(test)]
    pub(crate) fn with_backend(backend: Arc<dyn KeychainBackend>) -> Self {
        Self {
            backend,
            last_error: Arc::new(Mutex::new(None)),
        }
    }

    fn clear_last_error(&self) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = None;
        }
    }

    fn ensure_ready(&self, operation: &str) -> bool {
        let readiness = self.probe_readiness();
        if readiness.is_ready() {
            return true;
        }
        if let Some(status) = readiness.os_status {
            self.record_operation_error(operation, status);
        } else {
            let detail = sanitize_log_message(&readiness.detail);
            crate::log_warn!(
                "omawarden:keyring",
                "macOS Keychain {} skipped: {}",
                operation,
                detail
            );
            if let Ok(mut guard) = self.last_error.lock() {
                *guard = Some(detail);
            }
        }
        false
    }

    fn record_operation_error(&self, op: &str, status: i32) -> String {
        let formatted = format_os_status(status);
        crate::log_error!(
            "omawarden:keyring",
            "macOS Keychain {} failed: {}",
            op,
            formatted
        );
        let msg = match status {
            ERR_SEC_INTERACTION_NOT_ALLOWED => interaction_not_allowed_guidance(),
            ERR_SEC_USER_CANCELED => format!("macOS Keychain {op} was canceled ({formatted})."),
            _ => format!("macOS Keychain {op} failed ({formatted})."),
        };
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(msg.clone());
        }
        msg
    }

    fn upsert_item(
        &self,
        service: &str,
        account: &str,
        label: &str,
        secret: &[u8],
    ) -> Result<(), i32> {
        match self.backend.add(service, account, label, secret) {
            Ok(()) => Ok(()),
            Err(ERR_SEC_DUPLICATE_ITEM) => {
                match self.backend.update(service, account, label, secret) {
                    Ok(()) => Ok(()),
                    Err(status @ (ERR_SEC_INVALID_OWNER_EDIT | ERR_SEC_AUTH_FAILED)) => {
                        crate::log_warn!(
                            "omawarden:keyring",
                            "macOS Keychain update failed with ACL/owner mismatch ({}); deleting stale entry and re-adding",
                            format_os_status(status)
                        );
                        self.backend.delete(service, Some(account))?;
                        self.backend.add(service, account, label, secret)
                    }
                    Err(status) => Err(status),
                }
            }
            Err(status) => Err(status),
        }
    }
}

/// Computes the deterministic `(kSecAttrService, Option<kSecAttrAccount>)` mapping for a
/// flat `[k1, v1, k2, v2, ...]` attribute slice.
///
/// Returns `None` if `attributes` is empty, has odd length, or lacks a non-empty `service`.
pub(crate) fn map_keychain_attributes(attributes: &[&str]) -> Option<(String, Option<String>)> {
    if attributes.is_empty() {
        return None;
    }
    let (pairs, remainder) = attributes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }

    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for [k, v] in pairs {
        map.insert(*k, *v);
    }

    let raw_service = map.remove("service")?;
    if raw_service.is_empty() {
        return None;
    }

    let keychain_service = if let Some(cred_id) = map.remove("credential_id") {
        if cred_id.is_empty() {
            return None;
        }
        format!("{raw_service}.{cred_id}")
    } else {
        raw_service.to_string()
    };

    if map.is_empty() {
        return Some((keychain_service, None));
    }

    let account = map
        .into_iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    Some((keychain_service, Some(account)))
}

fn slot_service_name(credential_id: Option<&str>) -> String {
    match credential_id {
        Some(id) => format!("{SCOPED_SERVICE_NAME}.{id}"),
        None => SERVICE_NAME.to_string(),
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

impl KeyringProvider for MacOsKeychainProvider {
    fn name(&self) -> &'static str {
        "macos"
    }

    fn is_available(&self) -> bool {
        self.probe_readiness().is_ready()
    }

    fn unavailable_reason(&self) -> Option<String> {
        let readiness = self.probe_readiness();
        if readiness.is_ready() {
            None
        } else {
            Some(readiness.detail)
        }
    }

    fn keychain_readiness(&self) -> KeychainReadiness {
        self.probe_readiness()
    }

    fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn store(
        &self,
        label: &str,
        attributes: &[&str],
        secret: &str,
        _lease: Option<&CredentialSlot>,
    ) -> bool {
        if secret.is_empty() {
            return false;
        }
        if !self.ensure_ready("store") {
            return false;
        }
        let Some((service, Some(account))) = map_keychain_attributes(attributes) else {
            return false;
        };
        // Native Security.framework calls run synchronously in-process, so the caller's
        // stack frame holds the `CredentialSlot` file lock for the entire write duration.
        match self.upsert_item(&service, &account, label, secret.as_bytes()) {
            Ok(()) => {
                self.clear_last_error();
                true
            }
            Err(status) => {
                self.record_operation_error("store", status);
                false
            }
        }
    }

    fn lookup(&self, attributes: &[&str]) -> Option<String> {
        if !self.ensure_ready("lookup") {
            return None;
        }
        let (service, Some(account)) = map_keychain_attributes(attributes)? else {
            return None;
        };
        let bytes = match self.backend.get(&service, &account) {
            Ok(Some(bytes)) => {
                self.clear_last_error();
                bytes
            }
            Ok(None) => {
                self.clear_last_error();
                return None;
            }
            Err(status) => {
                self.record_operation_error("lookup", status);
                return None;
            }
        };
        let bytes = zeroize::Zeroizing::new(bytes);
        let secret = String::from_utf8_lossy(&bytes).trim().to_owned();
        (!secret.is_empty()).then_some(secret)
    }

    fn clear(&self, attributes: &[&str]) -> bool {
        if !self.ensure_ready("clear") {
            return false;
        }
        let Some((service, account)) = map_keychain_attributes(attributes) else {
            return false;
        };
        match self.backend.delete(&service, account.as_deref()) {
            Ok(()) => {
                self.clear_last_error();
                true
            }
            Err(status) => {
                self.record_operation_error("clear", status);
                false
            }
        }
    }

    fn erase_credential_slot(
        &self,
        credential_id: Option<&str>,
        deadline: Instant,
    ) -> io::Result<()> {
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Keyring cleanup timed out",
            ));
        }
        if !self.ensure_ready("erase_credential_slot") {
            let detail = self
                .last_error()
                .unwrap_or_else(|| "macOS Keychain is not ready.".to_string());
            return Err(io::Error::new(io::ErrorKind::NotFound, detail));
        }
        let service = slot_service_name(credential_id);
        self.backend.delete(&service, None).map_err(|code| {
            self.record_operation_error("erase_credential_slot delete", code);
            io::Error::other(format!(
                "Keychain delete failed ({})",
                format_os_status(code)
            ))
        })?;
        let remaining = self.backend.has_any(&service).map_err(|code| {
            self.record_operation_error("erase_credential_slot verify", code);
            io::Error::other(format!(
                "Keychain verification failed ({})",
                format_os_status(code)
            ))
        })?;
        if remaining {
            return Err(io::Error::other("Could not confirm keyring cleanup"));
        }
        self.clear_last_error();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring::{KeyringManager, KIND_ACCESS_TOKEN, KIND_API_SECRET, KIND_REFRESH_TOKEN};
    use crate::storage::VaultStorage;
    use std::sync::Mutex;
    use std::time::Duration;

    struct InMemoryKeychainState {
        items: BTreeMap<(String, String), (String, Vec<u8>)>,
        probe: RawKeychainProbe,
        unlock_result: Result<(), i32>,
        expected_password: Option<Vec<u8>>,
        unlock_calls: usize,
        write_calls: usize,
        get_calls: usize,
        fail_add_once: Option<i32>,
        fail_update_once: Option<i32>,
        fail_get_once: Option<i32>,
        delete_calls: usize,
        fail_delete: bool,
        simulate_residual_after_delete: bool,
    }

    struct InMemoryKeychainBackend {
        state: Mutex<InMemoryKeychainState>,
    }

    impl InMemoryKeychainBackend {
        fn new() -> Self {
            Self {
                state: Mutex::new(InMemoryKeychainState {
                    items: BTreeMap::new(),
                    probe: RawKeychainProbe::Unlocked,
                    unlock_result: Ok(()),
                    expected_password: None,
                    unlock_calls: 0,
                    write_calls: 0,
                    get_calls: 0,
                    fail_add_once: None,
                    fail_update_once: None,
                    fail_get_once: None,
                    delete_calls: 0,
                    fail_delete: false,
                    simulate_residual_after_delete: false,
                }),
            }
        }

        fn set_probe(&self, probe: RawKeychainProbe) {
            self.state.lock().unwrap().probe = probe;
        }

        fn set_unlock_result(&self, result: Result<(), i32>) {
            self.state.lock().unwrap().unlock_result = result;
        }

        fn set_expected_password(&self, password: Option<&str>) {
            self.state.lock().unwrap().expected_password = password.map(|s| s.as_bytes().to_vec());
        }

        fn unlock_calls(&self) -> usize {
            self.state.lock().unwrap().unlock_calls
        }

        fn write_calls(&self) -> usize {
            self.state.lock().unwrap().write_calls
        }

        fn get_calls(&self) -> usize {
            self.state.lock().unwrap().get_calls
        }

        fn set_fail_add_once(&self, status: Option<i32>) {
            self.state.lock().unwrap().fail_add_once = status;
        }

        fn set_fail_update_once(&self, status: Option<i32>) {
            self.state.lock().unwrap().fail_update_once = status;
        }

        fn set_fail_get_once(&self, status: Option<i32>) {
            self.state.lock().unwrap().fail_get_once = status;
        }

        fn delete_calls(&self) -> usize {
            self.state.lock().unwrap().delete_calls
        }

        fn set_fail_delete(&self, fail: bool) {
            self.state.lock().unwrap().fail_delete = fail;
        }

        fn set_simulate_residual_after_delete(&self, residual: bool) {
            self.state.lock().unwrap().simulate_residual_after_delete = residual;
        }

        fn services(&self) -> Vec<String> {
            self.state
                .lock()
                .unwrap()
                .items
                .keys()
                .map(|(svc, _)| svc.clone())
                .collect()
        }
    }

    impl KeychainBackend for InMemoryKeychainBackend {
        fn probe_readiness(&self) -> KeychainReadiness {
            classify_keychain_probe(self.state.lock().unwrap().probe)
        }

        fn unlock_interactive(&self) -> Result<(), i32> {
            let mut st = self.state.lock().unwrap();
            st.unlock_calls += 1;
            let res = st.unlock_result;
            if res.is_ok() {
                st.probe = RawKeychainProbe::Unlocked;
            }
            res
        }

        fn unlock_with_password(&self, password: &[u8]) -> Result<(), i32> {
            let mut st = self.state.lock().unwrap();
            st.unlock_calls += 1;
            if let Some(expected) = st.expected_password.as_ref() {
                if password != expected.as_slice() {
                    return Err(ERR_SEC_AUTH_FAILED);
                }
            }
            let res = st.unlock_result;
            if res.is_ok() {
                st.probe = RawKeychainProbe::Unlocked;
            }
            res
        }

        fn add(&self, service: &str, account: &str, label: &str, secret: &[u8]) -> Result<(), i32> {
            let mut st = self.state.lock().unwrap();
            st.write_calls += 1;
            if st.probe != RawKeychainProbe::Unlocked {
                return Err(ERR_SEC_INTERACTION_NOT_ALLOWED);
            }
            if let Some(err) = st.fail_add_once.take() {
                return Err(err);
            }
            let key = (service.to_string(), account.to_string());
            if st.items.contains_key(&key) {
                return Err(ERR_SEC_DUPLICATE_ITEM);
            }
            st.items.insert(key, (label.to_string(), secret.to_vec()));
            Ok(())
        }

        fn update(
            &self,
            service: &str,
            account: &str,
            label: &str,
            secret: &[u8],
        ) -> Result<(), i32> {
            let mut st = self.state.lock().unwrap();
            st.write_calls += 1;
            if st.probe != RawKeychainProbe::Unlocked {
                return Err(ERR_SEC_INTERACTION_NOT_ALLOWED);
            }
            if let Some(err) = st.fail_update_once.take() {
                return Err(err);
            }
            let key = (service.to_string(), account.to_string());
            if !st.items.contains_key(&key) {
                return Err(ERR_SEC_ITEM_NOT_FOUND);
            }
            st.items.insert(key, (label.to_string(), secret.to_vec()));
            Ok(())
        }

        fn get(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, i32> {
            let mut st = self.state.lock().unwrap();
            st.get_calls += 1;
            if st.probe != RawKeychainProbe::Unlocked {
                return Err(ERR_SEC_INTERACTION_NOT_ALLOWED);
            }
            if let Some(err) = st.fail_get_once.take() {
                return Err(err);
            }
            Ok(st
                .items
                .get(&(service.to_string(), account.to_string()))
                .map(|(_, secret)| secret.clone()))
        }

        fn delete(&self, service: &str, account: Option<&str>) -> Result<(), i32> {
            let mut st = self.state.lock().unwrap();
            st.delete_calls += 1;
            if st.probe != RawKeychainProbe::Unlocked || st.fail_delete {
                return Err(ERR_SEC_INTERACTION_NOT_ALLOWED);
            }
            if let Some(acc) = account {
                st.items.remove(&(service.to_string(), acc.to_string()));
            } else {
                st.items.retain(|(svc, _), _| svc != service);
            }
            Ok(())
        }

        fn has_any(&self, service: &str) -> Result<bool, i32> {
            let st = self.state.lock().unwrap();
            if st.probe != RawKeychainProbe::Unlocked {
                return Err(ERR_SEC_INTERACTION_NOT_ALLOWED);
            }
            if st.simulate_residual_after_delete {
                return Ok(true);
            }
            Ok(st.items.keys().any(|(svc, _)| svc == service))
        }
    }

    #[test]
    fn test_keychain_attribute_mapping_bucketing_and_determinism() {
        let scoped = map_keychain_attributes(&[
            "service",
            SCOPED_SERVICE_NAME,
            "server_url",
            "https://vault.bitwarden.com",
            "account",
            "user-1",
            "credential_id",
            "11111111111111111111111111111111",
            "identity_url",
            "",
            "kind",
            KIND_ACCESS_TOKEN,
        ])
        .unwrap();
        assert_eq!(
            scoped.0,
            "omarchy-bitwarden-v2.11111111111111111111111111111111"
        );
        assert_eq!(
            scoped.1.as_deref(),
            Some("account=user-1&identity_url=&kind=access_token&server_url=https%3A%2F%2Fvault.bitwarden.com")
        );

        let legacy_all = map_keychain_attributes(&["service", SERVICE_NAME]).unwrap();
        assert_eq!(legacy_all, (SERVICE_NAME.to_string(), None));
    }

    #[test]
    fn test_macos_keychain_provider_lifecycle_upsert_and_isolation() {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        let provider = Arc::new(MacOsKeychainProvider::with_backend(backend.clone()));
        let mgr = KeyringManager::with_provider(provider);

        assert!(mgr.is_available());
        assert_eq!(mgr.provider().name(), "macos");

        let server_a = "https://server-a.example";
        let server_b = "https://server-b.example";

        // Store and upsert (overwrite) token
        assert!(mgr.store_token(server_a, KIND_ACCESS_TOKEN, "tok_v1"));
        assert_eq!(
            mgr.get_token(server_a, KIND_ACCESS_TOKEN),
            Some("tok_v1".to_string())
        );
        assert!(mgr.store_token(server_a, KIND_ACCESS_TOKEN, "tok_v2"));
        assert_eq!(
            mgr.get_token(server_a, KIND_ACCESS_TOKEN),
            Some("tok_v2".to_string())
        );

        // Cross-server isolation
        assert!(mgr.store_token(server_b, KIND_ACCESS_TOKEN, "tok_b"));
        assert_eq!(
            mgr.get_token(server_a, KIND_ACCESS_TOKEN),
            Some("tok_v2".to_string())
        );
        assert_eq!(
            mgr.get_token(server_b, KIND_ACCESS_TOKEN),
            Some("tok_b".to_string())
        );

        // Clear single token leaves other server intact
        assert!(mgr.clear_token(server_a, KIND_ACCESS_TOKEN));
        assert_eq!(mgr.get_token(server_a, KIND_ACCESS_TOKEN), None);
        assert_eq!(
            mgr.get_token(server_b, KIND_ACCESS_TOKEN),
            Some("tok_b".to_string())
        );

        // clear_all wipes legacy namespace
        assert!(mgr.clear_all());
        assert_eq!(mgr.get_token(server_b, KIND_ACCESS_TOKEN), None);
    }

    #[test]
    fn test_macos_keychain_provider_scoped_slot_atomic_erasure() {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        let provider = Arc::new(MacOsKeychainProvider::with_backend(backend.clone()));
        let mgr = KeyringManager::with_provider(provider);

        let storage_a = VaultStorage {
            server_url: "https://vault.example.com".into(),
            user_email: "alice@example.com".into(),
            user_id: Some("uid-alice".into()),
            credential_id: Some("11111111111111111111111111111111".into()),
            client_id: Some("user.alice".into()),
            ..Default::default()
        };
        let storage_b = VaultStorage {
            server_url: "https://vault.example.com".into(),
            user_email: "bob@example.com".into(),
            user_id: Some("uid-bob".into()),
            credential_id: Some("22222222222222222222222222222222".into()),
            ..Default::default()
        };

        let slot_a = mgr.for_storage(&storage_a);
        let slot_b = mgr.for_storage(&storage_b);

        assert!(slot_a.store_token(KIND_ACCESS_TOKEN, "access_a"));
        assert!(slot_a.store_token(KIND_REFRESH_TOKEN, "refresh_a"));
        assert!(slot_a.store_token(KIND_API_SECRET, "secret_a"));
        assert!(slot_b.store_token(KIND_ACCESS_TOKEN, "access_b"));

        // Verify distinct Keychain service buckets
        let services = backend.services();
        assert!(services
            .iter()
            .any(|s| s == "omarchy-bitwarden-v2.11111111111111111111111111111111"));
        assert!(services
            .iter()
            .any(|s| s == "omarchy-bitwarden-v2.22222222222222222222222222222222"));

        // Failure during delete propagates error and retains slot
        backend.set_fail_delete(true);
        let err = mgr
            .erase_credential_slot(
                Some("11111111111111111111111111111111"),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(err.to_string().contains("OSStatus"));
        assert_eq!(slot_a.access_token().as_deref(), Some("access_a"));

        // Successful erase removes all items in slot A while leaving slot B untouched
        backend.set_fail_delete(false);
        mgr.erase_credential_slot(
            Some("11111111111111111111111111111111"),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(slot_a.access_token(), None);
        assert_eq!(slot_a.refresh_token(), None);
        // Residual item detected by follow-up has_any() fails closed
        backend.set_simulate_residual_after_delete(true);
        let residual_err = mgr
            .erase_credential_slot(
                Some("22222222222222222222222222222222"),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(residual_err
            .to_string()
            .contains("Could not confirm keyring cleanup"));
        backend.set_simulate_residual_after_delete(false);

        // Legacy slot erasure (None) wipes only legacy SERVICE_NAME entries
        assert!(mgr.store_token("https://legacy.example", KIND_ACCESS_TOKEN, "legacy_tok"));
        assert!(slot_b.store_token(KIND_ACCESS_TOKEN, "access_b_2"));
        mgr.erase_credential_slot(None, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            mgr.get_token("https://legacy.example", KIND_ACCESS_TOKEN),
            None
        );
        assert_eq!(slot_b.access_token().as_deref(), Some("access_b_2"));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_macos_real_system_keychain_roundtrip() {
        let provider = Arc::new(MacOsKeychainProvider::new());
        let mgr = KeyringManager::with_provider(provider);
        assert!(mgr.is_available());

        let cred_id = format!(
            "{:032x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let storage = VaultStorage {
            server_url: "https://omawarden-test.invalid".into(),
            user_email: "test@omawarden-test.invalid".into(),
            user_id: Some("test-uid".into()),
            credential_id: Some(cred_id.clone()),
            ..Default::default()
        };

        let slot = mgr.for_storage(&storage);
        assert!(slot.store_token(KIND_ACCESS_TOKEN, "initial_mac_token"));
        assert_eq!(slot.access_token().as_deref(), Some("initial_mac_token"));

        // Upsert existing entry
        assert!(slot.store_token(KIND_ACCESS_TOKEN, "updated_mac_token"));
        assert_eq!(slot.access_token().as_deref(), Some("updated_mac_token"));

        // Erase slot and confirm zero residue
        mgr.erase_credential_slot(Some(&cred_id), Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(slot.access_token(), None);
    }

    #[test]
    fn test_keychain_readiness_classification_and_os_status_formatting() {
        assert_eq!(KeychainReadinessState::Ready.as_str(), "ready");
        assert_eq!(KeychainReadinessState::Locked.as_str(), "locked");
        assert_eq!(
            KeychainReadinessState::InteractionNotAllowed.as_str(),
            "interactionNotAllowed"
        );
        assert_eq!(KeychainReadinessState::Unsupported.as_str(), "unsupported");

        // Unlocked default login Keychain -> ready with no OSStatus error
        let ready = classify_keychain_probe(RawKeychainProbe::Unlocked);
        assert_eq!(ready.state, KeychainReadinessState::Ready);
        assert_eq!(ready.os_status, None);
        assert!(ready.is_ready());

        // Locked in interactive Aqua session -> locked
        let locked = classify_keychain_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: true,
        });
        assert_eq!(locked.state, KeychainReadinessState::Locked);
        assert_eq!(locked.os_status, None);
        assert!(!locked.is_ready());

        // Locked in non-interactive Background session (no graphic access) -> interactionNotAllowed (-25308)
        let bg = classify_keychain_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: false,
        });
        assert_eq!(bg.state, KeychainReadinessState::InteractionNotAllowed);
        assert_eq!(bg.os_status, Some(ERR_SEC_INTERACTION_NOT_ALLOWED));
        assert!(bg.detail.contains("-25308"));
        assert!(bg.detail.contains(MACOS_KEYCHAIN_UNLOCK_COMMAND));

        // Locked with process user interaction disabled -> interactionNotAllowed (-25308)
        let no_interact = classify_keychain_probe(RawKeychainProbe::Locked {
            interaction_allowed: false,
            has_graphic_access: true,
        });
        assert_eq!(
            no_interact.state,
            KeychainReadinessState::InteractionNotAllowed
        );
        assert_eq!(no_interact.os_status, Some(ERR_SEC_INTERACTION_NOT_ALLOWED));

        // CopyDefault or GetStatus returning -25308 -> interactionNotAllowed
        let copy_25308 = classify_keychain_probe(RawKeychainProbe::CopyDefaultFailed(
            ERR_SEC_INTERACTION_NOT_ALLOWED,
        ));
        assert_eq!(
            copy_25308.state,
            KeychainReadinessState::InteractionNotAllowed
        );
        assert_eq!(copy_25308.os_status, Some(ERR_SEC_INTERACTION_NOT_ALLOWED));

        let status_25308 = classify_keychain_probe(RawKeychainProbe::GetStatusFailed(
            ERR_SEC_INTERACTION_NOT_ALLOWED,
        ));
        assert_eq!(
            status_25308.state,
            KeychainReadinessState::InteractionNotAllowed
        );

        // Missing default keychain (-25307) -> locked with OSStatus
        let no_default = classify_keychain_probe(RawKeychainProbe::CopyDefaultFailed(
            ERR_SEC_NO_DEFAULT_KEYCHAIN,
        ));
        assert_eq!(no_default.state, KeychainReadinessState::Locked);
        assert_eq!(no_default.os_status, Some(ERR_SEC_NO_DEFAULT_KEYCHAIN));
        assert!(no_default.detail.contains("-25307"));

        // Non-macOS host -> unsupported
        let unsupported = classify_keychain_probe(RawKeychainProbe::Unsupported);
        assert_eq!(unsupported.state, KeychainReadinessState::Unsupported);
        assert_eq!(unsupported.os_status, None);
        assert!(!unsupported.is_ready());

        #[cfg(not(target_os = "macos"))]
        {
            let native_probe = probe_macos_keychain_readiness();
            assert_eq!(native_probe.state, KeychainReadinessState::Unsupported);
        }

        // OSStatus formatting includes numeric code and human-readable description
        let formatted = format_os_status(ERR_SEC_INTERACTION_NOT_ALLOWED);
        assert!(formatted.contains("-25308"));
        assert!(formatted.to_lowercase().contains("interaction"));
    }

    #[test]
    fn test_macos_keychain_unlock_helper_handles_aqua_background_cancel_and_ready() {
        // 1. Ready short-circuits without prompting
        let backend = Arc::new(InMemoryKeychainBackend::new());
        let provider = MacOsKeychainProvider::with_backend(backend.clone());
        let res = provider.unlock_keychain();
        assert_eq!(res.state, KeychainReadinessState::Ready);
        assert_eq!(backend.unlock_calls(), 0);

        // 2. Background session (interactionNotAllowed) returns cleanly without prompting
        backend.set_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: false,
        });
        let bg_res = provider.unlock_keychain();
        assert_eq!(bg_res.state, KeychainReadinessState::InteractionNotAllowed);
        assert_eq!(bg_res.os_status, Some(ERR_SEC_INTERACTION_NOT_ALLOWED));
        assert_eq!(backend.unlock_calls(), 0);

        // 3. Unsupported host returns Unsupported without prompting
        backend.set_probe(RawKeychainProbe::Unsupported);
        let unsup_res = provider.unlock_keychain();
        assert_eq!(unsup_res.state, KeychainReadinessState::Unsupported);
        assert_eq!(backend.unlock_calls(), 0);

        // 4. Locked in Aqua session: user cancels (-128) -> stays Locked cleanly
        backend.set_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: true,
        });
        backend.set_unlock_result(Err(ERR_SEC_USER_CANCELED));
        let cancel_res = provider.unlock_keychain();
        assert_eq!(cancel_res.state, KeychainReadinessState::Locked);
        assert_eq!(cancel_res.os_status, Some(ERR_SEC_USER_CANCELED));
        assert_eq!(backend.unlock_calls(), 1);

        // 5. Locked in Aqua session: unlock returns -25308 -> InteractionNotAllowed
        backend.set_unlock_result(Err(ERR_SEC_INTERACTION_NOT_ALLOWED));
        let race_bg = provider.unlock_keychain();
        assert_eq!(race_bg.state, KeychainReadinessState::InteractionNotAllowed);
        assert_eq!(race_bg.os_status, Some(ERR_SEC_INTERACTION_NOT_ALLOWED));
        assert_eq!(backend.unlock_calls(), 2);

        // 6. Locked in Aqua session: unlock succeeds -> re-probes and returns Ready
        backend.set_unlock_result(Ok(()));
        let unlocked = provider.unlock_keychain();
        assert_eq!(unlocked.state, KeychainReadinessState::Ready);
        assert_eq!(unlocked.os_status, None);
        assert_eq!(backend.unlock_calls(), 3);

        #[cfg(not(target_os = "macos"))]
        {
            let native_unlock = unlock_macos_keychain();
            assert_eq!(native_unlock.state, KeychainReadinessState::Unsupported);
        }
    }

    #[test]
    fn test_macos_keychain_upsert_recovers_from_acl_owner_mismatch() {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        let provider = Arc::new(MacOsKeychainProvider::with_backend(backend.clone()));
        let mgr = KeyringManager::with_provider(provider);

        let server = "https://acl-recovery.example";
        assert!(mgr.store_token(server, KIND_ACCESS_TOKEN, "tok_v1"));
        assert_eq!(
            mgr.get_token(server, KIND_ACCESS_TOKEN).as_deref(),
            Some("tok_v1")
        );

        // Update fails with -25244 (errSecInvalidOwnerEdit) -> delete stale entry and re-add
        backend.set_fail_update_once(Some(ERR_SEC_INVALID_OWNER_EDIT));
        assert!(mgr.store_token(server, KIND_ACCESS_TOKEN, "tok_v2"));
        assert_eq!(
            mgr.get_token(server, KIND_ACCESS_TOKEN).as_deref(),
            Some("tok_v2")
        );
        assert_eq!(backend.delete_calls(), 1);

        // Update fails with -25293 (errSecAuthFailed) -> delete stale entry and re-add
        backend.set_fail_update_once(Some(ERR_SEC_AUTH_FAILED));
        assert!(mgr.store_token(server, KIND_ACCESS_TOKEN, "tok_v3"));
        assert_eq!(
            mgr.get_token(server, KIND_ACCESS_TOKEN).as_deref(),
            Some("tok_v3")
        );
        assert_eq!(backend.delete_calls(), 2);

        // Update fails with -25308 (non-ACL error) -> must NOT delete existing item
        backend.set_fail_update_once(Some(ERR_SEC_INTERACTION_NOT_ALLOWED));
        assert!(!mgr.store_token(server, KIND_ACCESS_TOKEN, "tok_v4"));
        assert_eq!(
            mgr.get_token(server, KIND_ACCESS_TOKEN).as_deref(),
            Some("tok_v3")
        );
        assert_eq!(backend.delete_calls(), 2);

        // Update fails with -25244 and delete also fails -> returns false cleanly
        backend.set_fail_update_once(Some(ERR_SEC_INVALID_OWNER_EDIT));
        backend.set_fail_delete(true);
        assert!(!mgr.store_token(server, KIND_ACCESS_TOKEN, "tok_v5"));
        backend.set_fail_delete(false);
        assert_eq!(
            mgr.get_token(server, KIND_ACCESS_TOKEN).as_deref(),
            Some("tok_v3")
        );
    }

    #[test]
    fn test_macos_keychain_records_os_status_errors_without_exposing_secrets() {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        let provider = Arc::new(MacOsKeychainProvider::with_backend(backend.clone()));
        let mgr = KeyringManager::with_provider(provider);

        // Passive probe performs zero writes or unlock prompts
        let readiness = mgr.keychain_readiness();
        assert_eq!(readiness.state, KeychainReadinessState::Ready);
        assert_eq!(backend.write_calls(), 0);
        assert_eq!(backend.unlock_calls(), 0);

        let server = "https://osstatus-log.example";
        let secret = "super_secret_bearer_token_never_log";

        // Store failure with -25308 records actionable error without leaking secret
        backend.set_fail_add_once(Some(ERR_SEC_INTERACTION_NOT_ALLOWED));
        assert!(!mgr.store_token(server, KIND_ACCESS_TOKEN, secret));
        let store_err = mgr.last_error().expect("expected recorded store error");
        assert!(store_err.contains("-25308"), "got: {store_err}");
        assert!(
            store_err.contains(MACOS_KEYCHAIN_UNLOCK_COMMAND),
            "got: {store_err}"
        );
        assert!(
            !store_err.contains(secret),
            "secret must never appear in error: {store_err}"
        );

        // Subsequent successful store clears last_error
        assert!(mgr.store_token(server, KIND_ACCESS_TOKEN, secret));
        assert_eq!(mgr.last_error(), None);

        // Lookup failure records OSStatus and sanitized description
        backend.set_fail_get_once(Some(ERR_SEC_AUTH_FAILED));
        assert_eq!(mgr.get_token(server, KIND_ACCESS_TOKEN), None);
        let lookup_err = mgr.last_error().expect("expected recorded lookup error");
        assert!(lookup_err.contains("-25293"), "got: {lookup_err}");
        assert!(!lookup_err.contains(secret));

        // Clear failure records OSStatus
        backend.set_fail_delete(true);
        assert!(!mgr.clear_token(server, KIND_ACCESS_TOKEN));
        let clear_err = mgr.last_error().expect("expected recorded clear error");
        assert!(clear_err.contains("-25308"), "got: {clear_err}");

        // Slot erasure failure includes numeric OSStatus and description in both io::Error and last_error
        let erase_err = mgr
            .erase_credential_slot(None, Instant::now() + Duration::from_secs(5))
            .unwrap_err();
        assert!(erase_err.to_string().contains("-25308"));
        assert!(erase_err.to_string().to_lowercase().contains("interaction"));
        let last_erase_err = mgr.last_error().expect("expected recorded erase error");
        assert!(last_erase_err.contains("-25308"));
        backend.set_fail_delete(false);
    }

    #[test]
    fn test_macos_keychain_passive_locked_bailouts_log_and_record_last_error_without_touching_backend(
    ) {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        backend.set_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: true,
        });
        let provider = Arc::new(MacOsKeychainProvider::with_backend(backend.clone()));
        let mgr = KeyringManager::with_provider(provider.clone());

        let readiness = mgr.keychain_readiness();
        assert_eq!(readiness.state, KeychainReadinessState::Locked);
        assert_eq!(readiness.os_status, None);

        let server = "https://locked-bailout.example";
        let secret = "super_secret_token_never_logged";

        // 1. store
        let (stored, store_logs) =
            crate::logging::capture_logs(|| mgr.store_token(server, KIND_ACCESS_TOKEN, secret));
        assert!(!stored);
        let store_err = mgr.last_error().expect("expected last_error on store");
        assert!(store_err.contains("locked"), "got: {store_err}");
        assert!(!store_err.contains(secret));
        assert!(store_logs.iter().any(|(lvl, target, msg)| {
            *lvl == crate::logging::LogLevel::Warn
                && target == "omawarden:keyring"
                && msg.contains("store")
                && msg.contains("locked")
                && !msg.contains(secret)
        }));

        // Clear last_error between checks to prove each operation updates it rather than leaving it stale.
        provider.clear_last_error();

        // 2. lookup
        let (looked_up, lookup_logs) =
            crate::logging::capture_logs(|| mgr.get_token(server, KIND_ACCESS_TOKEN));
        assert_eq!(looked_up, None);
        let lookup_err = mgr.last_error().expect("expected last_error on lookup");
        assert!(lookup_err.contains("locked"), "got: {lookup_err}");
        assert!(lookup_logs.iter().any(|(lvl, target, msg)| {
            *lvl == crate::logging::LogLevel::Warn
                && target == "omawarden:keyring"
                && msg.contains("lookup")
                && msg.contains("locked")
        }));

        provider.clear_last_error();

        // 3. clear
        let (cleared, clear_logs) =
            crate::logging::capture_logs(|| mgr.clear_token(server, KIND_ACCESS_TOKEN));
        assert!(!cleared);
        let clear_err = mgr.last_error().expect("expected last_error on clear");
        assert!(clear_err.contains("locked"), "got: {clear_err}");
        assert!(clear_logs.iter().any(|(lvl, target, msg)| {
            *lvl == crate::logging::LogLevel::Warn
                && target == "omawarden:keyring"
                && msg.contains("clear")
                && msg.contains("locked")
        }));

        provider.clear_last_error();

        // 4. erase_credential_slot
        let (erase_res, erase_logs) = crate::logging::capture_logs(|| {
            mgr.erase_credential_slot(None, Instant::now() + Duration::from_secs(5))
        });
        let erase_err = erase_res.unwrap_err();
        assert_eq!(erase_err.kind(), io::ErrorKind::NotFound);
        assert!(erase_err.to_string().contains("locked"));
        let last_erase_err = mgr
            .last_error()
            .expect("expected last_error on erase_credential_slot");
        assert!(last_erase_err.contains("locked"), "got: {last_erase_err}");
        assert!(erase_logs.iter().any(|(lvl, target, msg)| {
            *lvl == crate::logging::LogLevel::Warn
                && target == "omawarden:keyring"
                && msg.contains("erase_credential_slot")
                && msg.contains("locked")
        }));

        // None of the four operations touched Security.framework add/update/get/delete calls.
        assert_eq!(backend.write_calls(), 0);
        assert_eq!(backend.get_calls(), 0);
        assert_eq!(backend.delete_calls(), 0);
        assert_eq!(backend.unlock_calls(), 0);
    }

    #[test]
    fn test_macos_keychain_unlock_with_password_in_background_session() {
        let backend = Arc::new(InMemoryKeychainBackend::new());
        backend.set_probe(RawKeychainProbe::Locked {
            interaction_allowed: true,
            has_graphic_access: false,
        });
        backend.set_expected_password(Some("correct-login-pass"));
        let provider = MacOsKeychainProvider::with_backend(backend.clone());

        // Empty password stays InteractionNotAllowed without calling Security.framework.
        let empty = provider.unlock_keychain_with_password("");
        assert_eq!(empty.state, KeychainReadinessState::InteractionNotAllowed);
        assert!(empty.detail.contains("login password"));
        assert_eq!(backend.unlock_calls(), 0);

        // Wrong password returns -25293, preserves InteractionNotAllowed, and never logs the secret.
        let (wrong, logs) = crate::logging::capture_logs(|| {
            provider.unlock_keychain_with_password("wrong-secret!")
        });
        assert_eq!(wrong.state, KeychainReadinessState::InteractionNotAllowed);
        assert_eq!(wrong.os_status, Some(ERR_SEC_AUTH_FAILED));
        assert!(wrong.detail.contains("Incorrect macOS login password"));
        assert!(logs
            .iter()
            .all(|(_, _, msg)| !msg.contains("wrong-secret!")));
        assert!(logs
            .iter()
            .any(|(_, target, msg)| target == "omawarden:keyring" && msg.contains("-25293")));

        // Correct password transitions directly to Ready even in a Background session.
        let unlocked = provider.unlock_keychain_with_password("correct-login-pass");
        assert_eq!(unlocked.state, KeychainReadinessState::Ready);
        assert!(unlocked.is_ready());
        assert_eq!(backend.unlock_calls(), 2);
    }
}
