use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use super::mock::MockTypingProvider;
use super::wayland::WtypeProvider;

/// Platform-specific adapter that sends keystrokes to the focused window.
pub trait TypingProvider: Send + Sync {
    /// Canonical identifier for the provider (e.g. "wayland", "mock").
    fn name(&self) -> &'static str;

    /// Returns why the provider can't type on this system, or `None` if it can.
    fn unavailable_reason(&self) -> Option<String>;

    /// Whether the provider can type on this system.
    fn is_available(&self) -> bool {
        self.unavailable_reason().is_none()
    }

    /// Path to the underlying binary, if file-based.
    fn binary_path(&self) -> Option<PathBuf> {
        None
    }

    /// Splits text into the parts that [`TypingProvider::type_text`] can type
    /// one at a time. Callers check the vault session before each part.
    fn split_text<'a>(&self, text: &'a str) -> Vec<&'a str> {
        vec![text]
    }

    /// Types one part of a text. The text must never reach process arguments,
    /// the environment or the disk.
    fn type_text(&self, part: &str) -> io::Result<()>;

    /// Presses and releases a key, given its XKB name (e.g. "Tab").
    fn press_key(&self, key: &str) -> io::Result<()>;
}

/// Fallback provider used when typing is not supported.
#[derive(Debug, Clone, Default)]
pub struct UnavailableTypingProvider {
    reason: String,
}

impl UnavailableTypingProvider {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl TypingProvider for UnavailableTypingProvider {
    fn name(&self) -> &'static str {
        "unavailable"
    }

    fn unavailable_reason(&self) -> Option<String> {
        Some(self.reason.clone())
    }

    fn type_text(&self, _part: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::NotFound, self.reason.clone()))
    }

    fn press_key(&self, _key: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::NotFound, self.reason.clone()))
    }
}

/// Resolves the typing provider from `OMA_TYPING_PROVIDER`, or from the
/// current desktop session.
pub fn resolve_provider() -> Arc<dyn TypingProvider> {
    if let Ok(name) = std::env::var("OMA_TYPING_PROVIDER") {
        return match name.trim().to_ascii_lowercase().as_str() {
            "wayland" | "wtype" => Arc::new(WtypeProvider::default()),
            "mock" => Arc::new(MockTypingProvider::new()),
            unknown => Arc::new(UnavailableTypingProvider::new(format!(
                "Unknown typing provider '{unknown}' requested."
            ))),
        };
    }
    if cfg!(target_os = "macos") {
        Arc::new(UnavailableTypingProvider::new(
            "Auto-Type is not supported on macOS yet.",
        ))
    } else if crate::clipboard::wayland_configured().unwrap_or(false) {
        Arc::new(WtypeProvider::default())
    } else {
        Arc::new(UnavailableTypingProvider::new(
            "Auto-Type needs a Wayland session with 'wtype'. X11 is not supported yet.",
        ))
    }
}

/// Whether Auto-Type works on this system, for frontends and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypingStatus {
    pub provider: String,
    pub available: bool,
    /// Why typing is unavailable, and how to fix it when possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Reports on the provider that [`resolve_provider`] selects, so that
/// frontends can hide or disable Auto-Type where it can't work.
pub fn probe_provider() -> TypingStatus {
    let provider = resolve_provider();
    let reason = provider.unavailable_reason();
    TypingStatus {
        provider: provider.name().to_string(),
        available: reason.is_none(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestEnv;

    #[test]
    fn resolves_the_provider_from_the_override_or_the_session() {
        let mut env = TestEnv::isolated();
        env.remove_var("OMA_TYPING_PROVIDER");
        assert_eq!(resolve_provider().name(), "unavailable");

        #[cfg(not(target_os = "macos"))]
        {
            env.set_var("WAYLAND_DISPLAY", "fixture-wayland");
            assert_eq!(resolve_provider().name(), "wayland");
        }

        for (name, expected) in [
            ("wtype", "wayland"),
            (" Mock ", "mock"),
            ("xdotool", "unavailable"),
        ] {
            env.set_var("OMA_TYPING_PROVIDER", name);
            assert_eq!(resolve_provider().name(), expected);
        }
    }

    #[test]
    fn the_probe_explains_an_unavailable_provider() {
        let mut env = TestEnv::isolated();
        env.set_var("OMA_TYPING_PROVIDER", "mock");
        assert_eq!(
            probe_provider(),
            TypingStatus {
                provider: "mock".into(),
                available: true,
                reason: None,
            }
        );

        env.set_var("OMA_TYPING_PROVIDER", "xdotool");
        let status = probe_provider();
        assert_eq!(status.provider, "unavailable");
        assert!(!status.available);
        assert!(status.reason.unwrap().contains("xdotool"));
    }
}
