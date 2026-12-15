//! Typing text and keys into the focused window.

pub mod mock;
pub mod provider;
pub mod wayland;

pub use mock::MockTypingProvider;
pub use provider::{
    probe_provider, resolve_provider, TypingProvider, TypingStatus, UnavailableTypingProvider,
};
pub use wayland::WtypeProvider;
