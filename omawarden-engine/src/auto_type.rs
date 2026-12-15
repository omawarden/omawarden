//! Auto-Type: types the credentials of a Login into the focused window.

use std::io;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::clipboard::ClipboardScope;
use crate::config::Config;
use crate::typing::TypingProvider;
use crate::vault::{resolve_copy_field, CopyFieldSelector, VaultItem, VaultOutputItem};

/// Longest wait before the first key, in milliseconds.
pub const MAX_DELAY_MS: i64 = 10_000;

/// Gives the page time to react before the next step.
const STEP_PAUSE: Duration = Duration::from_millis(100);

enum Step {
    Field(CopyFieldSelector<'static>),
    Key(&'static str),
}

const SEQUENCE: [Step; 4] = [
    Step::Field(CopyFieldSelector::Username),
    Step::Key("Tab"),
    Step::Field(CopyFieldSelector::Password),
    Step::Key("Return"),
];

/// What to type, and when.
pub struct AutoTypeRequest<'a> {
    /// Exact Cipher ID of a Login. Names are not accepted.
    pub id: &'a str,
    /// Wait before the first key, so the target window can get the focus.
    /// Must be between 0 and [`MAX_DELAY_MS`].
    pub delay_ms: i64,
    /// Refuse to type if the vault session is no longer this one.
    pub expected_lock_generation: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AutoTypeError {
    pub message: String,
    /// True if some keys may have reached the window before the failure.
    pub typed: bool,
}

impl AutoTypeError {
    fn untouched(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            typed: false,
        }
    }
}

/// Types the username, `Tab`, the password and `Return` into the focused
/// window, and returns the name of the Login.
///
/// # Errors
/// Every check runs before the first key. After that, any error stops the
/// sequence, so a failed field is never followed by `Return`.
pub fn auto_type(
    request: &AutoTypeRequest<'_>,
    cfg: &Config,
    provider: &dyn TypingProvider,
) -> Result<String, AutoTypeError> {
    let delay = delay(request.delay_ms).map_err(AutoTypeError::untouched)?;
    if let Some(reason) = provider.unavailable_reason() {
        return Err(AutoTypeError::untouched(reason));
    }
    let (item, generation) = unlocked_login(cfg, request.id).map_err(AutoTypeError::untouched)?;
    if request
        .expected_lock_generation
        .is_some_and(|expected| expected != generation)
    {
        return Err(AutoTypeError::untouched(
            "Vault session changed. Unlock the vault and try again.",
        ));
    }
    for step in &SEQUENCE {
        if let Step::Field(selector) = step {
            field_text(&item, *selector).map_err(AutoTypeError::untouched)?;
        }
    }

    std::thread::sleep(delay);
    run_sequence(&item, provider, || {
        crate::daemon::guard_session_output(generation)
    })?;
    Ok(item.name)
}

fn delay(ms: i64) -> Result<Duration, String> {
    u64::try_from(ms)
        .ok()
        .filter(|_| ms <= MAX_DELAY_MS)
        .map(Duration::from_millis)
        .ok_or_else(|| {
            format!("Delay must be between 0 and {MAX_DELAY_MS} ms. The default is 150 ms.")
        })
}

/// Reads a Login from the unlocked daemon. Unlike `copy`, this never falls
/// back to the offline cache, which needs the Master Password.
fn unlocked_login(cfg: &Config, id: &str) -> Result<(VaultItem, u64), String> {
    let locked = || "The vault is locked. Unlock it and try again.".to_string();
    crate::daemon::send_daemon_request(&serde_json::json!({ "action": "status" }))
        .filter(|reply| reply["is_unlocked"] == true)
        .ok_or_else(locked)?;
    // The lookup also matches names, so compare the ID of what it returns.
    let found = crate::vault::vault_output_item(cfg, id, true, || None)?
        .filter(|found| found.item.id == id && found.item.deleted_at.is_none())
        .ok_or_else(|| format!("Item '{id}' not found in vault"))?;
    let VaultOutputItem {
        item,
        scope: Some(ClipboardScope::Session(generation)),
    } = found
    else {
        return Err(locked());
    };
    if item.type_name != "login" {
        return Err(format!("Item '{}' is not a login", item.name));
    }
    // Nothing here can verify which window has the focus, so a protected
    // Cipher is never typed. An unknown setting counts as protected.
    match item.reprompt {
        Some(0) => Ok((item, generation)),
        Some(_) => Err(format!(
            "Item '{}' asks for the Master Password again (reprompt), so Auto-Type refuses it.",
            item.name
        )),
        None => Err(format!(
            "The daemon did not report the reprompt setting of item '{}'. Restart the daemon and try again.",
            item.name
        )),
    }
}

fn field_text(
    item: &VaultItem,
    selector: CopyFieldSelector<'_>,
) -> Result<Zeroizing<String>, String> {
    let field = resolve_copy_field(item, selector)?;
    let text = Zeroizing::new(field.value);
    // A line break would press Return, and a tab would change the field.
    if text.chars().any(char::is_control) {
        return Err(format!(
            "Field '{}' of item '{}' has a control character and can't be typed",
            field.field_name, item.name
        ));
    }
    Ok(text)
}

/// Runs the sequence, calling `authorize` before each group of keystrokes.
///
/// The value that `authorize` returns is held only while those keystrokes are
/// sent: locking the vault waits for it.
fn run_sequence<G>(
    item: &VaultItem,
    provider: &dyn TypingProvider,
    authorize: impl Fn() -> io::Result<G>,
) -> Result<(), AutoTypeError> {
    let mut typed = false;
    let mut send = |output: &dyn Fn() -> io::Result<()>| {
        let failed = |error: io::Error, typed| AutoTypeError {
            message: error.to_string(),
            typed,
        };
        let _session = authorize().map_err(|error| failed(error, typed))?;
        typed = true;
        output().map_err(|error| failed(error, true))
    };
    for (index, step) in SEQUENCE.iter().enumerate() {
        if index > 0 {
            std::thread::sleep(STEP_PAUSE);
        }
        match step {
            Step::Key(key) => send(&|| provider.press_key(key))?,
            Step::Field(selector) => {
                let text = field_text(item, *selector).map_err(|message| AutoTypeError {
                    message,
                    typed: index > 0,
                })?;
                for part in provider.split_text(&text) {
                    send(&|| provider.type_text(part))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typing::MockTypingProvider;
    use serde_json::json;
    use std::cell::Cell;

    fn login() -> VaultItem {
        serde_json::from_value(json!({
            "id": "fixture", "name": "Fixture", "type": 1, "type_name": "login",
            "sub_title": "", "search_text": "", "favorite": false, "reprompt": 0,
            "login": {"username": "someone", "password": "fake-password"}
        }))
        .unwrap()
    }

    #[test]
    fn types_username_tab_password_return() {
        let provider = MockTypingProvider::new();
        run_sequence(&login(), &provider, || Ok(())).unwrap();
        assert_eq!(provider.typed(), "someone<Tab>fake-password<Return>");
    }

    #[test]
    fn accepts_only_a_delay_in_range() {
        for ms in [0, MAX_DELAY_MS] {
            assert_eq!(delay(ms).unwrap().as_millis(), ms as u128);
        }
        for ms in [i64::MIN, -1, MAX_DELAY_MS + 1, i64::MAX] {
            assert!(delay(ms).unwrap_err().contains("between 0 and 10000 ms"));
        }
    }

    #[test]
    fn a_session_change_stops_before_the_next_keystrokes() {
        for (checks, expected) in [
            (0, ""),
            (1, "someone"),
            (2, "someone<Tab>"),
            (3, "someone<Tab>fake-password"),
        ] {
            let provider = MockTypingProvider::new();
            let left = Cell::new(checks);
            let error = run_sequence(&login(), &provider, || {
                if left.get() == 0 {
                    return Err(io::Error::other("locked"));
                }
                left.set(left.get() - 1);
                Ok(())
            })
            .unwrap_err();
            assert_eq!(provider.typed(), expected);
            assert_eq!(
                error,
                AutoTypeError {
                    message: "locked".into(),
                    typed: checks > 0
                }
            );
        }
    }
}
