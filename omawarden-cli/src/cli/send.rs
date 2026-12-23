use clap::Subcommand;
use omawarden_engine::clipboard::ClipboardGuard;
use omawarden_engine::config::Config;
use omawarden_engine::daemon::{
    dispatch_daemon_request, ensure_daemon_capability, DispatchError, CAPABILITY_SEND_FILE,
    CAPABILITY_SEND_TEXT,
};
use omawarden_engine::send::{resolve_send_field, SendItem, SendSummary};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use zeroize::Zeroizing;

use super::io::parse_cli_bool;

const TTY_REVEAL_HINT: &str = "Refusing to print sensitive Send output to an interactive terminal. Pass --reveal, --url, or --copy, or pipe stdout.";
const RULE11_TEXT_ERR: &str = "Refusing --text: secrets passed in argv are visible to other users via /proc/<pid>/cmdline. Use --stdin, --text-file <PATH>, or $EDITOR.";
const RULE11_PASSWORD_ERR: &str = "Refusing --password: secrets passed in argv are visible to other users via /proc/<pid>/cmdline. Use --password-stdin, --password-file <PATH>, or --prompt-password.";

#[derive(Subcommand)]
pub(crate) enum SendAction {
    #[command(
        alias = "ls",
        about = "List Sends with safe metadata only (never prints share URLs)"
    )]
    List {
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
    #[command(about = "Inspect a Send by ID, access ID, or name")]
    Get {
        #[arg(help = "Send ID, access ID, or name")]
        target: String,
        #[arg(
            long,
            conflicts_with = "url",
            help = "Extract a single field (url, text, notes, name, id, access_id)"
        )]
        field: Option<String>,
        #[arg(
            long,
            conflicts_with = "field",
            help = "Output the key-bearing share URL"
        )]
        url: bool,
        #[arg(long, help = "Reveal sensitive fields on an interactive terminal")]
        reveal: bool,
        #[arg(
            long,
            help = "Copy the selected field (or share URL by default) via Clipboard Guard"
        )]
        copy: bool,
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
    #[command(about = "Create an end-to-end encrypted Text or File Send")]
    Create {
        #[arg(
            long,
            help = "Display name for the Send (defaults to file basename when --file is set)"
        )]
        name: Option<String>,
        #[arg(long, hide = true)]
        text: Option<String>,
        #[arg(long, hide = true)]
        password: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["stdin", "text_file", "hidden"],
            help = "Create a File Send from a local file path (Phase B file/v2)"
        )]
        file: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with_all = ["text_file", "file"],
            help = "Read Send text content from standard input"
        )]
        stdin: bool,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["stdin", "file"],
            help = "Read Send text content from a file"
        )]
        text_file: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with = "file",
            help = "Hide Send text by default for recipients"
        )]
        hidden: bool,
        #[arg(
            long,
            conflicts_with = "notes_stdin",
            help = "Private sender notes (not shown to recipients)"
        )]
        notes: Option<String>,
        #[arg(
            long,
            conflicts_with = "notes",
            help = "Read private sender notes from standard input"
        )]
        notes_stdin: bool,
        #[arg(
            long,
            conflicts_with_all = ["password_file", "prompt_password"],
            help = "Read optional access password from standard input"
        )]
        password_stdin: bool,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["password_stdin", "prompt_password"],
            help = "Read optional access password from a file"
        )]
        password_file: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with_all = ["password_stdin", "password_file"],
            help = "Prompt interactively for an optional access password"
        )]
        prompt_password: bool,
        #[arg(
            long,
            value_name = "DURATION",
            conflicts_with = "deletion_date",
            help = "Deletion window (e.g. 30m, 24h, 7d, max 31d; default 7d)"
        )]
        delete_in: Option<String>,
        #[arg(
            long,
            value_name = "RFC3339",
            conflicts_with = "delete_in",
            help = "Explicit deletion timestamp (RFC 3339, max 31d from now)"
        )]
        deletion_date: Option<String>,
        #[arg(
            long,
            value_name = "DURATION",
            conflicts_with = "expiration_date",
            help = "Optional expiration window (e.g. 1h, 24h, 7d)"
        )]
        expires_in: Option<String>,
        #[arg(
            long,
            value_name = "RFC3339",
            conflicts_with = "expires_in",
            help = "Optional explicit expiration timestamp (RFC 3339)"
        )]
        expiration_date: Option<String>,
        #[arg(
            long,
            value_name = "COUNT",
            help = "Maximum number of recipient accesses"
        )]
        max_access_count: Option<u64>,
        #[arg(long, help = "Create the Send in disabled state")]
        disabled: bool,
        #[arg(long, help = "Hide sender email from recipients")]
        hide_email: bool,
        #[arg(long, help = "Copy the newly created share URL via Clipboard Guard")]
        copy: bool,
        #[arg(
            long,
            alias = "force",
            help = "Bypass Server Capability Matrix gating checks"
        )]
        ignore_server_capabilities: bool,
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
    #[command(about = "Edit an existing Send while preserving its share link")]
    Edit {
        #[arg(help = "Send ID, access ID, or name")]
        target: String,
        #[arg(long, help = "New display name")]
        name: Option<String>,
        #[arg(long, hide = true)]
        text: Option<String>,
        #[arg(long, hide = true)]
        password: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["text_file", "editor"],
            help = "Read replacement Send text from standard input"
        )]
        stdin: bool,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["stdin", "editor"],
            help = "Read replacement Send text from a file"
        )]
        text_file: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with_all = ["stdin", "text_file"],
            help = "Edit replacement Send text in $EDITOR"
        )]
        editor: bool,
        #[arg(long, value_parser = parse_cli_bool, help = "Toggle hidden text (true/false)")]
        hidden: Option<bool>,
        #[arg(
            long,
            conflicts_with_all = ["notes_stdin", "clear_notes"],
            help = "Set private sender notes"
        )]
        notes: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["notes", "clear_notes"],
            help = "Read replacement private sender notes from standard input"
        )]
        notes_stdin: bool,
        #[arg(
            long,
            conflicts_with_all = ["notes", "notes_stdin"],
            help = "Clear private sender notes"
        )]
        clear_notes: bool,
        #[arg(
            long,
            conflicts_with_all = ["password_file", "prompt_password"],
            help = "Read new access password from standard input"
        )]
        password_stdin: bool,
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["password_stdin", "prompt_password"],
            help = "Read new access password from a file"
        )]
        password_file: Option<PathBuf>,
        #[arg(
            long,
            conflicts_with_all = ["password_stdin", "password_file"],
            help = "Prompt interactively for a new access password"
        )]
        prompt_password: bool,
        #[arg(
            long,
            value_name = "DURATION",
            conflicts_with = "deletion_date",
            help = "Updated deletion window (e.g. 24h, 7d, max 31d)"
        )]
        delete_in: Option<String>,
        #[arg(
            long,
            value_name = "RFC3339",
            conflicts_with = "delete_in",
            help = "Updated deletion timestamp (RFC 3339)"
        )]
        deletion_date: Option<String>,
        #[arg(
            long,
            value_name = "DURATION",
            conflicts_with_all = ["expiration_date", "clear_expiration"],
            help = "Updated expiration window"
        )]
        expires_in: Option<String>,
        #[arg(
            long,
            value_name = "RFC3339",
            conflicts_with_all = ["expires_in", "clear_expiration"],
            help = "Updated expiration timestamp (RFC 3339)"
        )]
        expiration_date: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["expires_in", "expiration_date"],
            help = "Clear expiration date"
        )]
        clear_expiration: bool,
        #[arg(
            long,
            value_name = "COUNT",
            conflicts_with = "clear_max_access_count",
            help = "Updated maximum access count"
        )]
        max_access_count: Option<u64>,
        #[arg(
            long,
            conflicts_with = "max_access_count",
            help = "Remove maximum access count limit"
        )]
        clear_max_access_count: bool,
        #[arg(long, value_parser = parse_cli_bool, help = "Enable or disable the Send (true/false)")]
        disabled: Option<bool>,
        #[arg(long, value_parser = parse_cli_bool, help = "Toggle hiding sender email (true/false)")]
        hide_email: Option<bool>,
        #[arg(
            long,
            alias = "force",
            help = "Bypass Server Capability Matrix gating checks"
        )]
        ignore_server_capabilities: bool,
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
    #[command(
        name = "remove-password",
        about = "Remove password protection from an existing Send"
    )]
    RemovePassword {
        #[arg(help = "Send ID, access ID, or name")]
        target: String,
        #[arg(long, help = "Skip interactive confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            alias = "force",
            help = "Bypass Server Capability Matrix gating checks"
        )]
        ignore_server_capabilities: bool,
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
    #[command(
        aliases = ["rm", "remove"],
        about = "Permanently delete a Send"
    )]
    Delete {
        #[arg(help = "Send ID, access ID, or name")]
        target: String,
        #[arg(long, help = "Skip interactive confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            alias = "force",
            help = "Bypass Server Capability Matrix gating checks"
        )]
        ignore_server_capabilities: bool,
        #[arg(long, help = "Output response in JSON format")]
        json: bool,
    },
}

struct SendGetArgs<'a> {
    target: &'a str,
    field: Option<&'a str>,
    url: bool,
    reveal: bool,
    copy: bool,
    json_mode: bool,
}

fn emit_send_error(json_mode: bool, error: &str, candidates: Option<&[Value]>) -> ExitCode {
    if json_mode {
        let payload = match candidates {
            Some(cands) => json!({
                "ok": false,
                "error": error,
                "candidates": cands,
            }),
            None => json!({
                "ok": false,
                "error": error,
            }),
        };
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        eprintln!("Error: {error}");
        if let Some(cands) = candidates {
            for cand in cands {
                let id = cand["id"].as_str().unwrap_or("");
                let access_id = cand["access_id"].as_str().unwrap_or("");
                let name = cand["name"].as_str().unwrap_or("");
                let ty = cand["type_name"].as_str().unwrap_or("");
                eprintln!("  - {id}  {name} ({ty}, access_id={access_id})");
            }
        }
    }
    ExitCode::FAILURE
}

fn check_rule11_and_stdin_conflicts(
    text_argv: &Option<String>,
    password_argv: &Option<String>,
    stdin: bool,
    password_stdin: bool,
    notes_stdin: bool,
) -> Result<(), String> {
    if text_argv.is_some() {
        return Err(RULE11_TEXT_ERR.to_string());
    }
    if password_argv.is_some() {
        return Err(RULE11_PASSWORD_ERR.to_string());
    }
    let stdin_count = usize::from(stdin) + usize::from(password_stdin) + usize::from(notes_stdin);
    if stdin_count > 1 {
        return Err(
            "Cannot combine multiple *-stdin flags (--stdin, --password-stdin, --notes-stdin). Supply one via --text-file <PATH> or --password-file <PATH>."
                .to_string(),
        );
    }
    Ok(())
}

fn read_stdin_all() -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(String::new());
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("Failed to read from standard input: {e}"))?;
    Ok(buf)
}

fn read_secret_line_from_stdin() -> Result<Zeroizing<String>, String> {
    let mut buf = read_stdin_all()?;
    let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
    buf.clear();
    Ok(Zeroizing::new(trimmed))
}

fn read_text_from_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read text file '{}': {e}", path.display()))?;
    Ok(Zeroizing::new(content))
}

fn read_password_from_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("Failed to read password file '{}': {e}", path.display()))?,
    );
    let trimmed = Zeroizing::new(raw.trim_end_matches(&['\r', '\n'][..]).to_string());
    if trimmed.is_empty() {
        return Err(format!("Password file '{}' is empty.", path.display()));
    }
    Ok(trimmed)
}

fn read_text_from_editor() -> Result<Zeroizing<String>, String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "Send text content is required. Provide --stdin, --text-file <PATH>, or run interactively to use $EDITOR."
                .to_string(),
        );
    }
    let editor_raw = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| "vi".to_string());
    let mut editor_parts = editor_raw.split_whitespace();
    let editor_bin = editor_parts
        .next()
        .ok_or_else(|| "Configured $EDITOR is empty.".to_string())?;
    let editor_args: Vec<&str> = editor_parts.collect();

    let mut builder = tempfile::Builder::new();
    builder.prefix("omawarden-send-").suffix(".txt");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o600));
    }
    let temp = builder
        .tempfile()
        .map_err(|e| format!("Failed to create temporary editor file: {e}"))?;

    let status_res = Command::new(editor_bin)
        .args(&editor_args)
        .arg(temp.path())
        .status();
    let content_res = fs::read_to_string(temp.path());
    // Always overwrite temporary file before drop (Rule 5 / Rule 6)
    let wipe_len = content_res.as_ref().map_or(1, |s| s.len().max(1));
    let _ = fs::write(temp.path(), vec![0u8; wipe_len]);

    let status = status_res.map_err(|e| format!("Failed to launch editor '{editor_raw}': {e}"))?;
    if !status.success() {
        return Err(format!("Editor '{editor_raw}' exited unsuccessfully."));
    }
    let content =
        Zeroizing::new(content_res.map_err(|e| format!("Failed to read edited Send text: {e}"))?);
    if content.trim().is_empty() {
        return Err("Send text content from $EDITOR is empty. Aborted.".to_string());
    }
    Ok(content)
}

fn resolve_optional_password(
    password_stdin: bool,
    password_file: Option<&Path>,
    prompt_password: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    if password_stdin {
        let pw = read_secret_line_from_stdin()?;
        if pw.is_empty() {
            return Err("Password read from --password-stdin is empty.".to_string());
        }
        return Ok(Some(pw));
    }
    if let Some(path) = password_file {
        return Ok(Some(read_password_from_file(path)?));
    }
    if prompt_password {
        if !io::stdin().is_terminal() {
            return Err(
                "--prompt-password requires an interactive terminal. Use --password-stdin or --password-file <PATH>."
                    .to_string(),
            );
        }
        let pw = Zeroizing::new(
            rpassword::prompt_password("Send access password: ")
                .map_err(|e| format!("Failed to read password: {e}"))?,
        );
        if pw.is_empty() {
            return Err("Send access password cannot be empty.".to_string());
        }
        let confirm = Zeroizing::new(
            rpassword::prompt_password("Confirm Send access password: ")
                .map_err(|e| format!("Failed to read password confirmation: {e}"))?,
        );
        if pw.as_str() != confirm.as_str() {
            return Err("Send access passwords do not match.".to_string());
        }
        return Ok(Some(pw));
    }
    Ok(None)
}

fn confirm_destructive(
    prompt: &str,
    yes: bool,
    json_mode: bool,
    action_desc: &str,
) -> Result<(), ExitCode> {
    let is_interactive =
        (io::stdin().is_terminal() || std::env::var_os("OMA_FORCE_PROMPT").is_some()) && !json_mode;
    if !yes && !is_interactive {
        return Err(emit_send_error(
            json_mode,
            &format!(
                "Confirmation required to {action_desc}. Pass --yes to confirm in non-interactive or --json mode."
            ),
            None,
        ));
    }
    if yes {
        return Ok(());
    }
    eprint!("{prompt} [y/N]: ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() {
        return Err(emit_send_error(json_mode, "Cancelled.", None));
    }
    let trimmed = answer.trim().to_ascii_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        Ok(())
    } else {
        Err(emit_send_error(json_mode, "Cancelled.", None))
    }
}

fn dispatch_send_request_with_capability(
    capability: &str,
    req: &Value,
    json_mode: bool,
    default_error: &str,
) -> Result<Value, ExitCode> {
    let ping = ensure_daemon_capability(capability)
        .map_err(|err| emit_send_error(json_mode, &err, None))?;
    if ping["unlocked"] != true {
        return Err(emit_send_error(
            json_mode,
            "Vault is locked. Please unlock the vault first.",
            None,
        ));
    }

    let reply = match dispatch_daemon_request(req) {
        Ok(r) => r,
        Err(DispatchError::IncompatibleProtocol { .. }) => {
            return Err(emit_send_error(
                json_mode,
                "Daemon protocol version is incompatible with this client.",
                None,
            ));
        }
        Err(e) => {
            return Err(emit_send_error(
                json_mode,
                &format!("Daemon request failed: {e}"),
                None,
            ));
        }
    };

    if reply["ok"] != true {
        let err = reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or(default_error);
        let candidates = reply.get("candidates").and_then(Value::as_array);
        return Err(emit_send_error(
            json_mode,
            err,
            candidates.map(Vec::as_slice),
        ));
    }

    Ok(reply)
}

fn dispatch_send_request(
    req: &Value,
    json_mode: bool,
    default_error: &str,
) -> Result<Value, ExitCode> {
    dispatch_send_request_with_capability(CAPABILITY_SEND_TEXT, req, json_mode, default_error)
}

fn copy_send_value(
    value: &str,
    sensitive: bool,
    lock_generation: Option<u64>,
    cfg: &Config,
    json_mode: bool,
) -> Result<i64, ExitCode> {
    let guard = ClipboardGuard::default();
    if !guard.is_available() {
        let err_msg = guard
            .unavailable_reason()
            .unwrap_or_else(|| "Clipboard utility not found.".to_string());
        return Err(emit_send_error(json_mode, &err_msg, None));
    }
    let timeout_secs = cfg.clipboard_clear_seconds;
    let ok = if sensitive {
        let Some(generation) = lock_generation else {
            return Err(emit_send_error(
                json_mode,
                "Vault session lock generation unavailable for secure clipboard copy.",
                None,
            ));
        };
        guard.copy_in_session(value, true, timeout_secs, generation)
    } else {
        guard.copy(value, false, timeout_secs)
    };
    if !ok {
        return Err(emit_send_error(
            json_mode,
            "Failed to copy Send field to clipboard.",
            None,
        ));
    }
    Ok(if sensitive { timeout_secs } else { 0 })
}

fn render_send_summary_card(send: &SendItem, redact_sensitive: bool) -> String {
    let mask = |val: &str, sensitive: bool| -> String {
        if sensitive && redact_sensitive {
            "••••••••".to_string()
        } else {
            val.to_string()
        }
    };

    let mut lines = Vec::new();
    lines.push(format!("Name:       {}", send.name));
    lines.push(format!("ID:         {}", send.id));
    lines.push(format!("Access ID:  {}", send.access_id));
    lines.push(format!("Type:       {}", send.type_name));
    lines.push(format!("Share URL:  {}", mask(&send.share_url, true)));
    if let Some(ref text) = send.text {
        lines.push(format!("Text:       {}", mask(&text.text, true)));
        if text.hidden {
            lines.push("Hidden:     true".to_string());
        }
    }
    if let Some(ref file) = send.file {
        lines.push(format!("File:       {}", file.file_name));
        if let Some(ref sz) = file.size_name {
            lines.push(format!("Size:       {sz}"));
        } else if let Some(sz) = file.size {
            lines.push(format!("Size:       {sz} bytes"));
        }
    }
    if let Some(ref notes) = send.notes {
        if !notes.is_empty() {
            lines.push(format!("Notes:      {}", mask(notes, true)));
        }
    }
    lines.push(format!("Deletion:   {}", send.deletion_date));
    if let Some(ref exp) = send.expiration_date {
        lines.push(format!("Expiration: {exp}"));
    }
    match send.max_access_count {
        Some(max) => lines.push(format!("Accesses:   {}/{max}", send.access_count)),
        None => lines.push(format!("Accesses:   {}", send.access_count)),
    }
    lines.push(format!(
        "Password:   {}",
        if send.has_password { "yes" } else { "no" }
    ));
    lines.push(format!("Disabled:   {}", send.disabled));
    lines.push(format!("Hide Email: {}", send.hide_email));
    lines.join("\n")
}

fn handle_send_list(json_mode: bool) -> ExitCode {
    let reply = match dispatch_send_request(
        &json!({ "action": "send_list" }),
        json_mode,
        "Failed to list Sends.",
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };

    let sends: Vec<SendSummary> = match serde_json::from_value(reply["sends"].clone()) {
        Ok(list) => list,
        Err(e) => {
            return emit_send_error(
                json_mode,
                &format!("Failed to parse Send list payload: {e}"),
                None,
            );
        }
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "sends": sends,
            }))
            .unwrap()
        );
        return ExitCode::SUCCESS;
    }

    if sends.is_empty() {
        println!("No Sends found.");
        return ExitCode::SUCCESS;
    }

    for send in &sends {
        let accesses = match send.max_access_count {
            Some(max) => format!("{}/{max}", send.access_count),
            None => format!("{}", send.access_count),
        };
        let exp_str = match send.expiration_date.as_deref() {
            Some(exp) if !exp.is_empty() => format!("  expires={exp}"),
            _ => String::new(),
        };
        let mut flags = Vec::new();
        if send.has_password {
            flags.push("password");
        }
        if send.disabled {
            flags.push("disabled");
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        println!(
            "{}  {}  ({})  deletes={}{}  accesses={}{}",
            send.id, send.name, send.type_name, send.deletion_date, exp_str, accesses, flag_str
        );
    }
    ExitCode::SUCCESS
}

fn handle_send_get(args: SendGetArgs<'_>, cfg: &Config) -> ExitCode {
    let stdout_is_tty = io::stdout().is_terminal();

    if args.json_mode
        && stdout_is_tty
        && !args.reveal
        && !args.copy
        && !args.url
        && args.field.is_none()
    {
        return emit_send_error(true, TTY_REVEAL_HINT, None);
    }

    let reply = match dispatch_send_request(
        &json!({
            "action": "send_get",
            "target": args.target,
        }),
        args.json_mode,
        "Failed to retrieve Send.",
    ) {
        Ok(r) => r,
        Err(code) => return code,
    };

    let lock_generation = reply.get("lock_generation").and_then(Value::as_u64);
    let send: SendItem = match serde_json::from_value(reply["send"].clone()) {
        Ok(s) => s,
        Err(e) => {
            return emit_send_error(
                args.json_mode,
                &format!("Failed to parse Send payload: {e}"),
                None,
            );
        }
    };

    if args.copy {
        let copy_field = if args.url {
            "url"
        } else {
            args.field.unwrap_or("url")
        };
        let (value, sensitive) = match resolve_send_field(&send, copy_field) {
            Ok(v) => v,
            Err(err) => return emit_send_error(args.json_mode, &err, None),
        };
        let effective_timeout =
            match copy_send_value(&value, sensitive, lock_generation, cfg, args.json_mode) {
                Ok(t) => t,
                Err(code) => return code,
            };
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "id": send.id,
                    "name": send.name,
                    "field": copy_field,
                    "copied": true,
                    "timeout": effective_timeout,
                }))
                .unwrap()
            );
        } else if effective_timeout > 0 {
            println!(
                "Copied Send '{}' ({copy_field}) to clipboard (auto-clears in {effective_timeout}s).",
                send.name
            );
        } else {
            println!("Copied Send '{}' ({copy_field}) to clipboard.", send.name);
        }
        return ExitCode::SUCCESS;
    }

    let selected_field = if args.url { Some("url") } else { args.field };
    if let Some(sel) = selected_field {
        let (value, sensitive) = match resolve_send_field(&send, sel) {
            Ok(v) => v,
            Err(err) => return emit_send_error(args.json_mode, &err, None),
        };
        if sensitive && stdout_is_tty && !args.reveal && !args.url {
            return emit_send_error(args.json_mode, TTY_REVEAL_HINT, None);
        }
        if args.json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "id": send.id,
                    "name": send.name,
                    "type": send.type_name,
                    "field": sel,
                    "sensitive": sensitive,
                    "value": value,
                }))
                .unwrap()
            );
        } else if value.ends_with('\n') {
            print!("{value}");
        } else {
            println!("{value}");
        }
        return ExitCode::SUCCESS;
    }

    if args.json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "send": send,
            }))
            .unwrap()
        );
    } else {
        println!(
            "{}",
            render_send_summary_card(&send, stdout_is_tty && !args.reveal)
        );
    }
    ExitCode::SUCCESS
}

pub(crate) fn run(action: SendAction, cfg: &Config) -> ExitCode {
    match action {
        SendAction::List { json } => handle_send_list(json),
        SendAction::Get {
            target,
            field,
            url,
            reveal,
            copy,
            json,
        } => handle_send_get(
            SendGetArgs {
                target: &target,
                field: field.as_deref(),
                url,
                reveal,
                copy,
                json_mode: json,
            },
            cfg,
        ),
        SendAction::Create {
            name,
            text,
            password,
            file,
            stdin,
            text_file,
            hidden,
            notes,
            notes_stdin,
            password_stdin,
            password_file,
            prompt_password,
            delete_in,
            deletion_date,
            expires_in,
            expiration_date,
            max_access_count,
            disabled,
            hide_email,
            copy,
            ignore_server_capabilities,
            json: json_mode,
        } => {
            if let Err(err) = check_rule11_and_stdin_conflicts(
                &text,
                &password,
                stdin,
                password_stdin,
                notes_stdin,
            ) {
                return emit_send_error(json_mode, &err, None);
            }

            let notes_val = if notes_stdin {
                match read_stdin_all() {
                    Ok(v) => Some(v),
                    Err(err) => return emit_send_error(json_mode, &err, None),
                }
            } else {
                notes.map(Zeroizing::new)
            };

            let password_val = match resolve_optional_password(
                password_stdin,
                password_file.as_deref(),
                prompt_password,
            ) {
                Ok(v) => v,
                Err(err) => return emit_send_error(json_mode, &err, None),
            };

            let (required_capability, mut req) = if let Some(ref file_path) = file {
                let abs_path = if file_path.is_absolute() {
                    file_path.clone()
                } else {
                    match std::env::current_dir() {
                        Ok(cwd) => cwd.join(file_path),
                        Err(e) => {
                            return emit_send_error(
                                json_mode,
                                &format!("Cannot resolve current directory for --file: {e}"),
                                None,
                            );
                        }
                    }
                };
                let mut r = json!({
                    "action": "send_create",
                    "file_path": abs_path.to_string_lossy(),
                    "disabled": disabled,
                    "hide_email": hide_email,
                    "ignore_server_capabilities": ignore_server_capabilities,
                });
                if let Some(ref n) = name {
                    r["name"] = json!(n);
                }
                (CAPABILITY_SEND_FILE, r)
            } else {
                let Some(ref send_name) = name else {
                    return emit_send_error(
                        json_mode,
                        "Text Send requires --name <NAME> (or pass --file <PATH> to create a File Send).",
                        None,
                    );
                };
                let text_val = if stdin {
                    match read_stdin_all() {
                        Ok(v) => v,
                        Err(err) => return emit_send_error(json_mode, &err, None),
                    }
                } else if let Some(ref path) = text_file {
                    match read_text_from_file(path) {
                        Ok(v) => v,
                        Err(err) => return emit_send_error(json_mode, &err, None),
                    }
                } else {
                    match read_text_from_editor() {
                        Ok(v) => v,
                        Err(err) => return emit_send_error(json_mode, &err, None),
                    }
                };
                let r = json!({
                    "action": "send_create",
                    "name": send_name,
                    "text": text_val.as_str(),
                    "hidden": hidden,
                    "disabled": disabled,
                    "hide_email": hide_email,
                    "ignore_server_capabilities": ignore_server_capabilities,
                });
                (CAPABILITY_SEND_TEXT, r)
            };

            if let Some(ref n) = notes_val {
                req["notes"] = json!(n.as_str());
            }
            if let Some(ref pw) = password_val {
                req["password"] = json!(pw.as_str());
            }
            if let Some(ref d) = delete_in {
                req["delete_in"] = json!(d);
            }
            if let Some(ref d) = deletion_date {
                req["deletion_date"] = json!(d);
            }
            if let Some(ref e) = expires_in {
                req["expires_in"] = json!(e);
            }
            if let Some(ref e) = expiration_date {
                req["expiration_date"] = json!(e);
            }
            if let Some(max) = max_access_count {
                req["max_access_count"] = json!(max);
            }

            let reply = match dispatch_send_request_with_capability(
                required_capability,
                &req,
                json_mode,
                "Failed to create Send.",
            ) {
                Ok(r) => r,
                Err(code) => return code,
            };

            let lock_generation = reply.get("lock_generation").and_then(Value::as_u64);
            let send: SendItem = match serde_json::from_value(reply["send"].clone()) {
                Ok(s) => s,
                Err(e) => {
                    return emit_send_error(
                        json_mode,
                        &format!("Failed to parse created Send payload: {e}"),
                        None,
                    );
                }
            };

            if copy {
                let effective_timeout =
                    match copy_send_value(&send.share_url, true, lock_generation, cfg, json_mode) {
                        Ok(t) => t,
                        Err(code) => return code,
                    };
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "outcome": reply["outcome"],
                            "send": send,
                            "copied": true,
                            "timeout": effective_timeout,
                        }))
                        .unwrap()
                    );
                } else if effective_timeout > 0 {
                    println!(
                        "Created Send '{}' ({}). Share URL copied to clipboard (auto-clears in {effective_timeout}s).",
                        send.name, send.id
                    );
                } else {
                    println!(
                        "Created Send '{}' ({}). Share URL copied to clipboard.",
                        send.name, send.id
                    );
                }
                return ExitCode::SUCCESS;
            }

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "outcome": reply["outcome"],
                        "send": send,
                    }))
                    .unwrap()
                );
            } else {
                println!("{}", send.share_url);
            }
            ExitCode::SUCCESS
        }
        SendAction::Edit {
            target,
            name,
            text,
            password,
            stdin,
            text_file,
            editor,
            hidden,
            notes,
            notes_stdin,
            clear_notes,
            password_stdin,
            password_file,
            prompt_password,
            delete_in,
            deletion_date,
            expires_in,
            expiration_date,
            clear_expiration,
            max_access_count,
            clear_max_access_count,
            disabled,
            hide_email,
            ignore_server_capabilities,
            json: json_mode,
        } => {
            if let Err(err) = check_rule11_and_stdin_conflicts(
                &text,
                &password,
                stdin,
                password_stdin,
                notes_stdin,
            ) {
                return emit_send_error(json_mode, &err, None);
            }

            let has_mutation = name.is_some()
                || stdin
                || text_file.is_some()
                || editor
                || hidden.is_some()
                || notes.is_some()
                || notes_stdin
                || clear_notes
                || password_stdin
                || password_file.is_some()
                || prompt_password
                || delete_in.is_some()
                || deletion_date.is_some()
                || expires_in.is_some()
                || expiration_date.is_some()
                || clear_expiration
                || max_access_count.is_some()
                || clear_max_access_count
                || disabled.is_some()
                || hide_email.is_some();

            if !has_mutation {
                return emit_send_error(
                    json_mode,
                    "No fields specified to edit. Provide at least one field flag.",
                    None,
                );
            }

            let text_val = if stdin {
                match read_stdin_all() {
                    Ok(v) => Some(v),
                    Err(err) => return emit_send_error(json_mode, &err, None),
                }
            } else if let Some(ref path) = text_file {
                match read_text_from_file(path) {
                    Ok(v) => Some(v),
                    Err(err) => return emit_send_error(json_mode, &err, None),
                }
            } else if editor {
                match read_text_from_editor() {
                    Ok(v) => Some(v),
                    Err(err) => return emit_send_error(json_mode, &err, None),
                }
            } else {
                None
            };

            let notes_val = if notes_stdin {
                match read_stdin_all() {
                    Ok(v) => Some(v),
                    Err(err) => return emit_send_error(json_mode, &err, None),
                }
            } else {
                notes.map(Zeroizing::new)
            };

            let password_val = match resolve_optional_password(
                password_stdin,
                password_file.as_deref(),
                prompt_password,
            ) {
                Ok(v) => v,
                Err(err) => return emit_send_error(json_mode, &err, None),
            };

            let mut req = json!({
                "action": "send_edit",
                "target": target,
                "ignore_server_capabilities": ignore_server_capabilities,
            });
            if let Some(ref n) = name {
                req["name"] = json!(n);
            }
            if let Some(ref t) = text_val {
                req["text"] = json!(t.as_str());
            }
            if let Some(h) = hidden {
                req["hidden"] = json!(h);
            }
            if clear_notes {
                req["clear_notes"] = json!(true);
            } else if let Some(ref n) = notes_val {
                req["notes"] = json!(n.as_str());
            }
            if let Some(ref pw) = password_val {
                req["password"] = json!(pw.as_str());
            }
            if let Some(ref d) = delete_in {
                req["delete_in"] = json!(d);
            }
            if let Some(ref d) = deletion_date {
                req["deletion_date"] = json!(d);
            }
            if clear_expiration {
                req["clear_expiration"] = json!(true);
            } else {
                if let Some(ref e) = expires_in {
                    req["expires_in"] = json!(e);
                }
                if let Some(ref e) = expiration_date {
                    req["expiration_date"] = json!(e);
                }
            }
            if clear_max_access_count {
                req["clear_max_access_count"] = json!(true);
            } else if let Some(max) = max_access_count {
                req["max_access_count"] = json!(max);
            }
            if let Some(d) = disabled {
                req["disabled"] = json!(d);
            }
            if let Some(h) = hide_email {
                req["hide_email"] = json!(h);
            }

            let reply = match dispatch_send_request(&req, json_mode, "Failed to edit Send.") {
                Ok(r) => r,
                Err(code) => return code,
            };

            let send: SendItem = match serde_json::from_value(reply["send"].clone()) {
                Ok(s) => s,
                Err(e) => {
                    return emit_send_error(
                        json_mode,
                        &format!("Failed to parse edited Send payload: {e}"),
                        None,
                    );
                }
            };

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "outcome": reply["outcome"],
                        "send": send,
                    }))
                    .unwrap()
                );
            } else {
                println!("Updated Send '{}' ({}).", send.name, send.id);
            }
            ExitCode::SUCCESS
        }
        SendAction::RemovePassword {
            target,
            yes,
            ignore_server_capabilities,
            json: json_mode,
        } => {
            if let Err(code) = confirm_destructive(
                &format!("Remove password protection from Send '{target}'?"),
                yes,
                json_mode,
                "remove password protection from a Send",
            ) {
                return code;
            }
            let req = json!({
                "action": "send_remove_password",
                "target": target,
                "ignore_server_capabilities": ignore_server_capabilities,
            });
            let reply =
                match dispatch_send_request(&req, json_mode, "Failed to remove Send password.") {
                    Ok(r) => r,
                    Err(code) => return code,
                };
            let send: SendItem = match serde_json::from_value(reply["send"].clone()) {
                Ok(s) => s,
                Err(e) => {
                    return emit_send_error(
                        json_mode,
                        &format!("Failed to parse Send payload: {e}"),
                        None,
                    );
                }
            };
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "outcome": reply["outcome"],
                        "send": send,
                    }))
                    .unwrap()
                );
            } else {
                println!("Removed password from Send '{}' ({}).", send.name, send.id);
            }
            ExitCode::SUCCESS
        }
        SendAction::Delete {
            target,
            yes,
            ignore_server_capabilities,
            json: json_mode,
        } => {
            if let Err(code) = confirm_destructive(
                &format!("Permanently delete Send '{target}'?"),
                yes,
                json_mode,
                "delete a Send",
            ) {
                return code;
            }
            let req = json!({
                "action": "send_delete",
                "target": target,
                "ignore_server_capabilities": ignore_server_capabilities,
            });
            let reply = match dispatch_send_request(&req, json_mode, "Failed to delete Send.") {
                Ok(r) => r,
                Err(code) => return code,
            };
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&reply).unwrap());
            } else {
                let name = reply["name"].as_str().unwrap_or(&target);
                let id = reply["id"].as_str().unwrap_or("");
                println!("Deleted Send '{name}' ({id}).");
            }
            ExitCode::SUCCESS
        }
    }
}
