use clap::Subcommand;
use omawarden_engine::clipboard::ClipboardGuard;
use omawarden_engine::config::Config;
use omawarden_engine::daemon::{
    dispatch_daemon_request, ensure_daemon_capability, DispatchError, CAPABILITY_SEND_TEXT,
};
use omawarden_engine::send::{resolve_send_field, SendItem, SendSummary};
use serde_json::{json, Value};
use std::io::IsTerminal;
use std::process::ExitCode;

const TTY_REVEAL_HINT: &str = "Refusing to print sensitive Send output to an interactive terminal. Pass --reveal, --url, or --copy, or pipe stdout.";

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

fn dispatch_send_request(
    req: &Value,
    json_mode: bool,
    default_error: &str,
) -> Result<Value, ExitCode> {
    let ping = ensure_daemon_capability(CAPABILITY_SEND_TEXT)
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
    let stdout_is_tty = std::io::stdout().is_terminal();

    // Full JSON output contains text, notes, and share_url; require --reveal on TTY unless
    // --field/--url/--copy narrows or redirects output.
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
        let guard = ClipboardGuard::default();
        if !guard.is_available() {
            let err_msg = guard
                .unavailable_reason()
                .unwrap_or_else(|| "Clipboard utility not found.".to_string());
            return emit_send_error(args.json_mode, &err_msg, None);
        }
        let timeout_secs = cfg.clipboard_clear_seconds;
        let ok = if sensitive {
            let Some(generation) = lock_generation else {
                return emit_send_error(
                    args.json_mode,
                    "Vault session lock generation unavailable for secure clipboard copy.",
                    None,
                );
            };
            guard.copy_in_session(&value, true, timeout_secs, generation)
        } else {
            guard.copy(&value, false, timeout_secs)
        };
        if !ok {
            return emit_send_error(
                args.json_mode,
                "Failed to copy Send field to clipboard.",
                None,
            );
        }
        let effective_timeout = if sensitive { timeout_secs } else { 0 };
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
    }
}
