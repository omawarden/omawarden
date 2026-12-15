use omawarden_engine::auto_type::{auto_type, AutoTypeRequest};
use omawarden_engine::config::Config;
use serde_json::json;
use std::process::ExitCode;

pub(crate) fn run(request: &AutoTypeRequest<'_>, json: bool, cfg: &Config) -> ExitCode {
    let provider = omawarden_engine::typing::resolve_provider();
    let result = auto_type(request, cfg, &*provider);
    if json {
        let reply = match &result {
            Ok(name) => json!({ "ok": true, "name": name, "typed": true }),
            Err(error) => json!({ "ok": false, "error": error.message, "typed": error.typed }),
        };
        println!("{}", serde_json::to_string_pretty(&reply).unwrap());
    } else {
        match &result {
            Ok(name) => println!("Typed '{name}'"),
            Err(error) if error.typed => {
                eprintln!("Error: {} (typing stopped partway)", error.message);
            }
            Err(error) => eprintln!("Error: {}", error.message),
        }
    }
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
