use crate::{
    audit::{Audit, Event},
    limits,
    redaction::Redactor,
    registry::Registry,
    runner::Runner,
    signing,
    ui::Mark,
};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::time::Instant;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

fn request_id() -> String {
    format!("{:016x}", OsRng.next_u64())
}

enum ProtocolFailure {
    Oversized,
    Incomplete,
    MalformedJson { column: usize },
}

impl ProtocolFailure {
    fn details(&self) -> (&'static str, String, i32) {
        match self {
            Self::Oversized => (
                "oversized_request",
                "MCP request exceeded 64 KiB".into(),
                -32600,
            ),
            Self::Incomplete => (
                "incomplete_request",
                "MCP request ended before the newline".into(),
                -32600,
            ),
            Self::MalformedJson { column } => (
                "malformed_json",
                format!("Invalid MCP JSON at column {column}"),
                -32700,
            ),
        }
    }
}

fn protocol_failure(
    output: &mut impl Write,
    audit: Option<&Audit>,
    client_name: &str,
    identity: &str,
    request_id: &str,
    failure: ProtocolFailure,
) -> Result<(), String> {
    let (decision, message, code) = failure.details();
    if let Some(audit) = audit {
        let mut event = Event::now(client_name, identity, None, "mcp", decision);
        event.request_id = Some(request_id.to_owned());
        audit.record(&event)?;
        crate::ui::error(&format!("{message} · request {request_id}"));
    }
    respond(
        output,
        &json!({
            "jsonrpc":"2.0", "id":null,
            "error":{"code":code,"message":message,"data":{"requestId":request_id}}
        }),
    )
}

pub fn initialization(id: &Value) -> Value {
    json!({"jsonrpc":"2.0", "id":id,
        "result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},
            "serverInfo":{"name":"larp","version":env!("CARGO_PKG_VERSION")}}})
}

pub fn tool_catalog() -> Value {
    json!({"tools":[{
        "name":"commands",
        "title":"Available commands",
        "description":"List this client's permitted projects, commands, exec access, and secret names. Omit project to discover all permitted projects, or pass a project to narrow the list. Returns no secret values or references.",
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "inputSchema":{"type":"object","properties":{"project":{"type":"string","description":"Optional project name. Omit to list all permitted projects."}},"additionalProperties":false}
    },{
        "name":"command",
        "title":"Run registered command",
        "description":"Run a registered command in its saved working directory. Optional env is an absolute path to a regular reference-only file containing NAME=op://... entries. Every reference must match a registered 1Password secret granted to this client. The file supplies variable names; secret values never appear in the request. Returns redacted stdout and stderr after exit.",
        "inputSchema":{"type":"object","properties":{
            "project":{"type":"string","description":"Registered project name from commands."},
            "name":{"type":"string","description":"Registered command name from commands."},
            "env":{"type":"string","description":"Optional absolute path to a reference-only .env.op file. No values or arbitrary 1Password references are accepted."}
        },"required":["project","name"],"additionalProperties":false}
    },{
        "name":"exec",
        "title":"Execute arguments",
        "description":"Run caller-supplied arguments in the project's fixed working directory. Requires an exec grant. Direct calls to the 1Password CLI (op) are rejected; use env to inject granted secrets. Optional env has the same reference-only rules as command and requires a grant for every referenced secret. Scripts can still invoke op. Stdout and stderr are returned after exit with known secret values redacted.",
        "inputSchema":{"type":"object","properties":{
            "project":{"type":"string","description":"Registered project with an exec grant."},
            "argv":{"type":"array","items":{"type":"string"},"minItems":1,"description":"Executable followed by individual arguments; no implicit shell."},
            "env":{"type":"string","description":"Optional absolute path to a reference-only .env.op file."}
        },"required":["project","argv"],"additionalProperties":false}
    },{
        "name":"register",
        "title":"Request client registration",
        "description":"Ask the user to register this MCP caller. LARP verifies the executable through the OS and prompts in the larp start terminal for confirmation and the admin password. Registration grants no permissions. Already registered callers return their existing client name. Do not retry a declined request unless the user asks.",
        "annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false},
        "inputSchema":{"type":"object","properties":{"name":{"type":"string","description":"Proposed client name: 1–64 ASCII letters, digits, underscores, or hyphens.","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_-]+$"}},"required":["name"],"additionalProperties":false}
    }]})
}

#[cfg(test)]
pub fn serve<R: BufRead, W: Write>(
    input: R,
    output: W,
    runner: &Runner,
    client_name: &str,
    audit: Option<&Audit>,
    identity: &str,
) -> Result<(), String> {
    serve_inner(input, output, runner, client_name, audit, identity, |_| {
        Ok(None)
    })
}

/// Serve with a registry reload before every tool call. `refresh` receives
/// the request ID and must return only a verified registry.
pub fn serve_live<R: BufRead, W: Write>(
    input: R,
    output: W,
    runner: &Runner,
    client_name: &str,
    audit: Option<&Audit>,
    identity: &str,
    mut refresh: impl FnMut(&str) -> Result<Registry, String>,
) -> Result<(), String> {
    serve_inner(input, output, runner, client_name, audit, identity, |id| {
        refresh(id).map(Some)
    })
}

fn serve_inner<R: BufRead, W: Write>(
    mut input: R,
    mut output: W,
    runner: &Runner,
    client_name: &str,
    audit: Option<&Audit>,
    identity: &str,
    mut refresh: impl FnMut(&str) -> Result<Option<Registry>, String>,
) -> Result<(), String> {
    let original_client = runner
        .registry
        .clients
        .get(client_name)
        .ok_or("client disappeared")?;
    let mut initialized = false;
    let mut initialize_seen = false;
    loop {
        let request_id = request_id();
        let mut line = Vec::new();
        input
            .by_ref()
            .take((MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| "failed to read MCP request")?;
        if line.is_empty() {
            return Ok(());
        }
        if line.len() > MAX_REQUEST_BYTES {
            protocol_failure(
                &mut output,
                audit,
                client_name,
                identity,
                &request_id,
                ProtocolFailure::Oversized,
            )?;
            return Ok(());
        }
        if !line.ends_with(b"\n") {
            protocol_failure(
                &mut output,
                audit,
                client_name,
                identity,
                &request_id,
                ProtocolFailure::Incomplete,
            )?;
            return Ok(());
        }
        let request: Value = match serde_json::from_slice(&line) {
            Ok(request) => request,
            Err(error) => {
                protocol_failure(
                    &mut output,
                    audit,
                    client_name,
                    identity,
                    &request_id,
                    ProtocolFailure::MalformedJson {
                        column: error.column(),
                    },
                )?;
                continue;
            }
        };
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let Some(id) = request.get("id") else {
            if method == "notifications/initialized" && initialize_seen {
                initialized = true;
            }
            continue;
        };
        if method == "initialize" {
            initialize_seen = true;
            initialized = false;
            respond(&mut output, &initialization(id))?;
            continue;
        }
        if !initialized {
            error(&mut output, id, -32000, "Server not initialized")?;
            continue;
        }
        match method {
            "ping" => respond(&mut output, &json!({"jsonrpc":"2.0","id":id,"result":{}}))?,
            "tools/list" => respond(
                &mut output,
                &json!({"jsonrpc":"2.0","id":id,"result":tool_catalog()}),
            )?,
            "tools/call" => {
                let refreshed = match refresh(&request_id).and_then(|registry| {
                    registry
                        .map(|registry| runner.with_registry(registry))
                        .transpose()
                }) {
                    Ok(refreshed) => refreshed,
                    Err(message) if signing::rejection_code(&message).is_some() => {
                        respond(
                            &mut output,
                            &json!({"jsonrpc":"2.0","id":id,"error":{
                                "code":-32006,
                                "message":crate::ui::error_text(&message),
                                "data":{"requestId":request_id,"errorCode":signing::rejection_code(&message)}
                            }}),
                        )?;
                        continue;
                    }
                    Err(_) => {
                        error(
                            &mut output,
                            id,
                            -32003,
                            "Could not refresh registry or secrets; check LARP and retry",
                        )?;
                        continue;
                    }
                };
                let active_runner = refreshed.as_ref().unwrap_or(runner);
                let Some(client) = active_runner.registry.clients.get(client_name) else {
                    error(&mut output, id, -32004, "Client registration was removed")?;
                    continue;
                };
                if client.process != original_client.process
                    || client.identity != original_client.identity
                {
                    error(
                        &mut output,
                        id,
                        -32004,
                        "Client registration changed; reconnect MCP",
                    )?;
                    continue;
                }
                let runner = active_runner;
                let params = request.get("params");
                let tool = params.and_then(|p| p.get("name")).and_then(Value::as_str);
                if !matches!(tool, Some("commands" | "command" | "exec")) {
                    error(&mut output, id, -32601, "Unknown tool")?;
                    continue;
                }
                let args = params.and_then(|p| p.get("arguments"));
                if tool == Some("commands") {
                    let project_filter = match args {
                        None => None,
                        Some(Value::Object(map)) if map.is_empty() => None,
                        Some(Value::Object(map)) if map.len() == 1 => {
                            match map
                                .get("project")
                                .and_then(Value::as_str)
                                .filter(|value| !value.is_empty())
                            {
                                Some(project) => Some(project),
                                None => {
                                    error(&mut output, id, -32602, "Invalid commands arguments")?;
                                    continue;
                                }
                            }
                        }
                        _ => {
                            error(&mut output, id, -32602, "Invalid commands arguments")?;
                            continue;
                        }
                    };
                    let projects: Vec<Value> = runner.registry.projects.iter().filter_map(|(project_name, project)| {
                        if project_filter.is_some_and(|filter| filter != project_name) { return None; }
                        let names: Vec<&str> = project.commands.keys().filter(|name| client.commands.contains(&(project_name.clone(), (*name).clone()))).map(String::as_str).collect();
                        let exec = client.exec.contains(project_name);
                        let secrets: Vec<&str> = project.secrets.keys().filter(|name| client.secrets.contains(&(project_name.clone(), (*name).clone()))).map(String::as_str).collect();
                        if names.is_empty() && !exec && secrets.is_empty() { return None; }
                        Some(json!({"project":project_name,"commands":names,"exec":exec,"secrets":secrets}))
                    }).collect();
                    let summary = if projects.is_empty() {
                        if project_filter.is_some() {
                            "No access to this project."
                        } else {
                            "No projects granted to this client."
                        }
                        .to_owned()
                    } else {
                        serde_json::to_string(&projects).unwrap_or_default()
                    };
                    if let Some(audit) = audit {
                        let mut event = Event::now(
                            client_name,
                            identity,
                            project_filter,
                            "commands",
                            "allowed",
                        );
                        event.request_id = Some(request_id.clone());
                        if audit.record(&event).is_err() {
                            error(
                                &mut output,
                                id,
                                -32002,
                                "Audit unavailable; catalog withheld",
                            )?;
                            continue;
                        }
                    }
                    respond(
                        &mut output,
                        &json!({"jsonrpc":"2.0","id":id,"result":{
                            "content":[{"type":"text","text":summary}],
                            "structuredContent":{"projects":projects,"requestId":request_id}
                        }}),
                    )?;
                    continue;
                }
                let project = args.and_then(|a| a.get("project")).and_then(Value::as_str);
                let name = args.and_then(|a| a.get("name")).and_then(Value::as_str);
                let env = match args.and_then(|a| a.get("env")) {
                    None => Some(None),
                    Some(Value::String(path)) if !path.is_empty() => Some(Some(path.as_str())),
                    _ => None,
                };
                let argv: Option<Vec<String>> = args
                    .and_then(|a| a.get("argv"))
                    .and_then(Value::as_array)
                    .and_then(|items| {
                        items
                            .iter()
                            .map(|item| item.as_str().map(str::to_owned))
                            .collect()
                    });
                let allowed_keys: &[&str] = if tool == Some("exec") {
                    &["project", "argv", "env"]
                } else {
                    &["project", "name", "env"]
                };
                let valid_keys = args
                    .and_then(Value::as_object)
                    .is_some_and(|map| map.keys().all(|key| allowed_keys.contains(&key.as_str())));
                if let (Some(project), Some(env)) = (project, env) {
                    if !valid_keys
                        || (tool == Some("command") && name.is_none())
                        || (tool == Some("exec") && argv.is_none())
                    {
                        error(&mut output, id, -32602, "Invalid command arguments")?;
                        continue;
                    }
                    let known_project = runner
                        .registry
                        .projects
                        .get_key_value(project)
                        .map(|(name, _)| name.as_str());
                    if let Some(audit) = audit {
                        let attempt = Event::now(
                            client_name,
                            identity,
                            known_project,
                            tool.unwrap(),
                            "attempt",
                        );
                        let mut attempt = attempt;
                        attempt.request_id = Some(request_id.clone());
                        attempt.command = name.filter(|_| tool == Some("command"));
                        if audit.record(&attempt).is_err() {
                            error(
                                &mut output,
                                id,
                                -32002,
                                "Audit unavailable; command was not started",
                            )?;
                            continue;
                        }
                    }
                    let action = if tool == Some("exec") {
                        let argv = argv.as_deref().unwrap_or_default();
                        let cwd = runner
                            .registry
                            .projects
                            .get(project)
                            .map(|item| item.cwd.as_str());
                        match runner.redactor() {
                            Ok(redactor) => Action::Exec(argv, &redactor, cwd).to_string(),
                            Err(_) => "exec (arguments hidden)".to_owned(),
                        }
                    } else {
                        Action::Command(name.unwrap_or_default()).to_string()
                    };
                    let shown_project = terminal_text(project);
                    let show = |activity| {
                        let (mark, line) =
                            activity_line(client_name, &shown_project, &action, activity);
                        eprintln!("{} {line}", mark.painted());
                    };
                    if audit.is_some() {
                        show(Activity::Started);
                    }
                    let started = Instant::now();
                    let result = if tool == Some("exec") {
                        runner.exec(client, project, argv.as_ref().unwrap(), env)
                    } else {
                        runner.run(client, project, name.unwrap(), env)
                    };
                    if let Some(audit) = audit {
                        let decision = if result.is_ok() {
                            "allowed"
                        } else if result
                            .as_ref()
                            .err()
                            .is_some_and(|message| message == limits::BUSY)
                        {
                            "busy"
                        } else {
                            "denied"
                        };
                        let mut event = Event::now(
                            client_name,
                            identity,
                            known_project,
                            tool.unwrap(),
                            decision,
                        );
                        event.request_id = Some(request_id.clone());
                        event.command = name.filter(|_| tool == Some("command"));
                        if let Err(message) = &result {
                            event.error_code = Some(run_error_code(message));
                            event.reason = Some(message);
                        }
                        event.duration_ms = started.elapsed().as_millis();
                        if let Ok(outcome) = &result {
                            event.exit_code = outcome.status;
                            event.timed_out = outcome.timed_out;
                            event.executable = Some(&outcome.executable);
                        }
                        if audit.record(&event).is_err() {
                            error(
                                &mut output,
                                id,
                                -32002,
                                "Audit unavailable; command result withheld",
                            )?;
                            continue;
                        }
                        let seconds = started.elapsed().as_secs_f64();
                        let activity = match &result {
                            Ok(outcome) if outcome.timed_out => Activity::TimedOut(seconds),
                            Ok(outcome) if outcome.status == Some(0) => Activity::Done(seconds),
                            Ok(outcome) => Activity::Exit(outcome.status, seconds),
                            Err(message) if message == limits::BUSY => Activity::Busy,
                            Err(message) => Activity::Rejected {
                                code: run_error_code(message),
                                message,
                                request_id: &request_id,
                            },
                        };
                        show(activity);
                    }
                    let response = match result {
                        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":{
                            "content":[{"type":"text","text":format!("exit status: {:?}\nstdout:\n{}\nstderr:\n{}",result.status,result.stdout,result.stderr)}],
                            "structuredContent":{"requestId":request_id,"exitCode":result.status,"stdout":result.stdout,"stderr":result.stderr,"truncated":result.truncated,"timedOut":result.timed_out},
                            "isError":result.timed_out || result.status != Some(0)
                        }}),
                        Err(message) => json!({"jsonrpc":"2.0","id":id,"result":{
                            "content":[{"type":"text","text":crate::ui::error_text(&message)}],
                            "structuredContent":{"requestId":request_id,"retryable":message == limits::BUSY,"errorCode":run_error_code(&message)},
                            "isError":true
                        }}),
                    };
                    respond(&mut output, &response)?;
                } else {
                    error(&mut output, id, -32602, "Invalid command arguments")?;
                }
            }
            _ => error(&mut output, id, -32601, "Method not found")?,
        }
    }
}

/// Widest command, project, or name shown on an activity line, in chars.
const ACTIVITY_WIDTH: usize = 120;

/// What an MCP call runs, as shown on the `larp start` activity lines.
enum Action<'a> {
    /// A registered command, shown by name only, never its saved argv.
    Command(&'a str),
    /// Caller-supplied argv, redacted like command output, with paths inside
    /// the project's cwd (when known) shown relative to it.
    Exec(&'a [String], &'a Redactor, Option<&'a str>),
}

impl std::fmt::Display for Action<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Command(name) => write!(f, "command {}", terminal_text(name)),
            Self::Exec(argv, redactor, cwd) => {
                // Redact the original text first, so shortening cannot split
                // or hide a secret match.
                let redacted: Vec<String> = argv
                    .iter()
                    .map(|arg| {
                        let mut arg = arg.clone();
                        redactor.redact(&mut arg);
                        arg
                    })
                    .collect();
                let join = |args: &[String]| {
                    let joined = args
                        .iter()
                        .map(|arg| shell_quote(arg))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let mut shown = joined.clone();
                    // A secret split across arguments is caught once joined.
                    redactor.redact(&mut shown);
                    (shown != joined, shown)
                };
                let (split_secret, mut shown) = join(&redacted);
                if let (Some(cwd), false) = (cwd, split_secret) {
                    let relative: Vec<String> = redacted
                        .iter()
                        .map(|arg| relative_paths(arg, cwd))
                        .collect();
                    shown = join(&relative).1;
                }
                write!(f, "exec {}", terminal_text(&shown))
            }
        }
    }
}

/// `arg` with each path under `cwd` shown relative to it: `cwd/` is dropped
/// where it starts the argument or follows `=`, `:`, `,`, a quote, or
/// whitespace, and a bare `cwd` (or `cwd/`) there becomes `.`. A longer
/// sibling name such as `cwd-old` is left alone.
fn relative_paths(arg: &str, cwd: &str) -> String {
    let cwd = cwd.trim_end_matches('/');
    if !cwd.starts_with('/') {
        return arg.to_owned();
    }
    let is_boundary = |c: char| c.is_whitespace() || matches!(c, '=' | ':' | ',' | '\'' | '"');
    let ends_segment = |text: &str| text.chars().next().is_none_or(is_boundary);
    let mut shown = String::with_capacity(arg.len());
    let mut rest = arg;
    let mut at_start = true;
    while let Some(c) = rest.chars().next() {
        if at_start {
            if let Some(after) = rest.strip_prefix(cwd) {
                if ends_segment(after) {
                    shown.push('.');
                    rest = after;
                    at_start = false;
                    continue;
                }
                if let Some(inside) = after.strip_prefix('/') {
                    if ends_segment(inside) {
                        shown.push('.');
                        rest = inside;
                        at_start = false;
                        continue;
                    }
                    if !inside.starts_with('/') {
                        rest = inside;
                        at_start = false;
                        continue;
                    }
                }
            }
        }
        shown.push(c);
        at_start = is_boundary(c);
        rest = &rest[c.len_utf8()..];
    }
    shown
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c.is_whitespace() || c == '\'' || c == '"')
    {
        return arg.to_owned();
    }
    format!("'{}'", arg.replace('\'', r"'\''"))
}

/// Caller text made safe for the admin's terminal: control and invisible
/// formatting characters become `�`, and long text is cut to
/// `ACTIVITY_WIDTH` chars ending in `…`.
fn terminal_text(text: &str) -> String {
    let mut shown: String = text
        .chars()
        .map(|c| if is_hidden(c) { '\u{FFFD}' } else { c })
        .collect();
    if let Some((cut, _)) = shown.char_indices().nth(ACTIVITY_WIDTH - 1) {
        if shown[cut..].chars().nth(1).is_some() {
            shown.truncate(cut);
            shown.push('…');
        }
    }
    shown
}

/// C0/C1 controls, line and paragraph separators, bidi controls, and
/// zero-width or other invisible formatting characters.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// One stage of an MCP call, as printed in the `larp start` terminal.
enum Activity<'a> {
    Started,
    Done(f64),
    TimedOut(f64),
    Exit(Option<i32>, f64),
    Busy,
    Rejected {
        code: &'a str,
        message: &'a str,
        request_id: &'a str,
    },
}

/// The mark and the rest of the line. `client` must already be a validated
/// registered name; `project` and `action` must already have passed through
/// `terminal_text`.
fn activity_line(client: &str, project: &str, action: &str, activity: Activity) -> (Mark, String) {
    let call = format!("{client} · {project} · {action}");
    match activity {
        Activity::Started => (Mark::Note, call),
        Activity::Done(seconds) => (Mark::Success, format!("{call} ({seconds:.1}s)")),
        Activity::TimedOut(seconds) => {
            (Mark::Failure, format!("{call} (timed out, {seconds:.1}s)"))
        }
        Activity::Exit(Some(code), seconds) => (
            Mark::Failure,
            format!("{call} (exit {code}, {seconds:.1}s)"),
        ),
        Activity::Exit(None, seconds) => (
            Mark::Failure,
            format!("{call} (killed by signal, {seconds:.1}s)"),
        ),
        Activity::Busy => (Mark::Warning, format!("{call} (busy)")),
        Activity::Rejected {
            code,
            message,
            request_id,
        } => (
            Mark::Failure,
            format!("{call} (rejected: {code} · {message} · request {request_id})"),
        ),
    }
}

fn run_error_code(message: &str) -> &'static str {
    if message.starts_with("command environment includes an unregistered secret:") {
        "COMMAND_SECRET_UNREGISTERED"
    } else if message == limits::BUSY {
        "BUSY"
    } else {
        "COMMAND_REJECTED"
    }
}

fn respond(output: &mut impl Write, response: &Value) -> Result<(), String> {
    serde_json::to_writer(&mut *output, response).map_err(|_| "failed to write MCP response")?;
    output
        .write_all(b"\n")
        .map_err(|_| "failed to write MCP response")?;
    output
        .flush()
        .map_err(|_| "failed to write MCP response".into())
}

fn error(output: &mut impl Write, id: &Value, code: i32, message: &str) -> Result<(), String> {
    respond(
        output,
        &json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":crate::ui::error_text(message)}}),
    )
}

#[cfg(test)]
mod activity_tests {
    use super::{activity_line, terminal_text, Action, Activity};
    use crate::redaction::Redactor;

    fn exec(argv: &[&str], secrets: &[&str]) -> String {
        exec_in(None, argv, secrets)
    }

    fn exec_in(cwd: Option<&str>, argv: &[&str], secrets: &[&str]) -> String {
        let argv: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        Action::Exec(&argv, &Redactor::new(secrets.iter().copied()), cwd).to_string()
    }

    const CWD: Option<&str> = Some("/proj");

    fn line(action: &str, activity: Activity) -> String {
        let (mark, rest) = activity_line("claude", "soundcast", action, activity);
        format!("{} {rest}", mark.glyph())
    }

    #[test]
    fn exec_shows_plain_argv() {
        assert_eq!(exec(&["bun", "run", "test"], &[]), "exec bun run test");
    }

    #[test]
    fn exec_quotes_spaces_empty_and_quote_arguments() {
        assert_eq!(
            exec(&["git", "commit", "-m", "fix it", ""], &[]),
            "exec git commit -m 'fix it' ''"
        );
        assert_eq!(exec(&["echo", "it's"], &[]), r"exec echo 'it'\''s'");
    }

    #[test]
    fn exec_redacts_secret_values_and_encodings() {
        let secret = "hunter2-very-secret";
        let shown = exec(
            &["curl", "-H", &format!("Authorization: Bearer {secret}")],
            &[secret],
        );
        assert_eq!(shown, "exec curl -H 'Authorization: Bearer REDACTED'");
        let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
        assert_eq!(exec(&["echo", &hex], &[secret]), "exec echo REDACTED");
        // A secret split across two arguments is still hidden once joined.
        assert_eq!(
            exec(&["echo", "open", "sesame"], &["open sesame"]),
            "exec echo REDACTED"
        );
    }

    #[test]
    fn exec_neutralizes_terminal_control() {
        let shown = exec(
            &[
                "echo",
                "\x1b[2J\x1b[31mred",
                "a\nb\rc\td",
                "\u{202E}evil\u{2066}",
                "\u{9b}x\u{2028}y",
            ],
            &[],
        );
        assert_eq!(
            shown,
            "exec echo \u{FFFD}[2J\u{FFFD}[31mred 'a\u{FFFD}b\u{FFFD}c\u{FFFD}d' \u{FFFD}evil\u{FFFD} '\u{FFFD}x\u{FFFD}y'"
        );
        assert!(!shown.chars().any(char::is_control));
    }

    #[test]
    fn exec_truncates_long_argv_on_a_char_boundary() {
        let long = "é".repeat(200);
        let shown = exec(&["echo", &long], &[]);
        let argv = shown.strip_prefix("exec ").unwrap();
        assert_eq!(argv.chars().count(), 120);
        assert!(argv.ends_with('…'));
        assert_eq!(argv, format!("echo {}…", "é".repeat(114)));
        let exact = "x".repeat(120);
        assert_eq!(terminal_text(&exact), exact);
        assert_eq!(
            terminal_text(&"x".repeat(121)),
            format!("{}…", "x".repeat(119))
        );
    }

    #[test]
    fn exec_shows_paths_relative_to_the_project() {
        assert_eq!(
            exec_in(CWD, &["bun", "/proj/src/main.ts"], &[]),
            "exec bun src/main.ts"
        );
        assert_eq!(
            exec_in(CWD, &["tool", "--config=/proj/x.json"], &[]),
            "exec tool --config=x.json"
        );
        assert_eq!(
            exec_in(CWD, &["sh", "-c", "cat /proj/a /proj/b,/proj/c"], &[]),
            "exec sh -c 'cat a b,c'"
        );
        assert_eq!(
            exec_in(CWD, &["ls", "/proj", "/proj/", "dir=/proj"], &[]),
            "exec ls . . dir=."
        );
        assert_eq!(
            exec_in(Some("/proj/"), &["cat", "/proj/a"], &[]),
            "exec cat a"
        );
    }

    #[test]
    fn exec_leaves_paths_outside_the_project_alone() {
        let outside = &[
            "cp",
            "/proj-old/x",
            "/other/proj/y",
            "a/proj/b",
            "/proj//etc",
        ];
        let unchanged = "exec cp /proj-old/x /other/proj/y a/proj/b /proj//etc";
        assert_eq!(exec_in(CWD, outside, &[]), unchanged);
        // Unknown project or no cwd: arguments are shown as given.
        assert_eq!(exec_in(None, outside, &[]), unchanged);
        assert_eq!(
            exec_in(None, &["bun", "/proj/src/main.ts"], &[]),
            "exec bun /proj/src/main.ts"
        );
        assert_eq!(
            exec_in(Some(""), &["bun", "/proj/src/main.ts"], &[]),
            "exec bun /proj/src/main.ts"
        );
    }

    #[test]
    fn exec_relative_paths_keep_redaction_and_quoting() {
        let secret = "hunter2-very-secret";
        assert_eq!(
            exec_in(CWD, &["cat", &format!("/proj/{secret}/a")], &[secret]),
            "exec cat REDACTED/a"
        );
        // A secret that spans the cwd prefix is still caught on the original.
        assert_eq!(
            exec_in(CWD, &["cat", "/proj/key"], &["proj/key"]),
            "exec cat /REDACTED"
        );
        // A secret split across arguments keeps the unshortened, redacted form.
        assert_eq!(
            exec_in(CWD, &["cat", "/proj/a", "open", "sesame"], &["open sesame"]),
            "exec cat /proj/a REDACTED"
        );
        // A cwd with quotes and spaces cannot break quoting.
        assert_eq!(
            exec_in(
                Some("/it's here"),
                &["cat", "/it's here/a b", "/it's here/c"],
                &[]
            ),
            "exec cat 'a b' c"
        );
    }

    #[test]
    fn exec_relative_paths_show_the_tail_of_long_paths() {
        let cwd = "/Volumes/Treadstone/Repos/Playground/soundcast/soundcast";
        let path =
            format!("{cwd}/playground/gold/v3-additions/2026-12-02-statement-final-notes.ts");
        assert_eq!(
            exec_in(None, &["bun", &path], &[]),
            "exec bun /Volumes/Treadstone/Repos/Playground/soundcast/soundcast/playground/gold/v3-additions/2026-12-02-statement-final-no…"
        );
        assert_eq!(
            exec_in(Some(cwd), &["bun", &path], &[]),
            "exec bun playground/gold/v3-additions/2026-12-02-statement-final-notes.ts"
        );
    }

    #[test]
    fn command_shows_only_the_name() {
        assert_eq!(Action::Command("deploy").to_string(), "command deploy");
        assert_eq!(
            Action::Command("de\x1bploy").to_string(),
            "command de\u{FFFD}ploy"
        );
        assert_eq!(terminal_text("sound\ncast"), "sound\u{FFFD}cast");
    }

    #[test]
    fn each_line_shape() {
        let exec = "exec bun run test";
        let command = "command deploy";
        assert_eq!(
            line(exec, Activity::Started),
            "→ claude · soundcast · exec bun run test"
        );
        assert_eq!(
            line(command, Activity::Started),
            "→ claude · soundcast · command deploy"
        );
        assert_eq!(
            line(exec, Activity::Done(1.2)),
            "✓ claude · soundcast · exec bun run test (1.2s)"
        );
        assert_eq!(
            line(command, Activity::Done(48.3)),
            "✓ claude · soundcast · command deploy (48.3s)"
        );
        assert_eq!(
            line(exec, Activity::Exit(Some(2), 1.2)),
            "✗ claude · soundcast · exec bun run test (exit 2, 1.2s)"
        );
        assert_eq!(
            line(exec, Activity::Exit(None, 0.4)),
            "✗ claude · soundcast · exec bun run test (killed by signal, 0.4s)"
        );
        assert_eq!(
            line(command, Activity::TimedOut(180.0)),
            "✗ claude · soundcast · command deploy (timed out, 180.0s)"
        );
        assert_eq!(
            line(exec, Activity::Busy),
            "! claude · soundcast · exec bun run test (busy)"
        );
        assert_eq!(
            line(
                exec,
                Activity::Rejected {
                    code: "COMMAND_REJECTED",
                    message: "client is not permitted to exec in this project",
                    request_id: "0123456789abcdef",
                }
            ),
            "✗ claude · soundcast · exec bun run test (rejected: COMMAND_REJECTED · client is not permitted to exec in this project · request 0123456789abcdef)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{serve, serve_inner};
    use crate::audit::Audit;
    use crate::runner::tests::{dummy, reference_file};
    use rand_core::{OsRng, RngCore};
    use serde_json::{json, Value};
    use std::fs::{self, DirBuilder};
    use std::io::Cursor;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn rejected_registry_denies_tool_calls_with_a_stable_code() {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"command","arguments":{"project":"demo","name":"inspect"}}}),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n";
        let runner = dummy();
        let mut output = Vec::new();
        serve_inner(
            Cursor::new(input),
            &mut output,
            &runner,
            "test",
            None,
            "path-only",
            |_| Err(crate::signing::INVALID.into()),
        )
        .unwrap();
        let response: Value = serde_json::from_slice(
            output
                .split(|byte| *byte == b'\n')
                .rfind(|line| !line.is_empty())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(response["id"], 2);
        assert_eq!(response["error"]["code"], -32006);
        assert_eq!(
            response["error"]["data"]["errorCode"],
            "REGISTRY_SIGNATURE_INVALID"
        );
        assert!(!String::from_utf8(output).unwrap().contains("exit status"));
    }

    #[test]
    fn returns_redacted_command_logs_over_mcp() {
        let path = reference_file("API_KEY=op://dummy/item/field\n");
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"test","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"command","arguments":{"project":"demo","name":"inspect","env":path}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &dummy(),
            "test",
            None,
            "path-only",
        )
        .unwrap();
        let text = String::from_utf8(output).unwrap();
        assert!(text.contains("API_KEY=REDACTED"));
        assert!(!text.contains("dummy-secret-value"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn never_exposes_direct_secret_tools() {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_secret","arguments":{}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &dummy(),
            "test",
            None,
            "path-only",
        )
        .unwrap();
        let responses: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let tools = &responses[1]["result"]["tools"];
        assert_eq!(tools.as_array().unwrap().len(), 4);
        assert_eq!(tools[0]["name"], "commands");
        assert_eq!(tools[1]["name"], "command");
        assert_eq!(tools[2]["name"], "exec");
        assert_eq!(responses[2]["error"]["code"], -32601);
    }

    #[test]
    fn commands_discloses_only_granted_names() {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"commands","arguments":{}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut runner = dummy();
        runner
            .registry
            .projects
            .get_mut("demo")
            .unwrap()
            .commands
            .insert(
                "private".into(),
                crate::registry::RegisteredCommand {
                    argv: vec!["/bin/true".into()],
                    cwd: "/private/tmp".into(),
                    env: Default::default(),
                    executable: "/bin/true".into(),
                },
            );
        runner
            .registry
            .projects
            .get_mut("demo")
            .unwrap()
            .secrets
            .insert("private_key".into(), "op://private/item/field".into());
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &runner,
            "test",
            None,
            "path-only",
        )
        .unwrap();
        let responses: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let project = &responses[1]["result"]["structuredContent"]["projects"][0];
        assert_eq!(
            responses[1]["result"]["structuredContent"]["requestId"]
                .as_str()
                .unwrap()
                .len(),
            16
        );
        assert_eq!(project["project"], "demo");
        assert_eq!(project["commands"], json!(["inspect"]));
        assert_eq!(project["secrets"], json!(["api_key"]));
        assert_eq!(project["exec"], false);
        assert!(!String::from_utf8(output).unwrap().contains("op://"));
    }

    #[test]
    fn commands_can_filter_project_and_show_secret_only_grants() {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"commands","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"commands","arguments":{"project":"secrets_only"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"commands","arguments":{"project":"hidden"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"commands","arguments":{"project":42}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut runner = dummy();
        let mut secret_project = crate::registry::Project::default();
        secret_project
            .secrets
            .insert("token".into(), "op://vault/item/field".into());
        runner
            .registry
            .projects
            .insert("secrets_only".into(), secret_project);
        runner
            .registry
            .projects
            .insert("hidden".into(), crate::registry::Project::default());
        runner
            .registry
            .clients
            .get_mut("test")
            .unwrap()
            .secrets
            .insert(("secrets_only".into(), "token".into()));
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &runner,
            "test",
            None,
            "path-only",
        )
        .unwrap();
        let responses: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        let all = responses[1]["result"]["structuredContent"]["projects"]
            .as_array()
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            responses[2]["result"]["structuredContent"]["projects"],
            json!([{"project":"secrets_only","commands":[],"exec":false,"secrets":["token"]}])
        );
        assert_eq!(
            responses[3]["result"]["structuredContent"]["projects"],
            json!([])
        );
        assert_eq!(
            responses[3]["result"]["content"][0]["text"],
            "No access to this project."
        );
        assert_eq!(responses[4]["error"]["code"], -32602);
    }

    #[test]
    fn commands_uses_current_grants_on_each_call() {
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"commands","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"commands","arguments":{}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let runner = dummy();
        let mut updated: crate::registry::Registry =
            serde_json::from_value(serde_json::to_value(&runner.registry).unwrap()).unwrap();
        updated.clients.get_mut("test").unwrap().commands.clear();
        updated.clients.get_mut("test").unwrap().secrets.clear();
        let initial: crate::registry::Registry =
            serde_json::from_value(serde_json::to_value(&updated).unwrap()).unwrap();
        let mut snapshots = [initial, {
            updated
                .clients
                .get_mut("test")
                .unwrap()
                .commands
                .insert(("demo".into(), "inspect".into()));
            updated
        }]
        .into_iter();
        let mut output = Vec::new();
        serve_inner(
            Cursor::new(input),
            &mut output,
            &runner,
            "test",
            None,
            "path-only",
            |_| Ok(snapshots.next()),
        )
        .unwrap();
        let responses: Vec<Value> = output
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(
            responses[1]["result"]["structuredContent"]["projects"],
            json!([])
        );
        assert_eq!(
            responses[2]["result"]["structuredContent"]["projects"][0]["commands"],
            json!(["inspect"])
        );
    }

    #[test]
    fn exec_returns_captured_logs_after_grants() {
        let path = reference_file("API_KEY=op://dummy/item/field\n");
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec","arguments":{"project":"demo","argv":["/usr/bin/env"],"env":path}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut runner = dummy();
        let mut denied = Vec::new();
        serve(
            Cursor::new(input.as_bytes()),
            &mut denied,
            &runner,
            "test",
            None,
            "path-only",
        )
        .unwrap();
        assert!(String::from_utf8(denied)
            .unwrap()
            .contains("not permitted to exec"));
        runner
            .registry
            .clients
            .get_mut("test")
            .unwrap()
            .exec
            .insert("demo".into());
        let mut allowed = Vec::new();
        serve(
            Cursor::new(input),
            &mut allowed,
            &runner,
            "test",
            None,
            "path-only",
        )
        .unwrap();
        let text = String::from_utf8(allowed).unwrap();
        assert!(text.contains("API_KEY=REDACTED"));
        assert!(!text.contains("dummy-secret-value"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn audit_records_decisions_without_arguments_or_secret_values() {
        let directory = std::env::temp_dir().join(format!(
            "larp-mcp-audit-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let audit = Audit::in_dir(directory.clone(), 10 * 1024);
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":"sensitive-request-id","method":"tools/call","params":{"name":"exec","arguments":{"project":"demo","argv":["/bin/echo","sensitive-argument"]}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"command","arguments":{"project":"demo","name":"inspect"}}}),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n") + "\n";
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &dummy(),
            "test",
            Some(&audit),
            "path-only",
        )
        .unwrap();
        let records = fs::read_to_string(directory.join("audit.jsonl")).unwrap();
        assert_eq!(records.lines().count(), 4);
        assert!(records.contains("\"decision\":\"denied\""));
        assert!(records.contains("\"decision\":\"allowed\""));
        assert!(records.contains("\"exitCode\":0"));
        assert!(records.lines().all(|line| {
            serde_json::from_str::<Value>(line).unwrap()["requestId"]
                .as_str()
                .is_some_and(|id| id.len() == 16 && id.chars().all(|ch| ch.is_ascii_hexdigit()))
        }));
        assert!(!records.contains("dummy-secret-value"));
        assert!(!records.contains("sensitive-argument"));
        assert!(!records.contains("sensitive-request-id"));
        assert!(!records.contains("op://"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_command_secret_is_identified_and_audited() {
        let directory = std::env::temp_dir().join(format!(
            "larp-missing-secret-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let audit = Audit::in_dir(directory.clone(), 10 * 1024);
        let mut runner = dummy();
        runner
            .registry
            .projects
            .get_mut("demo")
            .unwrap()
            .commands
            .get_mut("inspect")
            .unwrap()
            .env
            .insert("TURNSTILE_SECRET".into(), "TURNSTILE_SECRET".into());
        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"command","arguments":{"project":"demo","name":"inspect"}}}),
        ].iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n";
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &runner,
            "test",
            Some(&audit),
            "path-only",
        )
        .unwrap();
        let responses: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let result = &responses.last().unwrap()["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["retryable"], false);
        assert_eq!(
            result["structuredContent"]["errorCode"],
            "COMMAND_SECRET_UNREGISTERED"
        );
        let records = fs::read_to_string(directory.join("audit.jsonl")).unwrap();
        let event: Value = serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(event["command"], "inspect");
        assert_eq!(event["decision"], "denied");
        assert_eq!(event["errorCode"], "COMMAND_SECRET_UNREGISTERED");
        assert_eq!(event["requestId"], result["structuredContent"]["requestId"]);
        assert!(event["reason"]
            .as_str()
            .unwrap()
            .contains("TURNSTILE_SECRET"));
        assert!(event["executable"].is_null());
        assert!(!records.contains("dummy-secret-value"));
        assert!(!records.contains("op://"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn malformed_request_does_not_start_command() {
        let directory = std::env::temp_dir().join(format!(
            "larp-mcp-invalid-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let audit = Audit::in_dir(directory.clone(), 10 * 1024);
        let mut output = Vec::new();
        serve(
            Cursor::new(b"{invalid}\n"),
            &mut output,
            &dummy(),
            "test",
            Some(&audit),
            "path-only",
        )
        .unwrap();
        let response: Value = serde_json::from_slice(&output[..output.len() - 1]).unwrap();
        assert_eq!(response["error"]["code"], -32700);
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Invalid MCP JSON at column "));
        let request_id = response["error"]["data"]["requestId"].as_str().unwrap();
        assert_eq!(request_id.len(), 16);
        let record: Value = serde_json::from_str(
            fs::read_to_string(directory.join("audit.jsonl"))
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert_eq!(record["requestId"], request_id);
        assert_eq!(record["decision"], "malformed_json");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn oversized_request_is_reported_once() {
        let input = format!(
            "{}\n{{invalid}}\n",
            "x".repeat(super::MAX_REQUEST_BYTES + 1)
        );
        let mut output = Vec::new();
        serve(
            Cursor::new(input),
            &mut output,
            &dummy(),
            "test",
            None,
            "path-only",
        )
        .unwrap();
        assert_eq!(output.iter().filter(|byte| **byte == b'\n').count(), 1);
        let response: Value = serde_json::from_slice(&output[..output.len() - 1]).unwrap();
        assert_eq!(response["error"]["message"], "MCP request exceeded 64 KiB");
    }
}
