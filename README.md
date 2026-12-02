# LARP

LARP is a local Rust action runner for commands that need 1Password secrets. An administrator registers clients, projects, commands, and secret references. `larp start` obtains registered secret values from 1Password and keeps them in memory. MCP callers may execute only commands and secrets granted to their verified client.

For a short setup walkthrough, see [QUICKSTART.md](QUICKSTART.md).

Install the macOS binary with `brew install brandoncarl/tap/larp`. Homebrew installs a prebuilt archive for Apple Silicon or Intel; users do not need Rust or LLVM. See the [Homebrew release guide](packaging/homebrew/README.md) for publishing.

## Start

```sh
larp admin
```

The first admin session sets a password of at least 12 characters. At the `larp>` prompt, short commands and pasted `larp ...` commands both work:

```text
larp> client add codex /absolute/path/to/codex
larp> project add demo --cwd /path/to/project
larp> command add demo check "pwd" --cwd /path/to/project
larp> secret add demo API_TOKEN "op://Project Vault/Credentials/API_TOKEN"
larp> permission add codex command demo check
larp> permission add codex secret demo API_TOKEN
larp> exit
```

Start the server in another terminal and approve 1Password access:

```sh
larp start
```

Configure Codex to launch the bridge using the absolute path reported by `command -v larp`:

```toml
[mcp_servers.larp]
command = "/absolute/path/to/larp"
args = ["mcp"]
```

Windsurf Cascade uses a JSON `mcpServers` entry instead. See the [Cascade example in the quick start](QUICKSTART.md) and keep `larp start` running separately.

The server and bridge must run the same LARP version. Start the server from a shell whose `PATH` includes the tools your commands need; restart it after changing that `PATH`. Permission, command, project, and secret registration changes take effect on the next MCP call. LARP loads only new or changed secret references from 1Password and updates its in-memory set after every read succeeds. A failed read leaves the prior set intact and returns an error you can retry. Client registration changes take effect on the next connection; reconnect the MCP client after a client change. `start` does not ask for the LARP admin password. The bridge opens a fresh local connection for each request, so restarting `larp start` does not leave an existing MCP chat attached to a dead socket. A call made while the server is unavailable returns a retryable error. LARP never automatically retries a command whose outcome is unknown.

## Dashboard

Run `larp dash` to manage client access in your browser. Enter your existing admin password in the terminal (run `larp admin` first if you have not set one). LARP opens a private session on a random local loopback port.

Clients appear in columns; permissions appear in rows grouped by project. Check or uncheck a command, secret, or arbitrary-command (`exec`) permission to save it immediately. Filter by project, select a client name to edit its process path or remove it, or use **Add client** to register a new client with no access. Editing a path preserves grants and uses the same identity checks as the admin console. Reconnect the MCP client after registration changes.

Create projects, commands, and secret references through `larp admin`, then select **Refresh** in the dashboard. Command rows show their bound secret names, because granting a command also authorizes those bindings. The dashboard does not fetch secret values or display 1Password references.

Keep the dashboard terminal running. Ctrl+C closes it; 15 minutes without dashboard API activity locks the session. Run `larp dash` again to reopen it. The browser URL contains a temporary session credential; keep it private.

## Use a reference file

Create a file containing **only 1Password references**. `.env.op` is ignored by default because its vault, item, and field names may be sensitive. If you want to share a template, commit `.env.op.example`:

```dotenv
# /path/to/project/.env.op
API_TOKEN=op://Project Vault/Credentials/API_TOKEN
```

Register all its references in one step from the admin console:

```text
larp> secret import demo .env.op
```

For a relative path, LARP resolves it from the admin console's current directory and shows the absolute directory and file for confirmation before reading. Absolute paths also work. LARP validates the whole file before changing its registry. It skips identical registrations. For each name whose registered reference differs, choose **Yes** to overwrite it, **No** to keep it, or **Abort** to save nothing from the import. A non-interactive import with conflicts fails without changes. The import does not grant any client access; use `permission add <client> secret <project> <name>` for each secret the client may receive. **Existing grants by name continue to apply after an overwrite**, so review the new reference before choosing Yes. LARP loads added or replaced references on the next MCP call.

For caller-supplied `env`, the file is read for each MCP call. LARP matches each `op://` reference to a secret registered under that project, checks the calling client's secret grant, and injects the value already held in memory. It rejects the whole call if any reference is unregistered or ungranted. Changing the file needs no restart when all its references are already registered and loaded. Registering a new reference loads it on the next MCP call. To pick up a changed value at an unchanged reference, restart `larp start`.

An administrator can bind a reference file to an existing command with `command env <project> <name> <path>`. Every variable must have a registered secret of the same name and matching reference. LARP saves the variable-to-secret names and the source file paths. You can pass multiple files in one `command env` call. Running that command injects those secrets from the first-load cache without an `env` argument or separate client secret grants. The command grant therefore authorizes use of every secret bound to the command. `exec` does not receive these bindings. If a caller also passes `env`, it cannot override a saved command variable. Run `command env` again to replace the bindings or use `--clear` to remove them. Neither action changes the saved arguments or working directory.

The `env` parameter is an **absolute path** to a regular reference-only file. It is optional; without it, LARP injects only a command's saved bindings, if any. The file is limited to 1 MiB and 256 variables. Plaintext values, duplicate names, and reserved execution variables such as `PATH` are rejected. LARP does not save a caller-supplied file path or resolved values in its registry.

## Refresh a project

Register each source with `secret import`, then set the files each command needs. For example, in the admin console:

```text
secret import demo /path/to/common.env.op
secret import demo /path/to/deploy.env.op
command env demo plan /path/to/common.env.op
command env demo deploy /path/to/common.env.op /path/to/deploy.env.op
project refresh demo
```

After editing the files, run `project refresh demo` to add, update, or remove imported references and rebuild each command’s bindings from its saved sources. Manually registered secrets retain their references. Removing an imported secret also removes its direct grants and old bindings. Existing command grants apply to the refreshed bindings. Refresh saves the project as one change after all files validate. Files may be empty, and overlapping names must agree on their reference. Keep the source files at their registered paths.

Older imports and command bindings were saved without source paths. Re-run `secret import` for each source and `command env` for each command. Use `secret import <project> <file> --adopt-existing` only with a file whose matching pre-existing registrations you want refresh to manage.

## MCP tools

LARP exposes four tools:

| Tool | Parameters | What it does |
| --- | --- | --- |
| `register` | `name` | Requests registration of the OS-verified MCP caller. Requires confirmation and the admin password in the `larp start` terminal. Grants no permissions. |
| `commands` | Optional `project` | Lists this client's granted commands, `exec` access, and secret names across projects, or filters to one project. It returns no values or 1Password references. |
| `command` | `project`, `name`, optional `env` | Runs a registered command with its saved arguments, working directory, and administrator-bound secrets. |
| `exec` | `project`, `argv`, optional `env` | Runs caller-supplied argument array in the project's fixed working directory. Requires a separate `exec` grant. |

Call `commands` first if you do not know what this client can run. After an administrator binds the file with `command env demo check /path/to/project/.env.op`, run `check` without passing a file:

```json
{"project":"demo","name":"check"}
```

For caller-supplied `env` on a command or an ad hoc `exec`, grant the client each secret named by the file. An ad hoc command also needs an `exec` grant for the project:

```text
larp> permission add codex exec demo
```

```json
{"project":"demo","argv":["pwd"],"env":"/path/to/project/.env.op"}
```

An `exec` grant plus a secret grant permits arbitrary code to use that secret. Grant this combination only to clients trusted with that ability. LARP executes argument arrays directly; a shell runs only if explicitly named in `argv`.

## Instructions for Claude and other agents

Configure the agent to launch `/absolute/path/to/larp mcp` as a local stdio MCP server, using the absolute binary path reported by `command -v larp`. Keep `larp start` running separately in an interactive terminal. Give the agent these instructions:

> Use LARP for commands that need credentials. Call `commands` first to discover permitted projects, saved commands, exec access, and secret names. If LARP says this client is not registered, call `register` once with a proposed name such as `claude`, and tell me to approve it in the `larp start` terminal. Registration grants no permissions; ask me to grant the required access in `larp dash`, then call `commands` again. Prefer `command` for saved commands. Use `exec` only when the project has an exec grant, with executable and arguments as an array. If needed, pass an absolute reference-only `.env.op` path as `env`; never request or print secret values. Do not bypass denied access or repeat declined registration requests. If a command's outcome is unknown, ask me before retrying.

### Agent registration

An unregistered agent may call `register` with `{"name":"claude"}`. The name is a suggestion, not identity: LARP derives the executable from the bridge's OS-verified parent process, captures its signing identity where available, and asks `Register claude (signed)? [yes/no/details]:` in the `larp start` terminal. Type **details** to inspect the full executable path. Type **yes** within 60 seconds, then enter your LARP admin password. Run `larp admin` first if you have not set a password.

Approving creates a client with no command, secret, or exec grants. Open `larp dash` to grant access. Declining, timing out, an incorrect password, an unverifiable caller, or a changed identity prevents registration. LARP accepts only one approval prompt at a time and requires an interactive server terminal. Existing verified clients get their registered name back without another prompt or changes to their grants.

The registration connection cannot run commands or disclose registry resources. Registration does not load secrets. An empty registry is sufficient to start the server and receive the first registration request; create projects and resources with `larp admin` as usual. Restart the server and reconnect the agent after upgrading so both use the same tool catalog and binary.

## Admin commands

```text
client add [name process-path]       client update <name> [process-path]
client remove <name>                 client list
project add <name> [--cwd <path>]    project cwd <name> <path>
project rename <old> <new>
project refresh <name>
project remove <name>                project list
command add <project> <name> <command> [--cwd <path>]
command update <project> <name> <command> [--cwd <path>]
command env <project> <name> <file> [<file> ...] | --clear
command remove <project> <name>      command list <project>
secret add <project> <name> <op://reference>
secret import <project> <file> [--adopt-existing]
secret remove <project> <name>       secret list <project>
permission add <client> command|secret <project> <name>
permission remove <client> command|secret <project> <name>
permission add <client> exec <project>
permission remove <client> exec <project>
permission list <client>
password change                     help      exit
```

`larp` and `larp help` show the launcher commands. In the console, `help` shows management commands. Up and Down browse history; Option+Left and Option+Right move by word. `larp help mcp`, `larp client --help`, and `larp client add --help` work without admin authentication; `client add --help` works in the console. Standalone management commands ask for the admin password each time; the console asks once and locks after 15 minutes of inactivity. `password change` asks for the current password. Passwords are read without terminal echo and are not accepted as arguments or environment variables.

Client paths support `*` within one path component. For example, `client update codex "/Users/B/.codex/packages/app-server-daemon/releases/*/bin/codex"` accepts any single release folder. Quote patterns in shell commands to prevent shell expansion. A pattern must match at least one existing file, and new registrations require all matches to have the same signing identity. Use canonical paths for patterns; symlink paths that resolve outside the pattern are rejected. Only `*` is special; it does not cross `/`. If multiple clients match a running executable, authorization is denied. `client update` preserves all grants. When the new path includes an executable matched by the existing signed registration, it retains that signing identity and avoids re-verifying every installed release. Otherwise it captures the identity from the matching files. Running signed clients are still verified on each connection. Omit the path to be prompted.

`command update` replaces a saved command without removing its client grants or environment bindings. Use it to replace older commands whose executable was saved as an absolute path.
`command add` and `command update` resolve the executable from the admin terminal's `PATH`, then the command directory's `node_modules/.bin`, and pin that absolute path in the registry. LARP prints the pinned path. It keeps the path as found rather than resolving symlinks, so a Homebrew link such as `/opt/homebrew/bin/terraform` keeps working after upgrades. Runs use the pinned path without searching. If it is missing or no longer executable, the call is rejected; run `command update` to pin it again. Commands saved by older versions show `UNPINNED` in `command list` and are resolved at each run, `PATH` first; re-run `command update` to pin them.
For `command add` and `command update`, `--cwd` may be relative to the directory where you launched the admin console. LARP shows the resolved directory for confirmation, then saves it. Without `--cwd`, a new command uses the console's current directory; an update keeps the saved directory. `command env` accepts an absolute reference-file path or confirms a relative path before reading it. Pass all source files in the same invocation to replace a command’s bindings.
`command list <project>` shows each command's bound environment variable names without exposing values, and its pinned executable or `UNPINNED`.

## Security and storage

LARP stores its configuration in `~/.madscience/larp/`: the registry in `registry.json`, a salted Argon2id admin password verifier in `admin.phc`, and the audit log. LARP creates `~/.madscience` as `0700` if it is missing and leaves an existing directory's mode alone, refusing it only if another user owns it or it is group- or world-writable. The `larp` directory is `0700`; files are `0600`. The registry holds references and grants, not resolved values. Existing registry files with legacy environment bindings still load; those bindings are ignored and removed on the next save. Files in `~/.config/larp` (LARP 0.1.8 and earlier) and in the older `~/Library/Application Support/LARP` migrate automatically on first use. Migration never overwrites a different file at the destination; it stops with an error instead, and refuses symlinked or non-private directories and files.

MCP captures stdout and stderr and returns them after the command ends, with exit code, timeout, and truncation status. Each stream is limited to 64 KiB; commands time out after 180 seconds by default. Set the per-command limit with `larp start --timeout 600` (seconds, positive whole number). Direct `exec` calls to the `op` executable are rejected; scripts and shell commands can still invoke it. LARP replaces loaded secret values and common Base64, hex, URL, and JSON encodings in returned logs with `REDACTED`. Partial values, hashes, and custom transformations can still leak. Commands run as your macOS user and are not sandboxed. Each command runs in its own process group. When the command exits, times out, or fails, LARP kills that whole group, so a process the command started in the background does not keep running with its secrets. A descendant that calls `setsid` (or otherwise leaves the group, as daemons do) is not reached and keeps running. LARP snapshots the `PATH` of `larp start` and passes it to child processes, followed by the project's `node_modules/.bin`. MCP callers cannot override it. The launched executable's directory comes first so its scripts can find it. A file in `node_modules/.bin` can never shadow a tool on `PATH`, either when LARP resolves an `exec` or unpinned command or when a child looks up a nested tool.

The private socket is `/private/tmp/larp-<user ID>/mcp.sock`. LARP checks its peer user and PID and resolves the bridge's parent from macOS. Signed client registrations use a captured code-signing requirement; unsigned and older registrations are explicitly **path-only**. Use `client update` on an older signed client to capture its signature. MCP `clientInfo` is not used as identity.

The `larp start` terminal shows short, readable client and command activity. It does not print process paths, PIDs, command arguments, environment values, or secret references. The private rotating audit file remains JSON Lines for structured review and records decisions without command output or secret values.

Audit records go to private `~/.madscience/larp/audit.jsonl`, rotate at 10 MiB, and retain five files. They include a LARP-generated `requestId`, client, project, tool, permission decision, registered command name, rejection error code and reason, duration, exit status, timeout, and resolved executable. Rejected commands also print their reason and request ID in the server terminal. Missing command secrets identify the environment variable and registered secret name, never a value or reference. Restore the missing secret with `secret add <project> <name> <op://reference>` to repair existing bindings without recreating commands or grants. The same `requestId` appears in tool results and malformed or oversized request errors, so those calls can be matched to their audit records. LARP does not log the client-supplied JSON-RPC ID, arguments, file contents, references, environment values, or command output. Defaults are 32 concurrent commands and 128 MCP connections; `LARP_MAX_COMMANDS` and `LARP_MAX_CONNECTIONS` configure them on the server process.

### The 1Password CLI must be genuine

LARP reads secrets with the 1Password CLI, `op`. Because a program earlier on `PATH` (for example in the user-writable `/opt/homebrew/bin`) would otherwise see every secret, LARP runs only the genuine CLI:

- It finds `op` once, on the `PATH` of the LARP process, takes the first match, and follows symlinks to the real file.
- Before every use it checks that file's code signature against the requirement `identifier "com.1password.op"` signed with a Developer ID Application certificate for AgileBits Inc. (team `2BUA8C4S2C`).
- It starts that exact path suspended, checks the signature of the code macOS actually loaded, and only then lets it run. A file swapped after the first check is stopped before it executes.

If `op` is missing, unsigned, altered, or signed by anyone else, LARP refuses and names the path it found. It does not search further along `PATH`, and no setting or environment variable turns the check off. Remove or fix the reported file, or put the 1Password CLI earlier on `PATH`, then restart. LARP keeps your environment for `op` (so `OP_*` settings still apply) but gives it only `/dev/null` for input and errors.

`larp auth` checks 1Password approval without printing secret values.

`secret remove <project> <name>` also removes every command environment binding to that secret in the same project and its client secret grants. It reports affected commands and preserves their other bindings, arguments, working directories, and command grants.
