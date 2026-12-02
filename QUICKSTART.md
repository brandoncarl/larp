# LARP quick start

Install LARP root-owned at `/usr/local/bin/larp`: download the release archive for your Mac, unpack it, and run `sh install.sh` in that folder (or `sh scripts/install.sh` after `sh scripts/build-release.sh` in a source checkout). It asks for your `sudo` password only to copy the binary. LARP refuses to run from a user-writable location such as Homebrew's prefix, because an agent running as you could replace it; see [Install](README.md#install). If a user-writable directory such as `/opt/homebrew/bin` comes before `/usr/local/bin` on your `PATH`, run LARP as `/usr/local/bin/larp`.

1. **Prepare 1Password.** Install and unlock the 1Password desktop app. In **Settings → Labs → MCP Server**, enable the local server; then open **Settings → Developer → Integrate with MCP clients**. Install the 1Password CLI too. Check that both `1password-mcp` and `op` are on your `PATH`, then run `larp auth`. LARP uses the MCP server for approval and `op read` to load vault references at startup. [1Password MCP setup](https://www.1password.dev/environments/mcp-server) · [1Password CLI](https://developer.1password.com/docs/cli/secrets-scripts)

2. **Create a vault and item.** In 1Password, make a vault for this project and put its API keys in an item named **Credentials**. Give each field the environment variable's name. Copy each field's `op://vault/item/field` reference; never copy its value into LARP.

3. **Make `.env.op` in the project directory.** It contains references only, for example:

   ```dotenv
   API_TOKEN=op://Project Dev/Credentials/API_TOKEN
   SERVICE_PASSWORD=op://Project Dev/Credentials/SERVICE_PASSWORD
   ```

4. **Register the project, client, secrets, and command.** From the project directory, run `larp admin`. The first run asks you to set an admin password, then for the name of a 1Password vault. LARP creates a Secure Note named **LARP registry signing key** there; approve the 1Password prompt. `larp start` reads that public key to check that only LARP changed its registry. At `larp>` enter:

   ```text
   project add demo --cwd .
   client add
   secret import demo .env.op
   command add demo check "pwd" --cwd .
   command env demo check .env.op
   permission add codex command demo check
   permission list codex
   exit
   ```

   `command add` prints the absolute executable path it pinned (for example `/bin/pwd`). At the `client add` prompts, enter `codex` and the absolute path to Codex's executable. For a relative reference-file path, confirm the absolute path LARP displays. `command env` lists the bindings it would add and asks you to type `yes`; it binds registered secrets to `check`, and its command grant permits use of those bindings without granting the client direct secret access.

   If you do not know the client's executable path, start LARP and connect the client once. The `larp start` terminal shows the path for an unregistered caller and a `client add` command to copy into the admin console. The MCP caller sees only an authorization error.

5. **Connect to secrets.** Run `larp start` in a terminal. Approve the 1Password CLI request and wait for **LARP ready**. LARP reads the registry signing key and your secrets; it will not serve a registry that was edited outside LARP. Restart it after changing the admin password. Keep this terminal open. LARP loads the registered values into memory; an unreadable reference stops startup and names the project and secret that need attention.

6. **Connect the MCP client.** Configure your client to launch `/usr/local/bin/larp mcp`. For Codex:

   ```toml
   [mcp_servers.larp]
   command = "/usr/local/bin/larp"
   args = ["mcp"]
   ```

   For Windsurf Cascade, put this entry in `~/.config/devin/mcp_config.json` (the file shown in Cascade's MCP settings):

   ```json
   {
     "mcpServers": {
       "larp": {
         "command": "/usr/local/bin/larp",
         "args": ["mcp"]
       }
     }
   }
   ```

   Keep any other entries already in `mcpServers`. Start `larp start` separately, then connect Cascade. If Cascade is not registered, the `larp start` terminal shows its executable path; add it as a client and grant it the project permissions it needs.

7. **Test without exposing values.** Ask the client to call `commands(project="demo")`, then `command(project="demo", name="check")`. LARP injects the command's saved bindings from memory and returns redacted output. The client does not need separate secret grants. Replace `pwd` with a useful project command once the connection works. Caller-supplied `env` remains available for clients with separate secret grants.

If LARP is stopped, the MCP connection stays open and tool calls return a retryable error. Start LARP and retry the call in the same chat. A bridge launched directly from a terminal has that terminal's caller identity; test client permissions through the registered MCP application.

An `exec` grant is separate and allows arbitrary commands in the project. Add it only if that client needs it: `permission add codex exec demo`.

Upgrading from LARP 0.1.8 or earlier? Move `~/.config/larp` to `~/.madscience/larp` by hand (LARP stops and tells you to if you forget). Then run `larp admin` once before `larp start`: it lists every client, command, secret reference, binding, and grant in your existing registry, asks you to confirm, creates the 1Password signing key item, and signs the registry. Then run `command update` for each saved command shown as `UNPINNED` in `command list` to pin its executable.
