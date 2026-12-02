# Agent instructions

**Heavy commands**

To prevent resource contention with other agents, we provide a scheduling system called manners for heavy commands. Use it if and only if you expect the command to run for more than 30 seconds and use many CPU cores and/or memory. Examples: `bun run check`, `bun run test:release`, end-to-end tests, a full build, `git push`.

1. Run `manners ticket <command>` with the full command and all its arguments, from the folder where you will run it. Example: `manners ticket bun run check`. It can wait up to 100 seconds before replying — use at least a 120s timeout and do not stop it.
2. Follow the reply:
   - `go <id>`: run the command immediately from that same folder as `MANNERS_TICKET=<id> <command>` (if chaining `cd`, put `MANNERS_TICKET=<id>` directly before `<command>`, not before `cd`).
   - `wait <id> eta <n>s` (exit code 75 is normal): do other work for approximately `n` seconds, then run `manners ticket <id>` and repeat step 2.
   - `go` with no ID (or `manners` not installed): run the command as usual.

Use one ticket per command (do not chain multiple heavy commands under one ticket). If you decide not to run the command, run `manners remove <id>`. Manners does not run your command — you run it.
