# Antigravity (agy) and Codex hook behaviour

Observed in December 2026 with agy 1.5.30 and Codex 0.177.4. Recorded payloads
(paths and ids scrubbed) are in `payloads/`. Nothing secret appears in them.

## Antigravity (agy)

Config: `.agents/hooks.json` at the project root (documented as folder-trust
gated; a headless `agy -p` run in an untrusted scratch directory loaded it), or
`~/.gemini/config/hooks.json` globally. Format: `{name: {Event: [{matcher, hooks:
[{type: "command", command, timeout}]}]}}`. `command` runs through `sh`.
Several named hook groups in one file all run.

- **Shell for `run_command`:** `bash -c '<CommandLine>'`, non-login, on a PTY
  (stdin and stdout are ttys, stderr merged into stdout, CRLF line endings), with
  agy itself as the parent. `BASH_ENV` is not set. `secret-redact-command`
  refuses TTYs, so it cannot wrap agy commands.
- **PreToolUse stdin** (`payloads/agy-pretooluse-run_command.json`): common fields
  plus `toolCall: {id, name: "run_command", args: {CommandLine, WaitMsBeforeAsync,
  toolSummary}}` and `stepIdx`.
- **Deny:** print `{"decision": "deny", "reason": "..."}` and exit 0. The model sees
  `tool call denied by pre-tool hook: <reason>`. A denied call runs no later
  hooks and fires no PostToolUse.
- **Allow:** print `{"decision": "allow"}`; `decision` is documented as required.
  Antigravity desktop 2.38.0 appeared to deny every command, with an empty reason,
  on a `{}` reply.
- **PostToolUse stdin** (`payloads/agy-posttooluse-run_command-exit3.json`): same,
  plus `result` (a string: `Command exited with code N.\n\nCommand output:\n...`)
  and `error` (empty for a command that merely exited non-zero).
- **PostToolUse fires for non-zero exits** (exit 1 and exit 3 observed).
- **`overwriteResult` works:** `{"overwriteResult": "..."}` replaced what the model
  quoted back, for exit 0 and exit 1 alike.
- **Fail open:** a hook whose binary is missing or not executable is skipped and
  the tool runs (observed with a PreToolUse guard whose path did not exist).
  Documented: non-zero exit, timeout and invalid JSON also fail open for user and
  workspace hooks. So the adapters here catch their own errors and exit 0 with an
  explicit deny or withheld-output answer.
- **Leftover raw copies:** with `overwriteResult`, the model and
  `transcript.jsonl` / `transcript_full.jsonl` carry the redacted text, but agy
  still keeps the raw output in `brain/<id>/.system_generated/steps/<n>/output.txt`
  and in its `conversations/<id>.db`. The hook cannot change those.

## Codex

- **Project-level hooks need trust.** A `.codex/hooks.json` in a scratch repo did
  not run in `codex exec`, even with `--dangerously-bypass-hook-trust` and a
  `projects."<dir>".trust_level="trusted"` override.
- **Per-invocation hooks work:** `codex exec -c 'hooks.PostToolUse=[{hooks=[{type="command",
  command="/path/secret-redact-codex-hook",timeout=15}]}]' --dangerously-bypass-hook-trust ...`
  ran the hook once for the call, with no change to any config file.
- **PostToolUse stdin** (`payloads/codex-posttooluse-bash-exit1.json`): `tool_name:
  "Bash"`, `tool_input.command`, and `tool_response` as a plain string holding the
  output. It carries no exit code. The hook fires for non-zero exits.
- **Replacing the result:** `{"decision": "block", "reason": "<text>"}` makes
  Codex substitute `reason` for the tool result (per the Codex hooks docs).
  Documented side effects: hook text over about 2,500 tokens is cut to a
  head-and-tail preview with the full text saved under a temp directory.
- **Fail open:** malformed output or a failed hook lets the call through.

## Not verified

The live Codex run of the adapter could not be completed (the account's usage limit
was hit), so the claim that `decision: block` hides the original output for a
real command rests on the docs and on recorded-payload tests.
