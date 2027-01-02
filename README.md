# claude-secret-redact

A [Claude Code](https://code.claude.com) plugin that keeps secrets printed by tools out of the
model's context and the session transcript.

A `PostToolUse` hook runs [gitleaks](https://github.com/gitleaks/gitleaks) over every tool result.
It replaces each finding with `<redacted:RULE:last4>` before Claude sees the output. Claude Code then
stores only the redacted form in `~/.claude/projects/…/*.jsonl`. So a secret that a tool prints
reaches neither the model provider nor the local transcript, nor any backups or sync of it.

```
$ cat key.txt
<redacted:age-secret-key-pq:H9ZY>
```

When anything is redacted, Claude is also told so it can mention it to you. Claude Code has no
built-in redaction of tool output. It only redacts uploads like `/feedback` and `/bug`.

## Install

Needs `python3` and `gitleaks` (tested with 8.30) on `PATH`.

```
/plugin marketplace add hiinaspace/claude-secret-redact
/plugin install secret-redact@hiina
```

To check it, have Claude run `age-keygen -pq` (age ≥ 1.3). The output should show
`<redacted:age-secret-key-pq:…>`. Any throwaway credential works too.

## What it catches

- **gitleaks' default rules.** About 220 providers and generic key formats. Base64-encoded values are
  decoded and scanned as well, using gitleaks' default decoding.
- **Age post-quantum identities** (`AGE-SECRET-KEY-PQ-1…`). gitleaks 8.30 misses these.
- **Base64 DER private keys without a `-----BEGIN` line.** This covers RSA PKCS#1 and PKCS#8, EC
  SEC1 and PKCS#8, and Ed25519. Apps sometimes store keys this way inside config files; the KeePassXC
  KeeShare key in `keepassxc.ini` is one example. gitleaks' private-key rule needs the PEM header.

Public material passes: age public keys and SSH `SHA256:` fingerprints are allowlisted, and
public-key SPKI blobs don't match the DER rule. Agents can still read `.sops.yaml` recipients and known_hosts output.
The catch-all `generic-api-key` rule also skips a few lookalikes: fingerprints in `key SHA256:…` lines,
APK signer digests, hex `cache_key`/`unique_key` values and Go `sshsig.` constants.

## Behavior and cost

- **Fails closed.** The output is replaced by a `withheld` notice when gitleaks can't run, when it
  returns something unexpected, or when the output is over 1 MB. The tool still ran. The notice
  replaces the text inside the tool's own output structure: Claude Code ignores a replacement that
  doesn't fit that structure and shows the original (fixed in 0.1.1; 0.1.0 leaked this way). For large
  output, write it to a file and grep the part you need.
- **About 35 ms per tool call** on a laptop. Roughly 12 ms is Python startup, 10 ms imports and 25 ms
  gitleaks compiling its rules. A 150 KB output takes about 170 ms, most of it scanning.

## Limits

These are Claude Code harness limits as of 2.1.334 (December 2026), each tested with headless runs.

- **Failing tool calls are not redacted.** When a Bash command exits nonzero, Claude Code sends
  the raw error text to the model and the transcript. A `PostToolUse` hook never sees it, and a
  `PostToolUseFailure` hook can only append to it
  ([anthropics/claude-code#97278](https://github.com/anthropics/claude-code/issues/97278)). This is
  the biggest gap, because a failing CLI that prints its token is a common leak. Mitigations:
  - When a command might print a secret, make it exit 0 (`cmd; true`).
  - Or run it through the wrapper below.
- **A hook that dies or times out fails open.** If the hook process is killed or exceeds its 10 s
  timeout, the original output goes through. `"onFailure": "block"` does not help here. It only adds
  a "hook blocking error" note; the original output still reaches the model and transcript.
- **Only tool output is covered.** Secrets in your own prompts, in tool *inputs* Claude writes, and
  in files a command writes are not scanned.
- **Telemetry.** The docs say `updatedToolOutput` changes only what Claude sees; OpenTelemetry export,
  if you enable it, keeps the original.
- **Detection is gitleaks'.** A secret format with no rule passes through. Please open an issue or
  PR with a test case when you find one.

## Command wrapper (for other agents)

`scripts/secret-redact-command` runs one command and applies the same scan to its output before
releasing it. Use it for harnesses without output-rewriting hooks, such as Codex, or for a command
expected to fail:

```sh
scripts/secret-redact-command -- some-diagnostic --verbose
scripts/secret-redact-command -- bash -c 'some-diagnostic | tail -n 30'
```

It merges stdout and stderr and holds the output until the command exits. It preserves the exit
status, or returns nonzero with a notice if the output can't be scanned.

## Tests

```sh
python3 -I tests/test_secret_redact.py
```

The tests generate throwaway keys with `openssl` and `age-keygen` at run time, and never print or
store them. They check that each rule redacts, including inside nested tool output. They check that
public material passes, that the hook fails closed on a broken gitleaks and on oversize output, and
that the wrapper works. Against the gitleaks defaults alone, every headerless-DER case fails.

## Related

- [anthropics/claude-code#115220](https://github.com/anthropics/claude-code/issues/115220): request
  for built-in reversible secret masking.
- [anthropics/claude-code#95680](https://github.com/anthropics/claude-code/issues/95680): secrets
  from tool calls spread to on-disk stores.
- [anthropics/claude-code#101163](https://github.com/anthropics/claude-code/issues/101163): parts of
  a tool-result row that a mod can't redact.
- [betterleaks](https://github.com/betterleaks/betterleaks) has more rules, but its v2 CLI and config
  are still changing. The `gitleaks.toml` and tests here should port to it once it's stable.

## License

WTFPL. See `LICENSE`.

## Antigravity and Codex adapters

`scripts/secret-redact-agy-hook` (agy `PostToolUse`, answers with `overwriteResult`) and
`scripts/secret-redact-codex-hook` (Codex `PostToolUse`, answers with a `block` decision that
carries the redacted text) reuse the same scanner and fail closed: a scanner error or timeout
produces a withheld notice. `scripts/agy-guard-shim GUARD...` lets agy run command guards written
for Claude Code's `PreToolUse` payload. See `docs/antigravity-codex-hooks.md` for the observed
behaviour and example `hooks.json` entries. Tests: `python3 -I tests/test_adapters.py`.

agy `hooks.json` example:

```json
{
  "secret-redact": {
    "PostToolUse": [{"matcher": "*", "hooks": [
      {"type": "command", "command": "/path/to/scripts/secret-redact-agy-hook", "timeout": 15}]}]
  }
}
```
