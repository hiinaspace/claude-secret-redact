"""Tests for the Antigravity and Codex PostToolUse adapters and the agy guard shim.

Run from anywhere:  python3 -I tests/test_adapters.py
Needs gitleaks on PATH. The payloads in docs/payloads/ were recorded from real
agy 1.5.30 and Codex 0.177 runs; the canary is generated fresh for each run,
looks like a GitHub token to gitleaks, and is never real or printed.
"""

import json
import os
from pathlib import Path
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PAYLOADS = ROOT / "docs" / "payloads"
AGY_HOOK = SCRIPTS / "secret-redact-agy-hook"
CODEX_HOOK = SCRIPTS / "secret-redact-codex-hook"
SHIM = SCRIPTS / "agy-guard-shim"


def run(args, data, env=None):
    return subprocess.run([str(a) for a in args], input=data.encode(), capture_output=True,
                          env=env, timeout=60)


def canary():
    return "ghp_" + "".join(random.SystemRandom().choices(string.ascii_letters + string.digits, k=36))


def payload(name):
    return json.loads((PAYLOADS / name).read_text())


def broken_env(script):
    tmp = tempfile.TemporaryDirectory()
    path = Path(tmp.name) / "gitleaks"
    path.write_text(script)
    path.chmod(0o755)
    return tmp, dict(os.environ, SECRET_REDACT_GITLEAKS=str(path))


class AgyHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("gitleaks"):
            raise unittest.SkipTest("gitleaks not on PATH")

    def post(self, result, error="", env=None, base="agy-posttooluse-run_command-exit3.json"):
        event = payload(base)
        event["result"], event["error"] = result, error
        out = run([AGY_HOOK], json.dumps(event), env)
        self.assertEqual(out.returncode, 0)
        return json.loads(out.stdout)

    def test_clean_output_is_unchanged(self):
        recorded = payload("agy-posttooluse-run_command-exit3.json")["result"]
        self.assertEqual(self.post(recorded), {})

    def test_canary_is_replaced(self):
        secret = canary()
        out = self.post(f"Command exited with code 0.\n\nCommand output:\nGITHUB_TOKEN={secret}\r\n")
        self.assertIn("<redacted:github-pat:", out["overwriteResult"])
        self.assertNotIn(secret, json.dumps(out))
        self.assertTrue(out["overwriteResult"].startswith("Command exited with code 0."))

    def test_nonzero_exit_is_still_scanned(self):
        secret = canary()
        out = self.post(f"Command exited with code 1.\n\nCommand output:\ntoken {secret}\r\n")
        self.assertIn("<redacted:github-pat:", out["overwriteResult"])
        self.assertNotIn(secret, json.dumps(out))

    def test_secret_in_error_field_is_withheld(self):
        secret = canary()
        out = self.post("fine", error=f"boom {secret}")
        self.assertIn("withheld", out["overwriteResult"])
        self.assertNotIn(secret, json.dumps(out))

    def test_scanner_crash_withholds(self):
        tmp, env = broken_env("#!/bin/sh\nexit 2\n")
        with tmp:
            out = self.post("anything at all", env=env)
        self.assertIn("withheld", out["overwriteResult"])
        self.assertNotIn("anything at all", json.dumps(out))

    def test_missing_scanner_withholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "python3").symlink_to(sys.executable)
            env = dict(os.environ, PATH=tmp, HOME="/nonexistent", USER="nobody-nonexistent")
            env.pop("SECRET_REDACT_GITLEAKS", None)
            out = self.post("anything", env=env)
        self.assertIn("withheld", out["overwriteResult"])

    def test_garbage_stdin_withholds(self):
        out = run([AGY_HOOK], "not json")
        self.assertEqual(out.returncode, 0)
        self.assertIn("withheld", json.loads(out.stdout)["overwriteResult"])

    def test_oversize_withholds(self):
        out = self.post("x" * 1_000_001)
        self.assertIn("1 MB", out["overwriteResult"])


class CodexHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("gitleaks"):
            raise unittest.SkipTest("gitleaks not on PATH")

    def post(self, response, env=None):
        event = payload("codex-posttooluse-bash-exit1.json")
        event["tool_response"] = response
        out = run([CODEX_HOOK], json.dumps(event), env)
        self.assertEqual(out.returncode, 0)
        return out.stdout.decode()

    def test_clean_output_passes_with_no_response(self):
        recorded = payload("codex-posttooluse-bash-exit1.json")["tool_response"]
        self.assertEqual(self.post(recorded), "")

    def test_canary_is_replaced(self):
        secret = canary()
        raw = self.post(f"line one\nGITHUB_TOKEN={secret}\nline three\n")
        out = json.loads(raw)
        self.assertEqual(out["decision"], "block")
        self.assertIn("<redacted:github-pat:", out["reason"])
        self.assertIn("line one", out["reason"])
        self.assertIn("line three", out["reason"])
        self.assertNotIn(secret, raw)

    def test_nonzero_exit_payload_is_scanned(self):
        # The recorded Codex payload for a failing command carries no exit code, only text.
        secret = canary()
        self.assertEqual(payload("codex-posttooluse-bash-exit1.json")["tool_name"], "Bash")
        out = json.loads(self.post(f"failed: {secret}\n"))
        self.assertNotIn(secret, out["reason"])

    def test_structured_response_is_redacted(self):
        secret = canary()
        out = json.loads(self.post({"content": [{"type": "text", "text": secret}]}))
        self.assertNotIn(secret, out["reason"])
        self.assertIn("<redacted:", out["reason"])

    def test_scanner_crash_withholds(self):
        tmp, env = broken_env("#!/bin/sh\nexit 2\n")
        with tmp:
            out = json.loads(self.post("anything at all", env=env))
        self.assertEqual(out["decision"], "block")
        self.assertIn("withheld", out["reason"])
        self.assertNotIn("anything at all", out["reason"])

    def test_scanner_timeout_withholds(self):
        sys.path.insert(0, str(SCRIPTS))
        import redact
        tmp, env = broken_env("#!/bin/sh\nsleep 30\n")
        with tmp:
            original = subprocess.run
            def quick(*a, **k):
                k["timeout"] = 1
                return original(*a, **k)
            redact.subprocess.run = quick
            os.environ["SECRET_REDACT_GITLEAKS"] = env["SECRET_REDACT_GITLEAKS"]
            try:
                with self.assertRaises(redact.ScanError):
                    redact.replacements("anything")
            finally:
                redact.subprocess.run = original
                del os.environ["SECRET_REDACT_GITLEAKS"]


class GuardShimTests(unittest.TestCase):
    def shim(self, command, *guards, name="run_command"):
        event = payload("agy-pretooluse-run_command.json")
        event["toolCall"] = {"id": "c", "name": name, "args": {"CommandLine": command}}
        out = run([SHIM, *guards], json.dumps(event))
        self.assertEqual(out.returncode, 0)
        return json.loads(out.stdout)

    def test_exit_2_guard_denies_with_stderr_reason(self):
        out = self.shim("anything", "echo nope >&2; exit 2")
        self.assertEqual(out, {"decision": "deny", "reason": "nope"})

    def test_json_deny_guard_denies(self):
        guard = ("""echo '{"hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"no"}}'""")
        self.assertEqual(self.shim("x", guard), {"decision": "deny", "reason": "no"})

    def test_guard_receives_claude_shaped_payload(self):
        guard = """python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(2 if d["tool_name"]=="Bash" and d["tool_input"]["command"]=="marker" else 0)'"""
        self.assertEqual(self.shim("marker", guard)["decision"], "deny")
        self.assertEqual(self.shim("other", guard), {"decision": "allow"})

    def test_quiet_guards_allow(self):
        self.assertEqual(self.shim("ls", "true", "exit 1"), {"decision": "allow"})

    def test_other_tools_are_ignored(self):
        self.assertEqual(self.shim("x", "exit 2", name="read_file"), {"decision": "allow"})

    def test_guard_timeout_denies(self):
        sys.path.insert(0, str(SCRIPTS))
        out = subprocess.run([sys.executable, "-c",
            "import importlib.machinery as m, importlib.util as u, json, sys\n"
            f"l = m.SourceFileLoader('shim', {str(SHIM)!r}); s = u.spec_from_loader('shim', l); mod = u.module_from_spec(s); l.exec_module(mod)\n"
            "mod.GUARD_TIMEOUT = 1\n"
            "print(json.dumps(mod.guard_verdict('sleep 5', b'{}')))"], capture_output=True, timeout=20)
        self.assertEqual(json.loads(out.stdout)[0], "deny")

    def test_bad_payload_denies(self):
        out = run([SHIM, "true"], "not json")
        self.assertEqual(out.returncode, 0)
        self.assertEqual(json.loads(out.stdout)["decision"], "deny")


if __name__ == "__main__":
    unittest.main(verbosity=1)
