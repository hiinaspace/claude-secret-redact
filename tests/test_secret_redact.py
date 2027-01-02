"""Regression tests for the secret-redact hook and command wrapper.

Run from anywhere:  python3 -I tests/test_secret_redact.py
Needs gitleaks, openssl and age-keygen (>= 1.3, for -pq) on PATH.

Every secret is generated fresh for the run and never written to the repo or
printed; assertion messages carry only rule ids and redacted text. Add a case
here whenever a leak gets past the hook.
"""

import base64
import json
import os
import random
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1] / "scripts"
HOOK = SKILL / "secret-redact-hook"
COMMAND = SKILL / "secret-redact-command"


def run(args, data=None, env=None):
    return subprocess.run(args, input=data, capture_output=True, env=env, timeout=30)


def der_b64(*genpkey_args, convert=None):
    der = run(["openssl", "genpkey", *genpkey_args, "-outform", "DER"]).stdout
    if convert:
        der = run(["openssl", *convert, "-inform", "DER", "-outform", "DER"], data=der).stdout
    assert der, "openssl produced no key"
    return base64.b64encode(der).decode()


EC = ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
PEM_KINDS = {  # genpkey arguments, then the label the PEM header carries
    "pkcs8": (EC, "PRIVATE KEY"),
    "ec-sec1": (EC, "EC PRIVATE KEY"),
    "rsa": (("-algorithm", "RSA"), "RSA PRIVATE KEY"),
    "ed25519": (("-algorithm", "ED25519"), "ED25519 PRIVATE KEY"),
    "openssh": (("-algorithm", "ED25519"), "OPENSSH PRIVATE KEY"),
    "dsa": (("-algorithm", "RSA"), "DSA PRIVATE KEY"),
    "encrypted": (("-algorithm", "RSA"), "ENCRYPTED PRIVATE KEY"),
}


def pem_b64(genpkey_args, label):
    """A fresh key under the given PEM label, base64-encoded a second time."""
    body = der_b64(*genpkey_args)
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return base64.b64encode(f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n".encode()).decode()


def make_secrets():
    rsa = der_b64("-algorithm", "RSA")
    pem = run(["openssl", "genpkey", "-algorithm", "RSA"]).stdout.decode()
    age_pq = next(
        line for line in run(["age-keygen", "-pq"]).stdout.decode().splitlines()
        if line.startswith("AGE-SECRET-KEY-PQ-")
    )
    return {
        # name: (text containing the secret, expected rule id)
        "pem-rsa": (pem, "private-key"),
        "age-pq": (age_pq, "age-secret-key-pq"),
        "der-rsa-pkcs1": (der_b64("-algorithm", "RSA", convert=["rsa", "-traditional"]),
                          "der-private-key-b64"),
        "der-rsa-pkcs8": (der_b64("-algorithm", "RSA",
                                  convert=["pkcs8", "-topk8", "-nocrypt"]), "der-private-key-b64"),
        "der-ec-sec1": (der_b64("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                                convert=["ec"]), "der-private-key-b64"),
        "der-ec-pkcs8": (der_b64("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                                 convert=["pkcs8", "-topk8", "-nocrypt"]), "der-private-key-b64"),
        "der-ed25519": (der_b64("-algorithm", "ED25519"), "der-private-key-b64"),
        # The 2026-12-28 leak: PEM keys base64-encoded again in a config diff, whole and cut short.
        **{f"pem-b64-{name}": (f"    key: {pem_b64(*args)}", "pem-private-key-b64") for name, args in PEM_KINDS.items()},
        "pem-b64-cut": (f"    key: {pem_b64(*PEM_KINDS['ec-sec1'])[:180]}", "pem-private-key-b64"),
        # The 2026-12-09 leak: KeePassXC keepassxc.ini [KeeShare] Own=, bare PKCS#8 in XML.
        "keeshare-ini": (
            'Own="<?xml version=\\"1.0\\"?><KeeShare><PrivateKey>'
            + der_b64("-algorithm", "RSA", convert=["pkcs8", "-topk8", "-nocrypt"])
            + "</PrivateKey></KeeShare>\\n\"",
            "der-private-key-b64",
        ),
    }


def public_samples():
    rsa_pub = base64.b64encode(run(
        ["openssl", "pkey", "-pubout", "-outform", "DER"],
        data=run(["openssl", "genpkey", "-algorithm", "RSA"]).stdout,
    ).stdout).decode()
    age_pub = next(
        line.split(": ", 1)[1] for line in run(["age-keygen", "-pq"]).stdout.decode().splitlines()
        if line.startswith("# public key: ")
    )
    return {
        "rsa-spki": rsa_pub,
        "age-public": age_pub,
        "ssh-fingerprint": "SHA256:" + base64.b64encode(os.urandom(32)).decode().rstrip("="),
        "prose": "a migration MIGHT be fine; MHz values and MII bus registers are not keys",
    }


def lookalike_samples():
    """Lines the generic rule flagged in real sessions, though nothing in them is secret.
    Seeded, so every run scans the same strings."""
    rng = random.Random(1)
    b64 = lambda: base64.b64encode(rng.randbytes(32)).decode().rstrip("=")
    hexes = lambda n: rng.randbytes(n // 2).hex()
    return {
        "git-signatures": "\\n".join(
            f'Good "git" signature for a@x with ED25519-SK key SHA256:{b64()}' for _ in range(8)),
        "git-signature-quoted": f'"Good git signature with ECDSA key SHA256:{b64()}"',
        "touch-prompt": f"Confirm user presence for key ED25519-SK SHA256:{b64()}",
        "signer-digests": "\n".join(
            f"Signer #1 public key {name} digest: {hexes(n)}"
            for name, n in (("SHA-256", 64), ("SHA-1", 40), ("MD5", 32))),
        "cache-key": f'"cache_key": "{hexes(64)}", "schema": 29',
        "unique-key": f"'unique_key': '{hexes(32)}'",
        "go-constant": "\tif r.Key.Type == sshsig." + "SKEd25519 {",
    }


def core(text):
    """A middle slice of the secret, away from the last 4 chars the tag shows.
    Assertions use it only in boolean form so a failure never prints it."""
    body = max(text.strip().splitlines(), key=len)
    return body[len(body) // 4: len(body) // 4 + 24]


def hook(response, env=None):
    result = run([HOOK], json.dumps({"tool_response": response}).encode(), env)
    return result.stdout.decode()


class HookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in ("gitleaks", "openssl", "age-keygen"):
            if not shutil.which(tool):
                raise unittest.SkipTest(f"{tool} not on PATH")
        cls.secrets = make_secrets()

    def test_secrets_are_redacted(self):
        for name, (text, rule) in self.secrets.items():
            with self.subTest(name):
                out = hook({"stdout": f"before\n{text}\nafter", "stderr": ""})
                self.assertTrue(out, f"{name}: hook released output unchanged")
                updated = json.loads(out)["hookSpecificOutput"]["updatedToolOutput"]
                stdout = updated["stdout"]
                self.assertTrue(f"<redacted:{rule}:" in stdout, f"{name}: no {rule} redaction")
                self.assertFalse(core(text) in stdout, f"{name}: secret text survived")
                self.assertTrue(stdout.startswith("before\n") and stdout.endswith("\nafter"), name)

    def test_nested_strings_are_redacted(self):
        text, rule = self.secrets["der-ed25519"]
        out = json.loads(hook({"content": [{"type": "text", "text": text}], "n": 3}))
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertTrue(f"<redacted:{rule}:" in updated["content"][0]["text"], "nested: not redacted")
        self.assertEqual(updated["n"], 3)

    def test_public_material_passes(self):
        for name, text in public_samples().items():
            with self.subTest(name):
                self.assertTrue(hook({"stdout": text, "stderr": ""}) == "", f"{name} was flagged")

    def test_lookalikes_pass(self):
        for name, text in lookalike_samples().items():
            with self.subTest(name):
                self.assertTrue(hook({"stdout": text, "stderr": ""}) == "", f"{name} was flagged")

    def test_a_token_beside_a_lookalike_is_still_redacted(self):
        token = base64.b64encode(os.urandom(32)).decode().rstrip("=")
        for name, text in lookalike_samples().items():
            with self.subTest(name):
                out = hook({"stdout": f'{text}\napi_token = "{token}"', "stderr": ""})
                self.assertTrue(out and token not in out, f"{name}: the token survived")
                same_line = hook({"stdout": f'{text.splitlines()[-1]} api_token="{token}"'})
                self.assertTrue(same_line and token not in same_line, f"{name}: same-line token survived")

    def test_fails_closed_when_gitleaks_breaks(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "gitleaks"
            broken.write_text("#!/bin/sh\nexit 2\n")
            broken.chmod(0o755)
            env = dict(os.environ, SECRET_REDACT_GITLEAKS=str(broken))
            out = json.loads(hook({"stdout": "anything"}, env))
        self.assertIn("withheld", out["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def test_withheld_output_keeps_the_tool_shape(self):
        """Claude Code uses the original output when the replacement doesn't fit the tool's shape."""
        big = "x" * 1_000_001
        shapes = {
            "Bash": {"stdout": big, "stderr": "s3cret", "interrupted": False, "isImage": False},
            "Read": {"type": "text", "file": {"filePath": "/a", "content": big, "numLines": 1}},
            "MCP": [{"type": "text", "text": big}, {"type": "text", "text": "s3cret"}],
            "string": big,
        }

        def shape(node):
            if isinstance(node, dict):
                return {key: shape(value) for key, value in node.items()}
            return [shape(value) for value in node] if isinstance(node, list) else type(node)

        for name, response in shapes.items():
            with self.subTest(name):
                out = json.loads(hook(response))["hookSpecificOutput"]["updatedToolOutput"]
                self.assertEqual(shape(out), shape(response))
                self.assertIn("withheld", json.dumps(out))
                self.assertFalse("s3cret" in json.dumps(out) or "xxxx" in json.dumps(out), name)
                if name == "Read":
                    self.assertEqual(out["type"], "text")

    def test_an_encoded_key_no_rule_can_place_is_withheld(self):
        """Gitleaks finds this only after decoding it, so there is no text to redact."""
        key = f"-----BEGIN PGP PRIVATE KEY BLOCK-----\n{self.secrets['der-rsa-pkcs8'][0]}"
        out = hook({"stdout": base64.b64encode(key.encode()).decode(), "stderr": ""})
        self.assertIn("withheld", json.loads(out)["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def test_oversize_output_is_withheld(self):
        out = json.loads(hook({"stdout": "x" * 1_000_001}))
        self.assertIn("1 MB", out["hookSpecificOutput"]["updatedToolOutput"]["stdout"])

    def test_command_wrapper_redacts(self):
        text, rule = self.secrets["keeshare-ini"]
        result = run([COMMAND, "--", "printf", "%s", text])
        stdout = result.stdout.decode()
        self.assertTrue(f"<redacted:{rule}:" in stdout, "wrapper: not redacted")
        self.assertFalse(core(text) in stdout, "wrapper: secret text survived")


if __name__ == "__main__":
    unittest.main(verbosity=1)
