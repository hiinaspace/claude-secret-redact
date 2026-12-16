"""Shared Gitleaks scanner for the command wrapper and Claude Code hook."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess

CONFIG = Path(__file__).resolve().with_name("gitleaks.toml")
MAX_BYTES = 1_000_000
LEAK_EXIT = 7


class ScanError(Exception):
    """Output cannot safely be released."""


def find_gitleaks():
    for path in (
        os.environ.get("SECRET_REDACT_GITLEAKS"),
        shutil.which("gitleaks"),
        Path.home() / ".nix-profile/bin/gitleaks",
        Path("/etc/profiles/per-user") / os.environ.get("USER", "") / "bin/gitleaks",
    ):
        if path and os.access(path, os.X_OK):
            return Path(path).resolve()
    raise ScanError("Gitleaks was not found")


def replacements(text):
    data = text.encode()
    if len(data) > MAX_BYTES:
        raise ScanError("output exceeds the 1 MB scan limit")
    if not data:
        return {}

    command = [
        find_gitleaks(),
        "stdin",
        "--config", CONFIG,
        "--no-banner",
        "--log-level", "error",
        "--ignore-gitleaks-allow",
        "--exit-code", str(LEAK_EXIT),
        "--report-format", "json",
        "--report-path", "-",
    ]
    try:
        report = subprocess.run(command, cwd=CONFIG.parent, input=data, capture_output=True, timeout=8)
        if report.returncode not in (0, LEAK_EXIT):
            raise ScanError("Gitleaks failed")
        findings = json.loads(report.stdout)
        if not isinstance(findings, list) or bool(findings) != (report.returncode == LEAK_EXIT):
            raise ScanError("invalid Gitleaks report")
        substitutions = {}
        for finding in findings:
            secret = finding["Secret"]
            rule = finding["RuleID"]
            if not secret or secret not in text or not re.fullmatch(r"[a-zA-Z0-9_-]+", rule):
                raise ScanError("could not locate a Gitleaks finding")
            substitutions[secret] = f"<redacted:{rule}:{secret[-4:]}>"
        return substitutions
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        raise ScanError("could not complete the Gitleaks scan") from None


def redact(text, substitutions):
    if not substitutions:
        return text
    pattern = re.compile("|".join(map(re.escape, sorted(substitutions, key=len, reverse=True))))
    return pattern.sub(lambda match: substitutions[match[0]], text)


def strings(node):
    """Every string inside a JSON-like value."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from strings(value)


def replace(node, substitutions):
    """Copy of a JSON-like value with every string redacted."""
    if isinstance(node, str):
        return redact(node, substitutions)
    if isinstance(node, dict):
        return {key: replace(value, substitutions) for key, value in node.items()}
    if isinstance(node, list):
        return [replace(value, substitutions) for value in node]
    return node
