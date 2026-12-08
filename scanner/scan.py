#!/usr/bin/env python3
"""AutoGitHubGuard — deterministic PR secret / ship-ready scanner.

Python 3, standard library only. No network, no API key, no LLM.
Report-only: this script reads files and reports findings. It never
modifies, fixes, or pushes anything.

Redaction guarantee: a finding reports file, line number, rule name and
a preview of at most the first 4 characters of the matched secret.
The full secret value is never printed, logged, or written to the JSON
summary.

Copyright (c) 2026 Daniel Ron Stevens. MIT licence — see LICENSE.
"""

import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------- rules
# Each rule: (name, compiled pattern, group index holding the secret).
RULES = [
    ("private-key-block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), 0),
    ("aws-access-key-id",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("github-token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), 0),
    ("github-fine-grained-pat",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), 0),
    ("sk-api-key",
     re.compile(r"\bsk-(?:ant-|proj-|live-)?[A-Za-z0-9_-]{20,}\b"), 0),
    ("slack-token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), 0),
    ("google-api-key",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
]

GENERIC_RE = re.compile(
    r"""(?i)\b(password|passwd|pwd|api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|token)\b"""
    r"""\s*[:=]\s*["']([^"'\s]{8,})["']"""
)

# Values that are obviously placeholders / indirection, not real secrets.
PLACEHOLDER_MARKERS = (
    "example", "placeholder", "changeme", "change-me", "change_me",
    "your-", "your_", "xxxx", "****", "<", ">", "environ", "getenv",
    "process.env", "${", "os.environ", "dummy", "redacted", "todo",
    "insert-", "insert_", "replace-me", "not-a-real", "notareal",
)

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".next", "vendor",
}

ENV_OK_NAMES = {".env.example", ".env.sample", ".env.template",
                ".env.dist", ".env.defaults"}


def is_env_file(name):
    if name in ENV_OK_NAMES:
        return False
    return name == ".env" or name.startswith(".env.")


def is_binary(data):
    return b"\x00" in data[:8192]


def load_allowlist(root, allowlist_path):
    """Return a list of substrings. A finding is suppressed when an entry
    appears in its relative path or in the matched line's content."""
    entries = []
    path = allowlist_path
    if not os.path.isabs(path):
        path = os.path.join(root, path)
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    entries.append(line)
    return entries


def suppressed(entry_list, rel_path, line_text):
    for entry in entry_list:
        if entry in rel_path or entry in line_text:
            return True
    return False


def redact(secret):
    """At most the first 4 characters, plus an ellipsis marker."""
    if not secret:
        return ""
    return secret[:4] + "…"


def scan_file(full_path, rel_path, allowlist, max_bytes):
    findings = []
    try:
        if os.path.getsize(full_path) > max_bytes:
            return findings
        with open(full_path, "rb") as fh:
            data = fh.read()
    except OSError:
        return findings
    if is_binary(data):
        return findings
    text = data.decode("utf-8", errors="replace")

    name = os.path.basename(full_path)
    if is_env_file(name):
        if not suppressed(allowlist, rel_path, ""):
            findings.append({
                "file": rel_path, "line": 1, "rule": "committed-env-file",
                "preview": name[:4] + "…",
                "message": ".env file committed to the repository; "
                           "secrets belong in the host's secret store, "
                           "not in git.",
            })

    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern, group in RULES:
            for match in pattern.finditer(line):
                secret = match.group(group)
                if suppressed(allowlist, rel_path, line):
                    continue
                findings.append({
                    "file": rel_path, "line": lineno, "rule": rule_name,
                    "preview": redact(secret),
                    "message": "Possible hard-coded secret (%s)." % rule_name,
                })
        for match in GENERIC_RE.finditer(line):
            value = match.group(2)
            lowered = value.lower()
            if any(marker in lowered for marker in PLACEHOLDER_MARKERS):
                continue
            if suppressed(allowlist, rel_path, line):
                continue
            findings.append({
                "file": rel_path, "line": lineno,
                "rule": "generic-credential-assignment",
                "preview": redact(value),
                "message": "Credential-like assignment with a literal "
                           "value; move it to an environment variable / "
                           "secret store.",
            })
    return findings


def scan_tree(root, allowlist, max_bytes):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            full = os.path.join(dirpath, filename)
            rel = os.path.relpath(full, root)
            findings.extend(scan_file(full, rel, allowlist, max_bytes))
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return findings


def render_markdown(findings, scanned_root):
    lines = ["## AutoGitHubGuard — PR Secret and Ship-Ready Scan", ""]
    if not findings:
        lines.append("✅ **Clean.** No findings in `%s`." % scanned_root)
    else:
        lines.append("❌ **%d finding(s).** A finding means a *possible* "
                     "secret — verify, and if it is real, ROTATE it. "
                     "Deleting it from a file does not remove it from "
                     "git history." % len(findings))
        lines.append("")
        lines.append("| File | Line | Rule | Preview |")
        lines.append("|---|---|---|---|")
        for f in findings:
            lines.append("| %s | %d | %s | %s |"
                         % (f["file"], f["line"], f["rule"], f["preview"]))
    lines.append("")
    lines.append("Previews are redacted to the first 4 characters. "
                 "Full secret values are never printed.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AutoGitHubGuard deterministic secret scanner "
                    "(report-only).")
    parser.add_argument("--path", default=".",
                        help="Directory or file to scan (default: .)")
    parser.add_argument("--fail-on-secrets", default="true",
                        choices=["true", "false"],
                        help="Exit non-zero when findings exist "
                             "(default: true)")
    parser.add_argument("--allowlist", default=".agg-allowlist",
                        help="Allowlist file, relative to the scan root "
                             "or absolute (default: .agg-allowlist)")
    parser.add_argument("--max-file-size-kb", type=int, default=1024,
                        help="Skip files larger than this (default: 1024)")
    parser.add_argument("--output-json", default="",
                        help="Write the machine-readable JSON summary "
                             "to this path")
    parser.add_argument("--output-summary", default="",
                        help="Write the Markdown report to this path")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.path)
    if os.path.isfile(root):
        scan_root = os.path.dirname(root)
        allowlist = load_allowlist(scan_root, args.allowlist)
        findings = scan_file(root, os.path.basename(root), allowlist,
                             args.max_file_size_kb * 1024)
    else:
        allowlist = load_allowlist(root, args.allowlist)
        findings = scan_tree(root, allowlist, args.max_file_size_kb * 1024)

    clean = len(findings) == 0
    summary = {
        "tool": "AutoGitHubGuard",
        "version": "2.0.0",
        "scanned_path": args.path,
        "findings_count": len(findings),
        "clean": clean,
        "findings": findings,
    }

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
            fh.write("\n")

    markdown = render_markdown(findings, args.path)
    if args.output_summary:
        with open(args.output_summary, "w", encoding="utf-8") as fh:
            fh.write(markdown)

    sys.stdout.write(markdown)
    print("findings-count: %d" % len(findings))
    print("clean: %s" % ("true" if clean else "false"))

    if findings and args.fail_on_secrets == "true":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
