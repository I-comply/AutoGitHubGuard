#!/usr/bin/env python3
"""Unit tests for the AutoGitHubGuard scanner.

All "secrets" below are FAKE, assembled at runtime by concatenation so
that no complete secret literal ever sits in this source file (which
also keeps the repository's own scan clean). Several mirror the
well-known documentation examples published by the vendors themselves.

Run:  python3 -m unittest discover -s tests -v
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "..", "scanner", "scan.py")

# Fake secrets, assembled at runtime.
FAKE_PRIVATE_KEY = "-----BEGIN RSA " + "PRIVATE KEY-----"
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"          # AWS documentation example
FAKE_AWS_ASIA = "ASIA" + "IOSFODNN7EXAMPLE"
FAKE_GHP = "ghp_" + "A1b2C3d4E5f6" * 3          # 36 chars after prefix
FAKE_GHO = "gho_" + "Z9y8X7w6V5u4" * 3
FAKE_PAT = "github_pat_" + "11ABCDEFG0" + "aBcDeFgHiJkL" * 3
FAKE_SK = "sk-" + "ant-" + "api03-" + "x" * 30
FAKE_SK_PROJ = "sk-" + "proj-" + "Y" * 30
FAKE_SLACK = "xox" + "b-" + "123456789012" + "-" + "abcdefghijklmnopqrstuvwx"
FAKE_GOOGLE = "AIza" + "SyD" + "x" * 32
FAKE_GENERIC_VALUE = "hunter2" + "-notreal-98765"

ALL_FAKES = [
    FAKE_PRIVATE_KEY, FAKE_AWS, FAKE_AWS_ASIA, FAKE_GHP, FAKE_GHO,
    FAKE_PAT, FAKE_SK, FAKE_SK_PROJ, FAKE_SLACK, FAKE_GOOGLE,
    FAKE_GENERIC_VALUE,
]


def run_scanner(path, extra=()):
    cmd = [sys.executable, SCAN, "--path", path,
           "--output-json", os.path.join(path, "..", "out.json")] + list(extra)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    out_json = os.path.join(path, "..", "out.json")
    data = None
    if os.path.isfile(out_json):
        with open(out_json, encoding="utf-8") as fh:
            data = json.load(fh)
    return proc, data


class ScanTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "tree")
        os.makedirs(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, content):
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(full, mode) as fh:
            fh.write(content)
        return full

    def rules_for(self, rel, content):
        self.write(rel, content)
        proc, data = run_scanner(self.root)
        return proc, {f["rule"] for f in data["findings"]}, data


class TestRulesFire(ScanTestCase):
    def test_private_key(self):
        _, rules, _ = self.rules_for("key.pem", FAKE_PRIVATE_KEY + "\nMIIfake\n")
        self.assertIn("private-key-block", rules)

    def test_aws_akia(self):
        _, rules, _ = self.rules_for("a.txt", "key = " + FAKE_AWS + "\n")
        self.assertIn("aws-access-key-id", rules)

    def test_aws_asia(self):
        _, rules, _ = self.rules_for("a.txt", "key = " + FAKE_AWS_ASIA + "\n")
        self.assertIn("aws-access-key-id", rules)

    def test_github_ghp(self):
        _, rules, _ = self.rules_for("a.txt", "t = " + FAKE_GHP + "\n")
        self.assertIn("github-token", rules)

    def test_github_gho(self):
        _, rules, _ = self.rules_for("a.txt", "t = " + FAKE_GHO + "\n")
        self.assertIn("github-token", rules)

    def test_github_pat(self):
        _, rules, _ = self.rules_for("a.txt", "t = " + FAKE_PAT + "\n")
        self.assertIn("github-fine-grained-pat", rules)

    def test_sk_key(self):
        _, rules, _ = self.rules_for("a.txt", "k = " + FAKE_SK + "\n")
        self.assertIn("sk-api-key", rules)

    def test_sk_proj_key(self):
        _, rules, _ = self.rules_for("a.txt", "k = " + FAKE_SK_PROJ + "\n")
        self.assertIn("sk-api-key", rules)

    def test_slack_token(self):
        _, rules, _ = self.rules_for("a.txt", "t = " + FAKE_SLACK + "\n")
        self.assertIn("slack-token", rules)

    def test_google_api_key(self):
        _, rules, _ = self.rules_for("a.txt", "k = " + FAKE_GOOGLE + "\n")
        self.assertIn("google-api-key", rules)

    def test_generic_assignment(self):
        _, rules, _ = self.rules_for(
            "cfg.py", 'password = "' + FAKE_GENERIC_VALUE + '"\n')
        self.assertIn("generic-credential-assignment", rules)

    def test_env_file_flagged(self):
        _, rules, data = self.rules_for(".env", "SOME_FLAG=1\n")
        self.assertIn("committed-env-file", rules)

    def test_env_example_not_flagged(self):
        self.write(".env.example", "PASSWORD=changeme\n")
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)


class TestCleanAndPlaceholders(ScanTestCase):
    def test_clean_tree_passes(self):
        self.write("app.py", "import os\nKEY = os.environ['API_KEY']\n")
        self.write("README.md", "# hello\nNothing secret here.\n")
        proc, data = run_scanner(self.root)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["findings_count"], 0)
        self.assertTrue(data["clean"])

    def test_placeholder_assignment_not_flagged(self):
        self.write("cfg.py", 'api_key = "your-api-key-here-example"\n')
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)

    def test_binary_file_skipped(self):
        self.write("blob.bin", b"\x00\x01" + FAKE_AWS.encode() + b"\x00")
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)

    def test_node_modules_and_git_skipped(self):
        self.write("node_modules/pkg/x.js", "t='" + FAKE_GHP + "'\n")
        self.write(".git/config", "t='" + FAKE_GHP + "'\n")
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)


class TestAllowlist(ScanTestCase):
    def test_allowlist_suppresses_by_path(self):
        self.write("fixtures/known.txt", "t = " + FAKE_GHP + "\n")
        self.write(".agg-allowlist", "fixtures/known.txt\n")
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)

    def test_allowlist_suppresses_by_content(self):
        self.write("a.txt", "t = " + FAKE_GHP + "  # agg-allow: demo\n")
        self.write(".agg-allowlist", "agg-allow: demo\n")
        proc, data = run_scanner(self.root)
        self.assertEqual(data["findings_count"], 0)


class TestRedaction(ScanTestCase):
    def test_full_secrets_never_in_output(self):
        body = "\n".join([
            FAKE_PRIVATE_KEY,
            "aws = " + FAKE_AWS,
            "tok = " + FAKE_GHP,
            "tok2 = " + FAKE_PAT,
            "k = " + FAKE_SK,
            "s = " + FAKE_SLACK,
            "g = " + FAKE_GOOGLE,
            'password = "' + FAKE_GENERIC_VALUE + '"',
        ])
        self.write("leaks.txt", body + "\n")
        proc, data = run_scanner(self.root)
        combined = proc.stdout + proc.stderr + json.dumps(data)
        for fake in ALL_FAKES:
            self.assertNotIn(fake, combined,
                             "full secret leaked into output: " + fake[:4])
        for finding in data["findings"]:
            self.assertLessEqual(len(finding["preview"].rstrip("…")), 4)


class TestExitCodes(ScanTestCase):
    def test_findings_fail_by_default(self):
        self.write("a.txt", "t = " + FAKE_GHP + "\n")
        proc, _ = run_scanner(self.root)
        self.assertEqual(proc.returncode, 1)

    def test_findings_pass_when_fail_on_secrets_false(self):
        self.write("a.txt", "t = " + FAKE_GHP + "\n")
        proc, data = run_scanner(self.root,
                                 extra=["--fail-on-secrets", "false"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(data["findings_count"], 1)
        self.assertFalse(data["clean"])

    def test_clean_exit_zero(self):
        self.write("a.txt", "perfectly fine\n")
        proc, _ = run_scanner(self.root)
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
