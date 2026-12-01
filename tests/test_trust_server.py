"""Tests for the Second Desk Trust server audit tools.

Run with: python3 -m unittest discover -s tests -v
(the capsule engine and the audit module are imported from the
server folder; the MCP SDK is not needed for these tests)
"""

import json
import os
import sys
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SERVER_DIR))

from audits import audit_mcp_config, audit_package, build_trust_report  # noqa: E402
from capsulekit.verify import verify_capsule  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEMO_CAPSULE = (SERVER_DIR.parent.parent / "niche-ai-products" /
                "155-capsulekit" / "examples" / "capsules" / "sealpath")
FIXTURE_SECRET_VALUE = "fixture-value-not-a-real-secret-123456"
FIXTURE_TOKEN_VALUE = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
FIXTURE_PASSWORD_VALUE = "fixture-password-not-real"


def kinds_by_server(report):
    out = {}
    for server in report["servers"]:
        out[server["name"]] = [f["kind"] for f in server["findings"]]
    return out


class McpConfigAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_mcp_config(str(FIXTURES / "bad_config.json"))
        cls.kinds = kinds_by_server(cls.report)

    def test_all_five_servers_checked(self):
        self.assertEqual(self.report["servers_checked"], 5)

    def test_command_not_found_found(self):
        self.assertIn("command_not_found", self.kinds["gone-command"])

    def test_missing_path_found(self):
        self.assertIn("missing_path", self.kinds["missing-file"])

    def test_plaintext_secret_found(self):
        self.assertIn("plaintext_secret", self.kinds["plain-secret"])

    def test_shell_invocation_found(self):
        self.assertIn("shell_invocation", self.kinds["shell-entry"])

    def test_root_filesystem_access_found(self):
        self.assertIn("root_filesystem_access", self.kinds["whole-drive"])

    def test_secret_value_never_printed(self):
        blob = json.dumps(self.report)
        self.assertNotIn(FIXTURE_SECRET_VALUE, blob)

    def test_missing_file_reports_error(self):
        report = audit_mcp_config(str(FIXTURES / "nope.json"))
        self.assertEqual(report["error"], "file_not_found")


class PackageAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_package(str(FIXTURES / "badpkg"))
        cls.blob = json.dumps(cls.report)

    def test_executable_listed(self):
        self.assertIn("run.sh", self.report["executables"])

    def test_install_script_listed(self):
        self.assertIn("setup.py", self.report["install_scripts"])

    def test_network_code_found_with_file_and_line(self):
        hits = [h for h in self.report["network_code"]
                if h["file"] == "net.py"]
        self.assertTrue(hits, "expected network findings in net.py")
        lines = {h["line"] for h in hits}
        self.assertIn(3, lines)    # import socket
        self.assertIn(12, lines)   # requests.get(...)

    def test_secret_shapes_found_by_kind_and_key(self):
        kinds = {(s["file"], s["kind"]) for s in
                 self.report["secret_shaped_strings"]}
        self.assertIn(("secret.py", "GitHub token"), kinds)
        assign = [s for s in self.report["secret_shaped_strings"]
                  if s["kind"] == "secret assigned in code"]
        self.assertTrue(assign)
        self.assertEqual(assign[0]["key_name"], "password")

    def test_secret_values_never_printed(self):
        self.assertNotIn(FIXTURE_TOKEN_VALUE, self.blob)
        self.assertNotIn(FIXTURE_PASSWORD_VALUE, self.blob)


@unittest.skipUnless(DEMO_CAPSULE.is_dir(), "demo capsule not present")
class CapsuleVerifyTests(unittest.TestCase):
    def test_demo_capsule_matches_recorded_verdict(self):
        verdict = verify_capsule(str(DEMO_CAPSULE), mode="full")
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["id"], "seconddesk/sealpath")
        self.assertTrue(verdict["digest_ok"])
        self.assertEqual(verdict["hashes"]["files"], 32)
        self.assertEqual(verdict["hashes"]["ok"], 32)
        self.assertEqual(verdict["hashes"]["mismatches"], [])
        for check in verdict["checks"]:
            self.assertEqual(check["result"], "pass",
                             f"check {check['id']} did not pass")


class TrustReportTests(unittest.TestCase):
    def test_report_on_fixture_folder(self):
        report = build_trust_report(str(FIXTURES / "badpkg"))
        self.assertIsNone(report["capsule"])
        self.assertGreaterEqual(
            report["package_counts"]["secret_shaped_strings"], 2)
        self.assertTrue(report["concerns"])

    @unittest.skipUnless(DEMO_CAPSULE.is_dir(), "demo capsule not present")
    def test_report_on_capsule_folder(self):
        report = build_trust_report(str(DEMO_CAPSULE))
        self.assertIsNotNone(report["capsule"])
        self.assertEqual(report["capsule"]["verdict_static_mode"],
                         "VERIFIED")


if __name__ == "__main__":
    unittest.main()
