import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent


class PolicyCLI(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((HERE / "office-rules.json").read_text())
        self.cases = json.loads((HERE / "office-cases.json").read_text())

    def run_cli(self, *, raw_policy=None):
        with TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.json"
            cases = Path(directory) / "cases.json"
            policy.write_text(json.dumps(self.policy) if raw_policy is None else raw_policy)
            cases.write_text(json.dumps(self.cases))
            return subprocess.run(
                [sys.executable, str(HERE / "verify_policy.py"), str(policy), str(cases)],
                capture_output=True, text=True, check=False,
            )

    def test_demo_reports_first_match_and_default(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5/5 cases passed", result.stdout)
        self.assertIn("actual=deny (rule 1: block quarantined desk)", result.stdout)
        self.assertIn("actual=allow (rule 3: allow lab IPv6 diagnostics)", result.stdout)
        self.assertEqual(result.stdout.count("(default deny)"), 2)

    def test_policy_order_is_a_real_regression(self):
        self.policy[0], self.policy[1] = self.policy[1], self.policy[0]
        result = self.run_cli()
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL quarantine beats broader staff rule: expected=deny actual=allow (rule 1: allow staff portal)", result.stdout)

    def test_protocol_not_just_port(self):
        self.cases = [dict(self.cases[0], protocol="udp", expected="deny")]
        result = self.run_cli()
        self.assertEqual(result.returncode, 0)
        self.assertIn("actual=deny (default deny)", result.stdout)

    def test_empty_policy_defaults_to_deny(self):
        self.policy = []
        self.cases = [dict(self.cases[0], expected="deny")]
        self.assertIn("actual=deny (default deny)", self.run_cli().stdout)

    def test_invalid_cidr_is_not_silently_normalized(self):
        self.policy[0]["source"] = "192.0.2.25/24"
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("item 1", result.stderr)
        self.assertIn("has host bits set", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_boolean_is_not_a_port(self):
        self.cases[0]["destination_port"] = True
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("port must be an integer", result.stderr)

    def test_duplicate_json_key_rejected(self):
        result = self.run_cli(raw_policy='[{"name": "first", "name": "second"}]')
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON key", result.stderr)

    def test_ports_not_allowed_on_any_protocol_rule(self):
        self.policy[0]["destination_ports"] = [443]
        result = self.run_cli()
        self.assertEqual(result.returncode, 2)
        self.assertIn("only applies to tcp or udp", result.stderr)

    def test_empty_cases_cannot_report_vacuous_success(self):
        self.cases = []
        self.assertEqual(self.run_cli().returncode, 2)


if __name__ == "__main__":
    unittest.main()
