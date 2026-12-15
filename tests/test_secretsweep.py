import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from secretsweep import scan_text, shannon_entropy  # noqa: E402


class TestSecretsweep(unittest.TestCase):
    def test_detects_aws_key(self):
        findings = scan_text("key = 'AKIAIOSFODNN7EXAMPLE'")  # secretsweep:allow
        self.assertEqual([f.rule for f in findings], ["aws-access-key"])

    def test_detects_private_key_header(self):
        findings = scan_text("-----BEGIN RSA " + "PRIVATE KEY-----")
        self.assertEqual(findings[0].rule, "private-key")

    def test_high_entropy_assignment_flagged(self):
        findings = scan_text("api_key = '" + "kX9$mQ2!vR7#zL4&pW8nB5@" + "'")
        self.assertEqual([f.rule for f in findings], ["high-entropy-assignment"])

    def test_placeholder_and_allow_comment_ignored(self):
        self.assertEqual(scan_text("api_key = 'your-api-key-here-1234'"), [])
        self.assertEqual(
            scan_text("k='AKIAIOSFODNN7EXAMPLE'  # secretsweep:allow"), []
        )

    def test_clean_code_and_entropy(self):
        self.assertEqual(scan_text("def add(a, b):\n    return a + b"), [])
        self.assertGreater(shannon_entropy("aB3$xY9!qW"), shannon_entropy("aaaaaaaaaa"))


if __name__ == "__main__":
    unittest.main()
