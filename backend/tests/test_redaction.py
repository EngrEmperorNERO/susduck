from __future__ import annotations

import unittest

from app.inspect.redaction import MASK, redact_command_line, redact_evidence, redact_text


class RedactionTests(unittest.TestCase):
    def test_separate_token_argument(self) -> None:
        self.assertEqual(redact_command_line(["tool.exe", "--token", "top-secret"]), ["tool.exe", "--token", MASK])

    def test_password_equals_argument(self) -> None:
        self.assertEqual(redact_command_line(["tool.exe", "--password=hunter2"]), ["tool.exe", f"--password={MASK}"])

    def test_authorization_and_bearer(self) -> None:
        self.assertNotIn("abc123", redact_text("Authorization: Bearer abc123"))
        self.assertNotIn("abc123", redact_text("Bearer abc123"))

    def test_harmless_command_line_is_preserved(self) -> None:
        command = ["python.exe", "-m", "http.server", "8000"]
        self.assertEqual(redact_command_line(command), command)

    def test_prohibited_environment_fields_are_omitted(self) -> None:
        clean = redact_evidence({"name": "x", "environment": {"SECRET": "value"}, "env": ["bad"]})
        self.assertEqual(clean, {"name": "x"})


if __name__ == "__main__":
    unittest.main()

