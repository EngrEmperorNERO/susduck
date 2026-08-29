from __future__ import annotations

import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from app.cli import build_parser, main


class CLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = build_parser()

    def test_required_command_shapes_parse(self) -> None:
        cases = [
            (["inspect"], None),
            (["inspect", "processes"], "processes"),
            (["inspect", "network"], "network"),
            (["inspect", "network", "--external"], "network"),
            (["inspect", "startup"], "startup"),
            (["inspect", "security"], "security"),
            (["inspect", "process", "1234"], "process"),
            (["inspect", "process", "1234", "--ai"], "process"),
            (["inspect", "process", "1234", "--ai", "--provider", "ollama"], "process"),
            (["inspect", "process", "1234", "--ai", "--provider", "claude", "--allow-cloud-ai"], "process"),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                parsed = self.parser.parse_args(arguments)
                self.assertEqual(parsed.inspect_command, expected)

    def test_no_arguments_launches_interactive_mode(self) -> None:
        with patch("app.tui.launch_tui", return_value=0) as launch:
            self.assertEqual(main([]), 0)
        launch.assert_called_once_with()

    def test_invalid_provider_is_rejected(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.parser.parse_args(["inspect", "process", "1234", "--ai", "--provider", "unknown"])

    def test_demo_commands_execute(self) -> None:
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["inspect", "--demo", "--json"]), 0)
            self.assertEqual(main(["inspect", "process", "--demo", "--json"]), 0)

    def test_demo_claude_missing_credentials_preserves_result(self) -> None:
        output = io.StringIO()
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "", "SUSDUCK_CLAUDE_MODEL": "test-model"}), redirect_stdout(output), redirect_stderr(io.StringIO()):
            self.assertEqual(main(["inspect", "process", "--demo", "--ai", "--provider", "claude", "--allow-cloud-ai", "--json"]), 0)
        self.assertIn('"provider": "Claude API"', output.getvalue())
        self.assertIn('"score": 85', output.getvalue())


if __name__ == "__main__":
    unittest.main()
