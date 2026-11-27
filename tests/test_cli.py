"""CLI behavior, exit-code, file-safety, and terminal-safety tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"


def run_cli(args, input_bytes=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "pyjsoncage"] + list(args),
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        timeout=10,
        cwd=str(ROOT),
    )


class TestCliStdin(unittest.TestCase):
    def test_check_valid_stdin_exit_zero(self):
        result = run_cli(["check", "-"], b'{"a":1}')
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"SAFE", result.stdout)
        self.assertEqual(result.stderr, b"")

    def test_check_duplicate_stdin_exit_one(self):
        result = run_cli(["check", "-"], b'{"a":1,"a":2}')
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"UNSAFE", result.stdout)
        self.assertIn(b"JSONCAGE_DUPLICATE_KEY", result.stdout)

    def test_check_json_mode_reports_machine_readable_result(self):
        result = run_cli(["check", "-", "--json"], b'{"a":1,"a":2}')
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertFalse(report["ok"])
        self.assertEqual(report["findings"][0]["code"], "JSONCAGE_DUPLICATE_KEY")
        self.assertEqual(report["stats"]["duplicateKeysFound"], 1)

    def test_check_json_mode_valid_payload(self):
        result = run_cli(["check", "-", "--json"], b'{"a":[1,true]}')
        self.assertEqual(result.returncode, 0)
        report = json.loads(result.stdout.decode("utf-8"))
        self.assertTrue(report["ok"])
        self.assertEqual(report["stats"]["totalNodes"], 4)

    def test_check_strict_integers_exit_one(self):
        result = run_cli(["check", "-", "--strict-integers"], b"9007199254740992")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"JSONCAGE_UNSAFE_INTEGER", result.stdout)

    def test_check_max_bytes_accepts_exact_boundary(self):
        result = run_cli(["check", "-", "--max-bytes", "4"], b"null")
        self.assertEqual(result.returncode, 0)

    def test_check_max_bytes_rejects_one_over_boundary(self):
        result = run_cli(["check", "-", "--max-bytes", "3"], b"null")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"JSONCAGE_MAX_BYTES", result.stdout)

    def test_check_max_depth_option(self):
        self.assertEqual(run_cli(["check", "-", "--max-depth", "2"], b"[[0]]").returncode, 0)
        self.assertEqual(run_cli(["check", "-", "--max-depth", "1"], b"[[0]]").returncode, 1)

    def test_canonicalize_stdin_sorts_keys(self):
        result = run_cli(["canonicalize", "-"], b'{"b":1,"a":-0.0}')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'{"a":0,"b":1}\n')

    def test_canonicalize_invalid_input_exit_one(self):
        result = run_cli(["canonicalize", "-"], b'{"a":1,"a":2}')
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"JSONCAGE_DUPLICATE_KEY", result.stderr)

    def test_canonicalize_strict_integers_exit_one(self):
        result = run_cli(["canonicalize", "-", "--strict-integers"], b"9007199254740992")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"JSONCAGE_UNSAFE_INTEGER", result.stderr)

    def test_help_exit_zero(self):
        result = run_cli(["--help"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pyjsoncage check", result.stdout)

    def test_missing_command_exit_two(self):
        result = run_cli([])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"missing command", result.stderr)

    def test_unknown_command_exit_two(self):
        result = run_cli(["wAT"])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"unknown command", result.stderr)

    def test_unknown_argument_exit_two(self):
        result = run_cli(["check", "-", "--bogus"], b"null")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"unknown argument", result.stderr)

    def test_negative_numeric_option_is_usage_error(self):
        result = run_cli(["check", "-", "--max-bytes", "-1"], b"null")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"non-negative integer", result.stderr)

    def test_zero_max_depth_is_usage_error(self):
        result = run_cli(["check", "-", "--max-depth", "0"], b"null")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"at least 1", result.stderr)

    def test_non_ascii_digit_numeric_option_is_usage_error_not_crash(self):
        result = run_cli(["check", "-", "--max-bytes", "²"], b"null")
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"non-negative integer", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_json_flag_rejected_for_canonicalize(self):
        result = run_cli(["canonicalize", "-", "--json"], b"null")
        self.assertEqual(result.returncode, 2)

    def test_ansi_escape_in_command_argument_is_neutralized(self):
        result = run_cli(["\x1b[31munsafe"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"\x1b", result.stderr)
        self.assertIn(b"\\u001b", result.stderr)


class TestCliFiles(unittest.TestCase):
    def test_regular_file_check_exit_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.json"
            path.write_bytes(b'{"b":2,"a":1}')
            result = run_cli(["check", str(path)])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"SAFE", result.stdout)

    def test_regular_file_canonicalize_exit_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.json"
            path.write_bytes(b'{"b":2,"a":1}')
            result = run_cli(["canonicalize", str(path)])
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'{"a":1,"b":2}\n')

    def test_directory_input_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_cli(["check", directory])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    def test_symlink_input_exit_two_when_supported(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlink unavailable")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.json"
            link = Path(directory) / "link.json"
            target.write_bytes(b"null")
            os.symlink(str(target), str(link))
            result = run_cli(["check", str(link)])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    def test_fifo_input_exit_two_when_supported(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("fifo unavailable")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "input.fifo"
            os.mkfifo(str(fifo))
            result = run_cli(["check", str(fifo)])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"regular file", result.stderr)

    def test_oversized_regular_file_is_max_bytes_error_exit_one(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.json"
            path.write_bytes(b"null ")
            result = run_cli(["check", str(path), "--max-bytes", "4"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"JSONCAGE_MAX_BYTES", result.stderr)

    def test_missing_file_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            result = run_cli(["check", str(Path(directory) / "missing.json")])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"cannot stat input file", result.stderr)

    def test_ansi_escape_in_missing_file_error_is_neutralized(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ("missing\x1b[31m.json")
            result = run_cli(["check", str(path)])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"\x1b", result.stderr)


if __name__ == "__main__":
    unittest.main()
