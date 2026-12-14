import asyncio
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from discovery.kiterunner import KITERUNNER_DEBUG_OUTPUT_PATH, KiteRunner


class KiterunnerSeedScanTests(unittest.TestCase):
    def setUp(self):
        self.debug_temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.debug_temp_dir.cleanup)
        self.debug_file = Path(self.debug_temp_dir.name) / "kiterunner-output.txt"
        debug_path_patch = patch(
            "discovery.kiterunner.KITERUNNER_DEBUG_OUTPUT_PATH", self.debug_file
        )
        debug_path_patch.start()
        self.addCleanup(debug_path_patch.stop)

    @patch("discovery.kiterunner.subprocess.run")
    def test_seed_paths_compile_to_kitebuilder_and_run_as_get_api_scan(self, run):
        commands = []
        seed_file_contents = []
        target_file_contents = []

        def run_command(command, **kwargs):
            commands.append(command)
            if command[1:3] == ["kb", "convert"]:
                seed_file_contents.append(Path(command[3]).read_text(encoding="utf-8"))
                Path(command[4]).write_bytes(b"compiled")
                return subprocess.CompletedProcess(command, 0, "", "")
            target_file_contents.append(
                Path(command[2]).read_text(encoding="utf-8")
            )
            output = json.dumps({"method": "GET", "path": "/api/orders"})
            return subprocess.CompletedProcess(command, 0, output, "")

        run.side_effect = run_command
        outcome = KiteRunner().kiterunner_seed_scan(
            "https://localhost:9000",
            [
                "/api/orders",
                "/api/orders",
                "/api/:orderId",
                "/api/orders?include=items",
                "/api/inventory",
            ],
            num=1000,
            timeout_seconds=12,
        )

        self.assertEqual(seed_file_contents, ["/api/orders\n/api/inventory\n"])
        self.assertEqual(target_file_contents, ["https://localhost:9000\n"])
        self.assertEqual(len(commands), 2)
        scan_command = commands[1]
        self.assertEqual(scan_command[1], "scan")
        target_file = Path(scan_command[2])
        self.assertEqual(target_file.name, "targets.txt")
        self.assertFalse(target_file.exists())
        self.assertIn("-A=apiroutes-260227:100", scan_command)
        self.assertIn("--force-method", scan_command)
        self.assertEqual(scan_command[scan_command.index("--force-method") + 1], "GET")
        self.assertEqual(scan_command[scan_command.index("--max-redirects") + 1], "0")
        self.assertTrue(scan_command[scan_command.index("-w") + 1].endswith("seeds.kite"))
        self.assertEqual(outcome["results"][0]["discovery_phase"], "seeded")
        self.assertEqual(outcome["target"], "https://localhost:9000")
        self.assertEqual(outcome["seed_count"], 2)
        self.assertEqual(outcome["exit_code"], 0)
        self.assertEqual(outcome["result_count"], 1)
        self.assertEqual(run.call_args_list[1].kwargs["timeout"], 12)
        self.assertEqual(run.call_args_list[1].kwargs["input"], "n\n")

    @patch("discovery.kiterunner.subprocess.run")
    def test_empty_static_seed_set_does_not_run_kiterunner(self, run):
        outcome = KiteRunner().kiterunner_seed_scan(
            "http://localhost:8085",
            ["/api/${id}", "/api/:id", "/api/orders?active=true"],
        )
        self.assertEqual(outcome["results"], [])
        self.assertEqual(outcome["seed_count"], 0)
        self.assertIsNone(outcome["exit_code"])
        run.assert_not_called()

    def test_target_normalization_preserves_https_and_custom_port(self):
        self.assertEqual(
            KiteRunner()._normalize_target("https://localhost:9000"),
            "https://localhost:9000",
        )
        self.assertEqual(
            KITERUNNER_DEBUG_OUTPUT_PATH,
            Path(__file__).parents[1] / "discovery" / "kiterunner-output.txt",
        )

    def test_json_parser_ignores_scan_options_metadata_record(self):
        output = "\n".join(
            [
                json.dumps(
                    {
                        "level": "info",
                        "target": "http://localhost:3000",
                        "message": "scan options",
                    }
                ),
                json.dumps({"method": "GET", "path": "/api/orders"}),
            ]
        )

        self.assertEqual(
            KiteRunner()._parse_json_lines(output),
            [{"method": "GET", "path": "/api/orders"}],
        )

    @patch("discovery.kiterunner.subprocess.run")
    def test_regular_scan_uses_target_file_for_https_custom_port(self, run):
        target_file_contents = []

        def run_command(command, **kwargs):
            target_file_contents.append(
                Path(command[2]).read_text(encoding="utf-8")
            )
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps({"method": "GET", "path": "/api/orders"}),
                "scan complete",
            )

        run.side_effect = run_command

        outcome = KiteRunner().kiterunner_scan(
            "https://localhost:9000",
            1000,
            return_outcome=True,
        )

        command = run.call_args.args[0]
        self.assertEqual(command[1], "scan")
        target_file = Path(command[2])
        self.assertEqual(target_file.name, "targets.txt")
        self.assertEqual(target_file_contents, ["https://localhost:9000\n"])
        self.assertFalse(target_file.exists())
        self.assertEqual(outcome["target"], "https://localhost:9000")
        self.assertEqual(outcome["command"], command)
        self.assertEqual(
            run.call_args.kwargs["timeout"],
            KiteRunner.DEFAULT_SCAN_TIMEOUT_SECONDS,
        )
        self.assertEqual(run.call_args.kwargs["input"], "n\n")
        self.assertTrue(self.debug_file.is_file())
        debug_output = self.debug_file.read_text(encoding="utf-8")
        self.assertIn("https://localhost:9000", debug_output)
        self.assertIn('{"method": "GET", "path": "/api/orders"}', debug_output)
        self.assertIn("scan complete", debug_output)

    @patch("discovery.kiterunner.subprocess.run")
    def test_selected_wordlist_is_bounded_compiled_and_scanned(self, run):
        commands = []
        compiled_paths = []
        target_file_contents = []

        def run_command(command, **kwargs):
            commands.append(command)
            if command[1:3] == ["kb", "convert"]:
                compiled_paths.append(Path(command[3]).read_text(encoding="utf-8"))
                Path(command[4]).write_bytes(b"compiled")
                return subprocess.CompletedProcess(command, 0, "", "")
            target_file_contents.append(
                Path(command[2]).read_text(encoding="utf-8")
            )
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps({"method": "GET", "path": "/api/users"}),
                "",
            )

        run.side_effect = run_command
        outcome = KiteRunner().kiterunner_scan(
            "https://localhost:9000",
            3,
            return_outcome=True,
            timeout_seconds=20,
            wordlist=(
                "/api/users\n"
                "api/orders\n"
                "/api/:id\n"
                "/api/inventory\n"
                "/api/ignored\n"
                "/api/users\n"
            ),
        )

        self.assertEqual(
            compiled_paths,
            ["/api/users\n/api/orders\n/api/inventory\n"],
        )
        self.assertEqual(target_file_contents, ["https://localhost:9000\n"])
        self.assertEqual(len(commands), 2)
        scan_command = commands[1]
        self.assertEqual(scan_command[1], "scan")
        target_file = Path(scan_command[2])
        self.assertEqual(target_file.name, "targets.txt")
        self.assertFalse(target_file.exists())
        self.assertIn("-w", scan_command)
        self.assertNotIn("-A=apiroutes-260227:3", scan_command)
        self.assertEqual(outcome["wordlist_entries"], 3)
        self.assertEqual(outcome["result_count"], 1)
        self.assertEqual(run.call_args_list[1].kwargs["timeout"], 20)
        self.assertEqual(run.call_args_list[1].kwargs["input"], "n\n")

    @patch("discovery.kiterunner.subprocess.run")
    def test_timeout_writes_partial_output_to_discovery_debug_file(self, run):
        target_files = []

        def run_command(command, **kwargs):
            target_files.append(Path(command[2]))
            self.assertEqual(
                target_files[-1].read_text(encoding="utf-8"),
                "https://localhost:9000\n",
            )
            raise subprocess.TimeoutExpired(
                command,
                kwargs["timeout"],
                output=b'{"path":"/partial"}\n',
                stderr=b"scan still running",
            )

        run.side_effect = run_command

        try:
            with self.assertRaisesRegex(
                TimeoutError,
                "timed out while scanning.*debug output saved to",
            ) as raised:
                KiteRunner().kiterunner_scan("https://localhost:9000", 10)

            self.assertEqual(len(target_files), 1)
            target_file = target_files[0]
            debug_file = self.debug_file
            self.assertTrue(target_file.exists())
            self.assertTrue(debug_file.is_file())
            self.assertIn(str(debug_file), str(raised.exception))
            debug_output = debug_file.read_text(encoding="utf-8")
            self.assertIn("https://localhost:9000", debug_output)
            self.assertIn('{"path":"/partial"}', debug_output)
            self.assertIn("scan still running", debug_output)
        finally:
            if target_files:
                shutil.rmtree(target_files[0].parent)

    @patch("discovery.kiterunner.subprocess.run")
    def test_target_file_is_removed_when_scan_is_cancelled(self, run):
        target_files = []

        def run_command(command, **kwargs):
            target_files.append(Path(command[2]))
            self.assertEqual(
                target_files[-1].read_text(encoding="utf-8"),
                "https://localhost:9000\n",
            )
            raise asyncio.CancelledError()

        run.side_effect = run_command

        with self.assertRaises(asyncio.CancelledError):
            KiteRunner().kiterunner_scan("https://localhost:9000", 10)

        self.assertEqual(len(target_files), 1)
        self.assertFalse(target_files[0].exists())

    @patch("discovery.kiterunner.subprocess.run")
    def test_custom_wordlist_with_no_static_paths_fails_without_execution(self, run):
        with self.assertRaisesRegex(ValueError, "no static paths"):
            KiteRunner().kiterunner_scan(
                "http://localhost:8085",
                100,
                wordlist="/api/:id\n/api/search?active=true\n",
            )
        run.assert_not_called()

    @patch("discovery.kiterunner.subprocess.run")
    def test_custom_wordlist_timeout_preserves_debug_output_beside_target(self, run):
        target_files = []

        def run_command(command, **kwargs):
            if command[1:3] == ["kb", "convert"]:
                Path(command[4]).write_bytes(b"compiled")
                return subprocess.CompletedProcess(command, 0, "", "")
            target_files.append(Path(command[2]))
            raise subprocess.TimeoutExpired(
                command,
                kwargs["timeout"],
                output="partial custom scan",
                stderr="custom scan timeout",
            )

        run.side_effect = run_command

        try:
            with self.assertRaisesRegex(TimeoutError, "debug output saved to"):
                KiteRunner().kiterunner_scan(
                    "https://localhost:9000",
                    1,
                    wordlist="/api/orders\n",
                )

            target_file = target_files[0]
            self.assertTrue(target_file.is_file())
            self.assertIn(
                "partial custom scan",
                self.debug_file.read_text(encoding="utf-8"),
            )
        finally:
            if target_files:
                shutil.rmtree(target_files[0].parent)

    @patch("discovery.kiterunner.subprocess.run")
    def test_seeded_scan_failure_reports_command_exit_and_diagnostics(self, run):
        target_files = []

        def run_command(command, **kwargs):
            if command[1:3] == ["kb", "convert"]:
                Path(command[4]).write_bytes(b"compiled")
                return subprocess.CompletedProcess(command, 0, "", "")
            target_files.append(Path(command[2]))
            return subprocess.CompletedProcess(
                command, 2, '{"path":"/partial"}', "gateway connection failed"
            )

        run.side_effect = run_command

        try:
            with self.assertRaisesRegex(
                RuntimeError,
                r"exit_code=2.*gateway connection failed.*debug output saved to",
            ):
                KiteRunner().kiterunner_seed_scan(
                    "http://localhost:8085", ["/api/orders"]
                )

            target_file = target_files[0]
            self.assertTrue(target_file.is_file())
            debug_output = self.debug_file.read_text(encoding="utf-8")
            self.assertIn('{"path":"/partial"}', debug_output)
            self.assertIn("gateway connection failed", debug_output)
        finally:
            if target_files:
                shutil.rmtree(target_files[0].parent)

    @patch("discovery.kiterunner.subprocess.run")
    def test_seeded_scan_timeout_preserves_partial_output(self, run):
        target_files = []

        def run_command(command, **kwargs):
            if command[1:3] == ["kb", "convert"]:
                Path(command[4]).write_bytes(b"compiled")
                return subprocess.CompletedProcess(command, 0, "", "")
            target_files.append(Path(command[2]))
            raise subprocess.TimeoutExpired(
                command,
                kwargs["timeout"],
                output=b"partial seeded scan",
                stderr=b"seed scan timeout",
            )

        run.side_effect = run_command

        try:
            with self.assertRaisesRegex(
                TimeoutError, "seeded API scan timed out.*debug output saved to"
            ):
                KiteRunner().kiterunner_seed_scan(
                    "http://localhost:8085", ["/api/orders"]
                )

            target_file = target_files[0]
            self.assertTrue(target_file.is_file())
            debug_output = self.debug_file.read_text(encoding="utf-8")
            self.assertIn("partial seeded scan", debug_output)
            self.assertIn("seed scan timeout", debug_output)
        finally:
            if target_files:
                shutil.rmtree(target_files[0].parent)


if __name__ == "__main__":
    unittest.main()
