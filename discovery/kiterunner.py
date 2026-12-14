import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit


KITERUNNER_DEBUG_OUTPUT_PATH = Path(__file__).with_name("kiterunner-output.txt")


class KiteRunner:
    DEFAULT_SCAN_TIMEOUT_SECONDS = 300
    MAX_SCAN_TIMEOUT_SECONDS = 300
    MAX_SEEDS = 50
    MAX_SEED_SCAN_ROUTES = 100
    SEED_SCAN_TIMEOUT_SECONDS = 45

    def __init__(self):
        base_dir = Path(__file__).resolve().parent
        self.executable = self._resolve_executable(base_dir)

    def _resolve_executable(self, base_dir):
        candidates = [
            base_dir / "kr.exe",
            base_dir / "kr",
            base_dir.parent / "kr.exe",
            base_dir.parent / "kr",
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)
        return str(base_dir / "kr.exe")

    def _normalize_target(self, target):
        candidate = (target or "").strip()
        if not candidate:
            raise ValueError("Target is required.")
        if any(ch.isspace() for ch in candidate):
            raise ValueError("Target must not contain whitespace.")

        if "://" not in candidate:
            candidate = f"http://{candidate}"

        try:
            parsed = urlsplit(candidate)
            parsed.port
        except ValueError as exc:
            raise ValueError("Target must be a valid http:// or https:// origin.") from exc
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Target must be a valid http:// or https:// URL.")

        return f"{parsed.scheme}://{parsed.netloc}"

    @staticmethod
    def _write_target_file(temp_dir, normalized_target):
        target_file = Path(temp_dir) / "targets.txt"
        target_file.write_text(f"{normalized_target}\n", encoding="utf-8")
        return str(target_file)

    @staticmethod
    def _write_debug_output(target_file, command, status, stdout=None, stderr=None):
        debug_file = KITERUNNER_DEBUG_OUTPUT_PATH

        def output_text(value):
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return value if isinstance(value, str) else ""

        with debug_file.open("w", encoding="utf-8", newline="\n") as output:
            output.write(f"status: {status}\n")
            output.write(f"command: {json.dumps(command, ensure_ascii=False)}\n")
            output.write(f"targets_file: {Path(target_file)}\n")
            output.write("[targets]\n")
            output.write(Path(target_file).read_text(encoding="utf-8"))
            output.write("[stdout]\n")
            output.write(output_text(stdout))
            output.write("\n[stderr]\n")
            output.write(output_text(stderr))
            output.write("\n")
        return str(debug_file)

    def _parse_json_lines(self, output):
        results = []
        seen = set()

        for line in output.splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue

            if not isinstance(data, dict):
                continue

            if data.get("message") == "scan options":
                continue

            route = data.get("path") or data.get("target")
            if not route:
                continue

            key = (
                data.get("method"),
                route,
                data.get("target"),
                data.get("status"),
                data.get("status_code"),
            )
            if key in seen:
                continue
            seen.add(key)
            results.append(data)

        return results

    @staticmethod
    def _failure_diagnostic(stderr, stdout):
        diagnostic = " ".join((stderr or "").split())
        if diagnostic:
            return diagnostic[:500]
        return f"no stderr; stdout_bytes={len((stdout or '').encode('utf-8'))}"

    def _compile_wordlist(self, paths, text_path, wordlist_path, label):
        text_path.write_text("\n".join(paths) + "\n", encoding="utf-8")
        try:
            compiled = subprocess.run(
                [
                    self.executable,
                    "kb",
                    "convert",
                    str(text_path),
                    str(wordlist_path),
                    "-q",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except FileNotFoundError as exc:
            raise FileNotFoundError(
                f"Kiterunner executable not found: {self.executable}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"Kiterunner {label} wordlist compilation timed out "
                f"(command={exc.cmd!r})."
            ) from exc
        if compiled.returncode != 0 or not wordlist_path.is_file():
            diagnostic = self._failure_diagnostic(compiled.stderr, compiled.stdout)
            raise RuntimeError(
                f"Kiterunner {label} wordlist compilation failed "
                f"(exit_code={compiled.returncode}, command={compiled.args!r})"
                f": {diagnostic}"
            )

    def kiterunner_scan(
        self, target, num, return_outcome=False, timeout_seconds=None, wordlist=None
    ):
        normalized_target = self._normalize_target(target)
        limit = max(1, int(num or 1000))
        if wordlist is not None:
            return self.kiterunner_wordlist_scan(
                normalized_target,
                limit,
                wordlist,
                return_outcome=return_outcome,
                timeout_seconds=timeout_seconds,
            )

        temp_dir = tempfile.mkdtemp(prefix="microscan-kiterunner-scan-")
        preserve_temp_dir = False
        try:
            target_file = self._write_target_file(temp_dir, normalized_target)
            command = [
                self.executable,
                "scan",
                target_file,
                f"-A=apiroutes-260227:{limit}",
                "-x", "3",
                "-j", "1",
                "-q",
                "-o", "json",
            ]

            try:
                result = subprocess.run(
                    command,
                    input="n\n",
                    capture_output=True,
                    text=True,
                    timeout=(
                        self.DEFAULT_SCAN_TIMEOUT_SECONDS
                        if timeout_seconds is None
                        else max(
                            5,
                            min(int(timeout_seconds), self.MAX_SCAN_TIMEOUT_SECONDS),
                        )
                    ),
                    check=False,
                )
            except FileNotFoundError as exc:
                raise FileNotFoundError(
                    f"Kiterunner executable not found: {self.executable}"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                debug_file = self._write_debug_output(
                    target_file,
                    command,
                    "timeout",
                    exc.stdout,
                    exc.stderr,
                )
                preserve_temp_dir = True
                raise TimeoutError(
                    f"Kiterunner timed out while scanning {normalized_target}; "
                    f"debug output saved to {debug_file}"
                ) from exc

            debug_file = self._write_debug_output(
                target_file,
                command,
                f"exit_code={result.returncode}",
                result.stdout,
                result.stderr,
            )
            output_text = "\n".join(
                part for part in [result.stdout, result.stderr] if part
            )
            results = self._parse_json_lines(output_text)

            if (
                result.returncode not in (0, 1)
                and (return_outcome or not results)
            ):
                preserve_temp_dir = True
                raise RuntimeError(
                    f"Kiterunner failed for {normalized_target} "
                    f"(exit_code={result.returncode}, command={result.args!r}): "
                    f"{self._failure_diagnostic(result.stderr, result.stdout)}; "
                    f"debug output saved to {debug_file}"
                )

            if return_outcome:
                return {
                    "target": normalized_target,
                    "command": command,
                    "exit_code": result.returncode,
                    "result_count": len(results),
                    "results": results,
                }
            return results
        finally:
            if not preserve_temp_dir:
                shutil.rmtree(temp_dir)

    def kiterunner_wordlist_scan(
        self,
        target,
        limit,
        wordlist,
        return_outcome=False,
        timeout_seconds=None,
    ):
        normalized_target = self._normalize_target(target)
        route_limit = max(1, int(limit or 1))
        paths = []
        seen = set()
        for value in wordlist.splitlines():
            path = value.strip()
            if not path or path.startswith("#"):
                continue
            if (
                any(character.isspace() for character in path)
                or path.startswith("//")
                or "://" in path
                or "\\" in path
                or "?" in path
                or "#" in path
                or "${" in path
                or re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", path)
            ):
                continue
            if not path.startswith("/"):
                path = f"/{path}"
            if path in seen:
                continue
            seen.add(path)
            paths.append(path)
            if len(paths) >= route_limit:
                break

        if not paths:
            raise ValueError("The selected wordlist contains no static paths to scan.")

        temp_dir = tempfile.mkdtemp(prefix="microscan-kiterunner-wordlist-")
        preserve_temp_dir = False
        try:
            target_file = self._write_target_file(temp_dir, normalized_target)
            text_path = Path(temp_dir) / "routes.txt"
            compiled_wordlist = Path(temp_dir) / "routes.kite"
            self._compile_wordlist(paths, text_path, compiled_wordlist, "custom")
            command = [
                self.executable,
                "scan",
                target_file,
                "-w",
                str(compiled_wordlist),
                "-x",
                "3",
                "-j",
                "1",
                "-q",
                "-o",
                "json",
            ]
            try:
                result = subprocess.run(
                    command,
                    input="n\n",
                    capture_output=True,
                    text=True,
                    timeout=(
                        self.DEFAULT_SCAN_TIMEOUT_SECONDS
                        if timeout_seconds is None
                        else max(
                            5,
                            min(int(timeout_seconds), self.MAX_SCAN_TIMEOUT_SECONDS),
                        )
                    ),
                    check=False,
                )
            except FileNotFoundError as exc:
                raise FileNotFoundError(
                    f"Kiterunner executable not found: {self.executable}"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                debug_file = self._write_debug_output(
                    target_file,
                    command,
                    "timeout",
                    exc.stdout,
                    exc.stderr,
                )
                preserve_temp_dir = True
                raise TimeoutError(
                    f"Kiterunner timed out while scanning {normalized_target}; "
                    f"debug output saved to {debug_file}"
                ) from exc

            debug_file = self._write_debug_output(
                target_file,
                command,
                f"exit_code={result.returncode}",
                result.stdout,
                result.stderr,
            )
            output_text = "\n".join(
                part for part in [result.stdout, result.stderr] if part
            )
            results = self._parse_json_lines(output_text)
            if result.returncode not in (0, 1) and (return_outcome or not results):
                preserve_temp_dir = True
                raise RuntimeError(
                    f"Kiterunner failed for {normalized_target} "
                    f"(exit_code={result.returncode}, command={result.args!r}): "
                    f"{self._failure_diagnostic(result.stderr, result.stdout)}; "
                    f"debug output saved to {debug_file}"
                )
            if return_outcome:
                return {
                    "target": normalized_target,
                    "command": command,
                    "exit_code": result.returncode,
                    "result_count": len(results),
                    "wordlist_entries": len(paths),
                    "results": results,
                }
            return results
        finally:
            if not preserve_temp_dir:
                shutil.rmtree(temp_dir)

    def kiterunner_seed_scan(
        self, target, seed_paths, num=100, timeout_seconds=None
    ):
        normalized_target = self._normalize_target(target)
        static_paths = []
        seen = set()
        for value in seed_paths:
            if not isinstance(value, str):
                continue
            path = value.strip()
            if (
                not path.startswith("/")
                or path.startswith("//")
                or any(character.isspace() for character in path)
                or "\\" in path
                or "?" in path
                or "#" in path
                or "${" in path
                or re.search(r"\{[^/}]+\}|(?<![\w]):[A-Za-z_$][\w$]*(?=/|$)", path)
            ):
                continue
            if path in seen:
                continue
            seen.add(path)
            static_paths.append(path)
            if len(static_paths) >= self.MAX_SEEDS:
                break

        if not static_paths:
            return {
                "target": normalized_target,
                "seed_count": 0,
                "exit_code": None,
                "result_count": 0,
                "results": [],
                "command": [],
                "stdout": "",
                "stderr": "",
            }

        route_limit = max(1, min(int(num or self.MAX_SEED_SCAN_ROUTES), self.MAX_SEED_SCAN_ROUTES))
        temp_dir = tempfile.mkdtemp(prefix="microscan-kiterunner-seeds-")
        preserve_temp_dir = False
        try:
            target_file = self._write_target_file(temp_dir, normalized_target)
            seed_text = Path(temp_dir) / "seeds.txt"
            seed_wordlist = Path(temp_dir) / "seeds.kite"
            self._compile_wordlist(
                static_paths, seed_text, seed_wordlist, "seed"
            )

            command = [
                self.executable,
                "scan",
                target_file,
                "-w",
                str(seed_wordlist),
                f"-A=apiroutes-260227:{route_limit}",
                "--force-method",
                "GET",
                "--disable-precheck",
                "--wildcard-detection=false",
                "--max-redirects",
                "0",
                "--delay",
                "100ms",
                "-x",
                "2",
                "-j",
                "1",
                "-t",
                "2s",
                "-q",
                "-o",
                "json",
            ]
            try:
                result = subprocess.run(
                    command,
                    input="n\n",
                    capture_output=True,
                    text=True,
                    timeout=(
                        self.SEED_SCAN_TIMEOUT_SECONDS
                        if timeout_seconds is None
                        else max(
                            5,
                            min(int(timeout_seconds), self.MAX_SCAN_TIMEOUT_SECONDS),
                        )
                    ),
                    check=False,
                )
            except FileNotFoundError as exc:
                raise FileNotFoundError(
                    f"Kiterunner executable not found: {self.executable}"
                ) from exc
            except subprocess.TimeoutExpired as exc:
                debug_file = self._write_debug_output(
                    target_file,
                    command,
                    "timeout",
                    exc.stdout,
                    exc.stderr,
                )
                preserve_temp_dir = True
                raise TimeoutError(
                    "Kiterunner seeded API scan timed out "
                    f"(target={normalized_target}, "
                    f"timeout={self.SEED_SCAN_TIMEOUT_SECONDS}s, "
                    f"command={exc.cmd!r}); debug output saved to {debug_file}"
                ) from exc

            debug_file = self._write_debug_output(
                target_file,
                command,
                f"exit_code={result.returncode}",
                result.stdout,
                result.stderr,
            )
            output_text = "\n".join(
                part for part in [result.stdout, result.stderr] if part
            )
            results = self._parse_json_lines(output_text)
            if result.returncode not in (0, 1):
                diagnostic = self._failure_diagnostic(result.stderr, result.stdout)
                preserve_temp_dir = True
                raise RuntimeError(
                    "Kiterunner seeded API scan failed "
                    f"(exit_code={result.returncode}, command={result.args!r})"
                    f": {diagnostic}; debug output saved to {debug_file}"
                )
            for endpoint in results:
                endpoint["discovery_phase"] = "seeded"
            return {
                "target": normalized_target,
                "seed_count": len(static_paths),
                "exit_code": result.returncode,
                "result_count": len(results),
                "results": results,
                "command": result.args,
            }
        finally:
            if not preserve_temp_dir:
                shutil.rmtree(temp_dir)
