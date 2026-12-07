#!/usr/bin/env python3
"""Static syntax and script checks for Python, JS (including inline HTML scripts), and shell."""
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from common import CheckRunner


def run_static_checks(src_dir: Path, tests_dir: Path, results_path: Path):
    runner = CheckRunner("static", results_path)

    def check_python():
        py_files = []
        for sub in ("hub", "host", "agent"):
            p = src_dir / sub
            if p.is_dir():
                py_files.extend(sorted(p.rglob("*.py")))
        py_files.extend(sorted(tests_dir.rglob("*.py")))
        for fp in py_files:
            source = fp.read_text(encoding="utf-8")
            ast.parse(source, filename=str(fp))
        return f"{len(py_files)} files parsed"

    def check_js():
        node_bin = shutil.which("node")
        if not node_bin:
            raise RuntimeError("node binary not found on server")
        js_files = []
        for sub in ("hub/static", "host/static", "agent/static"):
            p = src_dir / sub
            if p.is_dir():
                js_files.extend(sorted(p.glob("*.js")))
        js_files.extend(sorted(tests_dir.glob("*.js")))
        checked = 0
        for fp in js_files:
            res = subprocess.run([node_bin, "--check", str(fp)], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise AssertionError(f"node --check failed on {fp.name}: {res.stderr.strip()}")
            checked += 1
        html_files = [
            src_dir / "hub/static/app.html",
            src_dir / "host/static/index.html",
            src_dir / "agent/static/index.html",
        ]
        inline_count = 0
        for hp in html_files:
            if not hp.is_file():
                continue
            html = hp.read_text(encoding="utf-8")
            for idx, m in enumerate(re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S | re.I)):
                code = m.group(1)
                with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                    tf.write(code)
                    tpath = tf.name
                try:
                    res = subprocess.run([node_bin, "--check", tpath], capture_output=True, text=True, check=False)
                    if res.returncode != 0:
                        raise AssertionError(f"node --check failed on inline script #{idx} in {hp.name}: {res.stderr.strip()}")
                    inline_count += 1
                finally:
                    os.unlink(tpath)
        return f"{checked} .js + {inline_count} inline scripts"

    def check_shell():
        sh_files = [
            src_dir / "hub/static/install.sh",
            src_dir / "start.sh",
            tests_dir / "remote_run.sh",
            tests_dir.parent / "run.sh",
        ]
        checked = 0
        for sp in sh_files:
            if not sp.is_file():
                continue
            shell_cmd = "bash" if sp.name in ("start.sh", "remote_run.sh", "run.sh") else "sh"
            res = subprocess.run([shell_cmd, "-n", str(sp)], capture_output=True, text=True, check=False)
            if res.returncode != 0:
                raise AssertionError(f"{shell_cmd} -n failed on {sp.name}: {res.stderr.strip()}")
            checked += 1

        # Run shellcheck inside an existing test container if available (no apt install on host).
        sc_note = "shellcheck unavailable"
        for img in ("debian:bookworm-slim", "ubuntu:24.04"):
            chk = subprocess.run(
                ["docker", "image", "inspect", img],
                capture_output=True, text=True, check=False,
            )
            if chk.returncode != 0:
                continue
            has_sc = subprocess.run(
                ["docker", "run", "--rm", img, "sh", "-c", "command -v shellcheck >/dev/null 2>&1"],
                capture_output=True, text=True, check=False,
            )
            if has_sc.returncode == 0:
                for sp in sh_files:
                    if not sp.is_file():
                        continue
                    res = subprocess.run(
                        ["docker", "run", "--rm", "-v", f"{sp}:/tmp/script.sh:ro", img, "shellcheck", "/tmp/script.sh"],
                        capture_output=True, text=True, check=False,
                    )
                    if res.returncode != 0:
                        raise AssertionError(f"shellcheck failed on {sp.name}: {res.stdout or res.stderr}")
                sc_note = f"shellcheck ok ({img})"
                break
        return f"{checked} scripts ({sc_note})"

    runner.run_sync("static.python_syntax", check_python)
    runner.run_sync("static.js_syntax", check_js)
    runner.run_sync("static.shell_syntax", check_shell)


if __name__ == "__main__":
    run_static_checks(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
