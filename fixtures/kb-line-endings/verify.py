# SPDX-License-Identifier: Apache-2.0

import argparse
import hashlib
import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import Mock, patch

from openpyxl import load_workbook


INPUTS = Path(__file__).resolve().parent / "inputs"
SHARED_URL = "https://github.com/fixture/shared/archive/v1.0.zip"
EXACT_URL = "https://github.com/fixture/exact/archive/v1.0.zip"
FALLBACK_URL = "https://github.com/fixture/fallback/archive/v1.0.zip"
THRESHOLD_URL = "https://github.com/fixture/threshold/archive/v1.0.zip"
UNEXPECTED_URL = "https://github.com/fixture/unexpected/archive/v1.0.zip"


def md5(data):
    return hashlib.md5(data).hexdigest()


def normalize(data):
    return data.replace(b"\r\n", b"\n")


def kb_handler(matches, jobs):
    class Handler(BaseHTTPRequestHandler):
        def send_json(self, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/scan/jobs":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            hashes = request["file_hashes"]
            jobs.append(hashes)
            self.send_json({"job_id": str(len(jobs)), "accepted": len(hashes), "skipped": 0})

        def do_GET(self):
            if self.path == "/health":
                self.send_json({"status": "ok"})
            elif self.path == f"/scan/jobs/{len(jobs)}" and jobs:
                self.send_json({"status": "completed", "results": [
                    {"file_hash": h, "success": h in matches, "output": matches.get(h, "")}
                    for h in jobs[-1]
                ]})
            else:
                self.send_error(404)

    return Handler


def run_scan(platform, report, kb_url):
    args = [
        "-p", str(INPUTS), "-o", str(report), "-s", "kb", "-m",
        "--no_merge", "--hide_progress", "--no_correction",
        "--kb_url", kb_url, "--kb_token", "fixture",
    ]
    if platform == sys.platform:
        subprocess.run([sys.executable, "-m", "fosslight_source.cli", *args], check=True)
        return

    from fosslight_source import _scan_item, cli

    # Override only the scanner modules that select the line-ending behavior.
    platform_sys = Mock(wraps=sys, platform=platform)
    with (
        patch.object(cli, "sys", platform_sys),
        patch.object(_scan_item, "sys", platform_sys, create=True),
        patch.object(sys, "argv", ["fosslight_source", *args]),
    ):
        cli.main()


def verify(platform, output_path=None):
    data = {path.name: path.read_bytes() for path in INPUTS.glob("*.c")}
    assert data["shared-lf.c"] == normalize(data["shared-crlf.c"])
    assert all(len(content) > 150 for content in data.values())
    assert all(
        b"\r\n" in content and b"\r" not in normalize(content) and b"\n" not in content.replace(b"\r\n", b"")
        for name, content in data.items() if name.endswith("-crlf.c")
    ), "CRLF fixture bytes changed"
    assert b"\r" in normalize(data["lone-cr.c"])
    for size in (150, 151):
        assert len(normalize(data[f"threshold-{size}-crlf.c"])) == size

    raw = {name: md5(content) for name, content in data.items()}
    normalized = {name: md5(normalize(content)) for name, content in data.items()}
    matches = {
        raw["shared-lf.c"]: SHARED_URL,
        raw["exact-crlf.c"]: EXACT_URL,
        normalized["exact-crlf.c"]: UNEXPECTED_URL,
        normalized["fallback-crlf.c"]: FALLBACK_URL,
        normalized["threshold-150-crlf.c"]: UNEXPECTED_URL,
        normalized["threshold-151-crlf.c"]: THRESHOLD_URL,
        normalized["lone-cr.c"]: UNEXPECTED_URL,
    }
    expected_rows = {
        "shared-lf.c": (SHARED_URL, "exact_match"),
        "exact-crlf.c": (EXACT_URL, "exact_match"),
    }
    expected_jobs = [set(raw.values())]
    if platform == "win32":
        expected_jobs[0].remove(raw["threshold-150-crlf.c"])
        expected_jobs.append({normalized["fallback-crlf.c"], normalized["threshold-151-crlf.c"]})
        expected_rows.update({
            "shared-crlf.c": (SHARED_URL, "line_ending_fallback"),
            "fallback-crlf.c": (FALLBACK_URL, "line_ending_fallback"),
            "threshold-151-crlf.c": (THRESHOLD_URL, "line_ending_fallback"),
        })

    jobs = []
    with TemporaryDirectory() as output, HTTPServer(("127.0.0.1", 0), kb_handler(matches, jobs)) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        report = output_path.resolve() if output_path else Path(output) / "kb-fixture.xlsx"
        try:
            run_scan(platform, report, f"http://127.0.0.1:{server.server_port}")
            workbook = load_workbook(report, read_only=True)
            try:
                rows = workbook["kb_reference"].values
                assert next(rows) == ("ID", "Source Path", "KB Origin URL", "Evidence")
                actual_rows = {path: (url, evidence) for _, path, url, evidence in rows}
                assert actual_rows == expected_rows, actual_rows
            finally:
                workbook.close()
        finally:
            server.shutdown()
            thread.join()

    assert [set(job) for job in jobs] == expected_jobs, jobs
    assert all(len(job) == len(set(job)) for job in jobs), jobs
    print(f"Verified {platform}: {len(actual_rows)} matches in {len(jobs)} KB jobs")
    if output_path:
        print(f"Report: {report}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the scanner with a local KB fixture.")
    parser.add_argument("--platform", choices=("win32", "linux"), default=sys.platform)
    parser.add_argument("--output", type=Path, help="Keep the Excel report at this .xlsx path.")
    options = parser.parse_args()
    if options.output and options.output.suffix.lower() != ".xlsx":
        parser.error("--output must be an .xlsx path")
    verify(options.platform, options.output)
