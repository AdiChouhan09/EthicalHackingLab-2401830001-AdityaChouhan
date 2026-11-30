"""HTTP server and REST API for the OS Security Assessment & Hardening Toolkit."""

import base64
import json
import mimetypes
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.config import DEFAULT_HOST, DEFAULT_PORT, ETHICAL_NOTICE
from app.logger import audit_logger
from app.models import ModuleReport
from app.modules.dos_eval import run_dos_evaluation
from app.modules.hardening import compute_risk_summary
from app.modules.iot_mobile import run_iot_mobile_audit
from app.modules.malware_triage import run_malware_triage
from app.modules.os_monitor import run_os_monitor
from app.modules.priv_esc import run_privilege_audit
from app.reporting.pdf_report import generate_pdf_report

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ToolkitState:
    """Thread-safe holder for the latest module reports."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reports: dict[str, ModuleReport] = {}

    def run_all(self) -> dict[str, Any]:
        new_reports = {
            "os_monitor": run_os_monitor(),
            "priv_esc": run_privilege_audit(),
            "dos_eval": run_dos_evaluation(),
            "iot_mobile": run_iot_mobile_audit(),
            "malware_triage": run_malware_triage(),
        }
        with self._lock:
            self.reports.update(new_reports)
        return self.snapshot()

    def update_module(self, key: str, report: ModuleReport) -> dict[str, Any]:
        with self._lock:
            self.reports[key] = report
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            if not self.reports:
                # Populate initial baseline on first load
                self.reports = {
                    "os_monitor": run_os_monitor(),
                    "priv_esc": run_privilege_audit(),
                    "dos_eval": run_dos_evaluation(),
                    "iot_mobile": run_iot_mobile_audit(),
                    "malware_triage": run_malware_triage(),
                }
            reports_copy = dict(self.reports)
        risk = compute_risk_summary(reports_copy)
        return {
            "ethical_notice": ETHICAL_NOTICE,
            "risk_summary": risk,
            "reports": {k: v.to_dict() for k, v in reports_copy.items()},
            "logs": audit_logger.recent(40),
        }

    def export_pdf(self) -> Path:
        with self._lock:
            if not self.reports:
                self.reports = {
                    "os_monitor": run_os_monitor(),
                    "priv_esc": run_privilege_audit(),
                    "dos_eval": run_dos_evaluation(),
                    "iot_mobile": run_iot_mobile_audit(),
                    "malware_triage": run_malware_triage(),
                }
            reports_copy = dict(self.reports)
        risk = compute_risk_summary(reports_copy)
        return generate_pdf_report(reports_copy, risk)


STATE = ToolkitState()


class ToolkitRequestHandler(BaseHTTPRequestHandler):
    """Handles static dashboard assets and JSON/PDF API routes."""

    server_version = "OSSecurityToolkit/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean; structured events go to AuditLogger
        pass

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 2_000_000))
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def _serve_static(self, rel_path: str) -> None:
        clean = rel_path.lstrip("/") or "index.html"
        target = (STATIC_DIR / clean).resolve()
        if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/overview":
            self._send_json(STATE.snapshot())
        elif path == "/api/logs":
            self._send_json({"logs": audit_logger.recent(60)})
        elif path == "/api/report/pdf":
            pdf_path = STATE.export_pdf()
            data = pdf_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", f'attachment; filename="{pdf_path.name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self._serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        body = self._read_json_body()

        if path == "/api/scan/all":
            self._send_json(STATE.run_all())
        elif path == "/api/scan/os":
            self._send_json(STATE.update_module("os_monitor", run_os_monitor()))
        elif path == "/api/scan/privesc":
            self._send_json(STATE.update_module("priv_esc", run_privilege_audit(body.get("target_dir"))))
        elif path == "/api/scan/dos":
            rep = run_dos_evaluation(
                burst_size=int(body.get("burst_size", 300)),
                worker_capacity=int(body.get("worker_capacity", 25)),
                rate_limit_rps=int(body.get("rate_limit_rps", 60)),
            )
            self._send_json(STATE.update_module("dos_eval", rep))
        elif path == "/api/scan/iot-mobile":
            rep = run_iot_mobile_audit(
                iot_json=body.get("iot_json") or None,
                manifest_xml=body.get("manifest_xml") or None,
            )
            self._send_json(STATE.update_module("iot_mobile", rep))
        elif path == "/api/scan/malware":
            content_bytes: bytes | None = None
            if body.get("content_b64"):
                content_bytes = base64.b64decode(body["content_b64"])
            elif body.get("content_text"):
                content_bytes = str(body["content_text"]).encode("utf-8")
            rep = run_malware_triage(content=content_bytes, filename=body.get("filename"))
            self._send_json(STATE.update_module("malware_triage", rep))
        else:
            self._send_json({"error": "Unknown endpoint"}, status=HTTPStatus.NOT_FOUND)


def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """Create and return the configured ThreadingHTTPServer."""
    return ThreadingHTTPServer((host, port), ToolkitRequestHandler)
