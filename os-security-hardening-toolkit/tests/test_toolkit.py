"""Unit and integration tests for OS Security Assessment & Hardening Toolkit."""

import json
import threading
import unittest
from pathlib import Path
from urllib.request import urlopen

from app.modules.dos_eval import run_dos_evaluation
from app.modules.hardening import compute_risk_summary
from app.modules.iot_mobile import run_iot_mobile_audit
from app.modules.malware_triage import run_malware_triage
from app.modules.os_monitor import run_os_monitor
from app.modules.priv_esc import run_privilege_audit
from app.reporting.pdf_report import generate_pdf_report
from app.web.server import create_server


class TestToolkitModules(unittest.TestCase):
    def test_os_monitor_returns_metrics(self) -> None:
        rep = run_os_monitor()
        self.assertEqual(rep.module, "os_monitor")
        self.assertIn("cpu_percent", rep.metrics)
        self.assertIn("memory_percent", rep.metrics)
        self.assertGreaterEqual(len(rep.findings), 1)

    def test_privilege_audit_runs(self) -> None:
        rep = run_privilege_audit()
        self.assertEqual(rep.module, "priv_esc")
        self.assertIn("path_entries_checked", rep.metrics)
        self.assertGreaterEqual(len(rep.findings), 1)

    def test_dos_evaluation_compares_hardened_vs_unprotected(self) -> None:
        rep = run_dos_evaluation(burst_size=250, worker_capacity=15, rate_limit_rps=50)
        self.assertEqual(rep.module, "dos_eval")
        unp = rep.metrics["unprotected"]
        hrd = rep.metrics["hardened"]
        self.assertGreaterEqual(hrd["availability_pct"], unp["availability_pct"])
        self.assertGreater(hrd["rate_limited_429"], 0)

    def test_iot_mobile_detects_sample_vulnerabilities(self) -> None:
        rep = run_iot_mobile_audit()
        ids = {f.id for f in rep.findings}
        self.assertIn("IOT-TELNET-ENABLED", ids)
        self.assertIn("IOT-HARDCODED-CREDS", ids)
        self.assertIn("MOB-DEBUGGABLE", ids)
        self.assertIn("MOB-CLEARTEXT", ids)

    def test_malware_triage_detects_sample_iocs(self) -> None:
        rep = run_malware_triage()
        ids = {f.id for f in rep.findings}
        self.assertIn("MAL-SUSPICIOUS-APIS", ids)
        self.assertIn("MAL-NETWORK-IOCS", ids)
        self.assertIn("MAL-PERSISTENCE-REG", ids)
        self.assertEqual(len(rep.metrics["sha256"]), 64)

    def test_pdf_generation_creates_valid_pdf(self) -> None:
        reports = {
            "os_monitor": run_os_monitor(),
            "priv_esc": run_privilege_audit(),
            "dos_eval": run_dos_evaluation(),
            "iot_mobile": run_iot_mobile_audit(),
            "malware_triage": run_malware_triage(),
        }
        risk = compute_risk_summary(reports)
        out_path = Path("reports/test_report.pdf")
        generated = generate_pdf_report(reports, risk, output_path=out_path)
        self.assertTrue(generated.exists())
        header = generated.read_bytes()[:5]
        self.assertEqual(header, b"%PDF-")
        generated.unlink(missing_ok=True)

    def test_web_server_overview_and_pdf_endpoint(self) -> None:
        server = create_server("127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/api/overview", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("risk_summary", data)
                self.assertIn("reports", data)

            with urlopen(f"http://127.0.0.1:{port}/api/report/pdf", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Content-Type"), "application/pdf")
                self.assertTrue(resp.read().startswith(b"%PDF-"))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
