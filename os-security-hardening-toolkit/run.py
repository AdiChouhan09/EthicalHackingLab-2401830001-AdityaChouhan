"""CLI and Web Dashboard entry point for the OS Security Assessment & Hardening Toolkit."""

import argparse
import json

from app.config import DEFAULT_HOST, DEFAULT_PORT, ETHICAL_NOTICE
from app.modules.dos_eval import run_dos_evaluation
from app.modules.hardening import compute_risk_summary
from app.modules.iot_mobile import run_iot_mobile_audit
from app.modules.malware_triage import run_malware_triage
from app.modules.os_monitor import run_os_monitor
from app.modules.priv_esc import run_privilege_audit
from app.reporting.pdf_report import generate_pdf_report
from app.web.server import create_server


def run_cli_assessment() -> None:
    """Run all modules in CLI mode, print summary, and export PDF report."""
    print("=" * 68)
    print("OS Security Assessment & Hardening Toolkit (CLI Mode)")
    print(ETHICAL_NOTICE)
    print("=" * 68)

    reports = {
        "os_monitor": run_os_monitor(),
        "priv_esc": run_privilege_audit(),
        "dos_eval": run_dos_evaluation(),
        "iot_mobile": run_iot_mobile_audit(),
        "malware_triage": run_malware_triage(),
    }
    risk = compute_risk_summary(reports)
    pdf_path = generate_pdf_report(reports, risk)

    print(f"\nPosture Score : {risk['posture_score']}/100 ({risk['risk_grade']})")
    print(f"Total Findings: {risk['total_findings']}")
    print(f"Severity Mix  : {json.dumps(risk['severity_counts'])}")
    print(f"PDF Report    : {pdf_path}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="OS Security Assessment & Hardening Toolkit")
    parser.add_argument("--cli", action="store_true", help="Run full assessment in CLI mode and generate PDF")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Web server bind host")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Web server bind port")
    args = parser.parse_args()

    if args.cli:
        run_cli_assessment()
        return

    server = create_server(args.host, args.port)
    print(f"OS Security Assessment & Hardening Toolkit running at http://{args.host}:{args.port}")
    print(ETHICAL_NOTICE)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    main()
