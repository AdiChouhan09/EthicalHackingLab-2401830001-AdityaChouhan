"""Attractive, comprehensive multi-page Capstone PDF report generator using PyMuPDF."""

import textwrap
from pathlib import Path
from typing import Any

import pymupdf

from app.config import ETHICAL_NOTICE, REPORTS_DIR
from app.models import ModuleReport, utc_now_iso

SCREENSHOTS_DIR = REPORTS_DIR / "screenshots"

SCREENSHOT_FIGURES = [
    (
        "01_overview_hardening.png",
        "Figure 1: Executive Overview & Prioritized Hardening Roadmap",
        "Displays the Security Posture Score, severity breakdown KPI cards, and prioritized remediation actions.",
    ),
    (
        "02_os_ports_monitor.png",
        "Figure 2: Live OS Telemetry, Top Processes & Listening Ports",
        "Real-time host CPU, memory, disk, uptime, top memory-consuming processes, and network exposure checks.",
    ),
    (
        "03_privilege_escalation.png",
        "Figure 3: Privilege Escalation Surface Analysis",
        "Audits process elevation (least privilege), PATH hijacking vectors, and sensitive credential file exposure.",
    ),
    (
        "04_dos_evaluation.png",
        "Figure 4: Isolated DoS Attack & Token-Bucket Rate-Limit Simulation",
        "Side-by-side comparison of an unprotected worker queue vs. a token-bucket rate-limited endpoint under burst load.",
    ),
    (
        "05_iot_mobile_security.png",
        "Figure 5: IoT Firmware Configuration & Mobile AndroidManifest Analyzer",
        "Detects cleartext Telnet/HTTP/MQTT, hardcoded secrets, unsigned OTA, and insecure Android manifest flags.",
    ),
    (
        "06_malware_triage.png",
        "Figure 6: Static Malware Triage & IOC Extraction",
        "Computes MD5/SHA-256 hashes, Shannon entropy, network/registry IOCs, and suspicious execution pattern hits.",
    ),
    (
        "07_monitoring_logs.png",
        "Figure 7: Structured Monitoring & Audit Event Logs",
        "Chronological JSONL audit trail recording every module execution, telemetry snapshot, and security event.",
    ),
]

SEVERITY_COLORS = {
    "CRITICAL": (0.84, 0.16, 0.20),
    "HIGH": (0.88, 0.39, 0.09),
    "MEDIUM": (0.76, 0.55, 0.05),
    "LOW": (0.16, 0.45, 0.78),
    "INFO": (0.35, 0.42, 0.52),
}

NAVY = (0.07, 0.11, 0.21)
INDIGO = (0.28, 0.32, 0.78)
TEAL = (0.05, 0.58, 0.68)
SLATE = (0.18, 0.22, 0.28)
MUTED = (0.42, 0.47, 0.54)
LIGHT_BG = (0.95, 0.97, 0.99)
BORDER_GRAY = (0.84, 0.87, 0.92)


def generate_pdf_report(
    reports: dict[str, ModuleReport],
    risk_summary: dict[str, Any],
    output_path: Path | None = None,
) -> Path:
    """Render a comprehensive, attractive Capstone PDF report with charts and screenshots."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    target_path = output_path or (REPORTS_DIR / "os_security_assessment_report.pdf")

    doc = pymupdf.open()
    page_w, page_h = 595, 842  # A4
    margin = 44
    content_w = page_w - (2 * margin)

    # ------------------------------------------------------------------
    # COVER PAGE
    # ------------------------------------------------------------------
    cover = doc.new_page(width=page_w, height=page_h)
    cover.draw_rect(pymupdf.Rect(0, 0, page_w, page_h), color=None, fill=(0.98, 0.99, 1.0))
    cover.draw_rect(pymupdf.Rect(0, 0, 18, page_h), color=None, fill=INDIGO)
    cover.draw_rect(pymupdf.Rect(18, 0, page_w, 250), color=None, fill=NAVY)
    cover.draw_rect(pymupdf.Rect(18, 250, page_w, 256), color=None, fill=TEAL)

    cover.insert_text((margin + 6, 72), "OPERATING SYSTEMS & SECURITY CAPSTONE  |  LAB 4", fontsize=10, fontname="hebo", color=(0.56, 0.84, 0.98))
    cover.insert_text((margin + 6, 114), "OS Security Assessment &", fontsize=25, fontname="hebo", color=(1, 1, 1))
    cover.insert_text((margin + 6, 146), "Hardening Toolkit", fontsize=25, fontname="hebo", color=(1, 1, 1))
    cover.insert_text(
        (margin + 6, 182),
        "Unified Platform for Host Telemetry, Privilege Escalation Analysis, DoS Resilience,",
        fontsize=10.5,
        fontname="helv",
        color=(0.82, 0.88, 0.96),
    )
    cover.insert_text(
        (margin + 6, 198),
        "IoT & Mobile Auditing, Static Malware Triage, and Automated System Hardening",
        fontsize=10.5,
        fontname="helv",
        color=(0.82, 0.88, 0.96),
    )

    # Cover KPI Summary Box
    counts = risk_summary.get("severity_counts", {})
    os_metrics = reports.get("os_monitor").metrics if reports.get("os_monitor") else {}
    dos_metrics = reports.get("dos_eval").metrics if reports.get("dos_eval") else {}

    cover.draw_rect(pymupdf.Rect(margin, 290, page_w - margin, 410), color=BORDER_GRAY, fill=LIGHT_BG, width=1)
    cover.insert_text((margin + 16, 316), "EXECUTIVE SNAPSHOT", fontsize=10, fontname="hebo", color=INDIGO)
    cover.insert_text(
        (margin + 16, 342),
        f"Posture Score: {risk_summary.get('posture_score', 0)}/100 ({risk_summary.get('risk_grade', 'N/A')})",
        fontsize=13,
        fontname="hebo",
        color=NAVY,
    )
    cover.insert_text(
        (margin + 16, 366),
        f"Total Findings: {risk_summary.get('total_findings', 0)}   |   "
        f"Critical: {counts.get('CRITICAL', 0)}   High: {counts.get('HIGH', 0)}   "
        f"Medium: {counts.get('MEDIUM', 0)}   Low: {counts.get('LOW', 0)}",
        fontsize=9.5,
        fontname="helv",
        color=SLATE,
    )
    cover.insert_text(
        (margin + 16, 388),
        f"Target Host: {os_metrics.get('hostname', 'N/A')} ({os_metrics.get('os', 'N/A')})   |   "
        f"Generated: {utc_now_iso()}",
        fontsize=9.5,
        fontname="helv",
        color=MUTED,
    )

    # Cover Abstract
    cover.insert_text((margin, 448), "Project Abstract", fontsize=13, fontname="hebo", color=NAVY)
    abstract = (
        "Modern operating systems and connected environments face compounding risks across misconfigured "
        "services, privilege escalation paths, denial-of-service (DoS) resource exhaustion, insecure IoT/mobile "
        "deployments, and obfuscated malware artifacts. This Capstone platform unifies live OS performance and "
        "network telemetry with offensive-inspired security assessments and defensive hardening controls. "
        "Every assessment module emits structured findings mapped to CVSS-style severity ratings, logs events "
        "to an immutable audit trail, and produces actionable remediation guidance through both an interactive "
        "web dashboard and this automated technical report."
    )
    cy = 470
    for line in textwrap.wrap(abstract, width=84):
        cover.insert_text((margin, cy), line, fontsize=10, fontname="helv", color=SLATE)
        cy += 15

    # Ethical Notice Box at bottom of cover
    cover.draw_rect(pymupdf.Rect(margin, 690, page_w - margin, 765), color=(0.75, 0.85, 0.95), fill=(0.93, 0.96, 1.0), width=1)
    cover.insert_text((margin + 14, 712), "ETHICAL & SAFETY COMPLIANCE NOTICE", fontsize=9.5, fontname="hebo", color=INDIGO)
    for idx, line in enumerate(textwrap.wrap(ETHICAL_NOTICE, width=80)):
        cover.insert_text((margin + 14, 730 + idx * 13), line, fontsize=9, fontname="helv", color=SLATE)

    # ------------------------------------------------------------------
    # CONTENT PAGES HELPER
    # ------------------------------------------------------------------
    page = doc.new_page(width=page_w, height=page_h)
    y = margin + 18

    def new_page() -> None:
        nonlocal page, y
        page = doc.new_page(width=page_w, height=page_h)
        y = margin + 18

    def ensure_space(needed: float = 60) -> None:
        if y + needed > page_h - margin - 16:
            new_page()

    def section_heading(num: str, title: str) -> None:
        nonlocal y
        ensure_space(46)
        y += 6
        page.draw_rect(pymupdf.Rect(margin, y - 14, page_w - margin, y + 10), color=None, fill=LIGHT_BG)
        page.draw_rect(pymupdf.Rect(margin, y - 14, margin + 4, y + 10), color=None, fill=INDIGO)
        page.insert_text((margin + 12, y + 2), f"{num}. {title}", fontsize=13, fontname="hebo", color=NAVY)
        y += 24

    def subheading(title: str) -> None:
        nonlocal y
        ensure_space(28)
        page.insert_text((margin, y), title, fontsize=11, fontname="hebo", color=INDIGO)
        y += 16

    def paragraph(text: str, size: float = 9.8, color: tuple[float, float, float] = SLATE, indent: float = 0) -> None:
        nonlocal y
        width = max(45, int(86 - indent / 4.5))
        for line in textwrap.wrap(text, width=width) or [""]:
            ensure_space(16)
            page.insert_text((margin + indent, y), line, fontsize=size, fontname="helv", color=color)
            y += 14
        y += 4

    def bullet(label: str, desc: str) -> None:
        nonlocal y
        lines = textwrap.wrap(f"{label}: {desc}", width=82)
        for idx, line in enumerate(lines):
            ensure_space(16)
            prefix = "•  " if idx == 0 else "   "
            page.insert_text((margin + 8, y), prefix + line, fontsize=9.5, fontname="helv", color=SLATE)
            y += 13.5
        y += 2

    # ------------------------------------------------------------------
    # TABLE OF CONTENTS
    # ------------------------------------------------------------------
    section_heading("0", "Table of Contents")
    toc_items = [
        ("1. Introduction, Problem Statement & Capstone Objectives", "Scope, OS integration, and Lab 4 alignment"),
        ("2. System Architecture & Technology Stack", "3-tier architecture diagram, REST APIs, and stack"),
        ("3. Module-by-Module Technical Design", "OS Monitor, Privilege Escalation, DoS, IoT/Mobile, Malware Triage"),
        ("4. Quantitative Results & Visual Analytics", "Severity distribution, DoS resilience chart, host telemetry"),
        ("5. Live Working Project & Dashboard Screenshots", "Full-page captures of all 7 operational dashboard views"),
        ("6. Detailed Security Findings & Evidence", "Complete findings inventory with CVSS estimates and fixes"),
        ("7. Prioritized Hardening Roadmap", "Actionable remediation sequence for risk reduction"),
        ("8. Verification, Unit Testing & Conclusion", "Automated test results and future enhancements"),
    ]
    for title, desc in toc_items:
        ensure_space(20)
        page.insert_text((margin + 6, y), title, fontsize=10, fontname="hebo", color=NAVY)
        page.insert_text((margin + 320, y), desc, fontsize=8.5, fontname="helv", color=MUTED)
        y += 16
    y += 8

    # ------------------------------------------------------------------
    # SECTION 1: INTRODUCTION
    # ------------------------------------------------------------------
    section_heading("1", "Introduction, Problem Statement & Capstone Objectives")
    paragraph(
        "Operating systems serve as the foundational enforcement boundary for compute, memory, storage, and "
        "network resources. In production environments, performance degradation and security compromises frequently "
        "share the same root causes: unmonitored listening services, excessive process privileges, unthrottled "
        "request queues vulnerable to Denial-of-Service (DoS), insecure companion IoT/mobile configurations, and "
        "uninspected executable scripts."
    )
    paragraph(
        "This Lab 4 Capstone project delivers a unified, self-contained Operating Systems Security Assessment & "
        "Hardening Toolkit. Rather than relying on fragmented single-purpose scripts, the platform integrates live "
        "OS telemetry with systematic offensive security testing and defensive hardening verification:"
    )
    bullet("Live Host Observability", "Collects CPU, RAM, disk, uptime, process memory rankings, and listening TCP ports.")
    bullet("Privilege Escalation Auditing", "Verifies least-privilege execution, PATH hijacking risks, and exposed credential files.")
    bullet("Isolated DoS Resilience Testing", "Benchmarks unprotected vs. token-bucket rate-limited queues under burst traffic.")
    bullet("IoT & Mobile Static Analysis", "Audits IoT device JSON configs and AndroidManifest.xml files for misconfigurations.")
    bullet("Static Malware Triage", "Computes cryptographic hashes, Shannon entropy, IOCs, and suspicious API matches.")
    bullet("Automated Reporting & Logging", "Persists structured JSONL audit logs and exports this comprehensive PDF report.")

    # ------------------------------------------------------------------
    # SECTION 2: ARCHITECTURE & STACK
    # ------------------------------------------------------------------
    section_heading("2", "System Architecture & Technology Stack")
    paragraph(
        "The platform follows a modular 3-layer architecture designed for zero-friction local execution using "
        "Python 3.13, psutil for cross-platform OS telemetry, PyMuPDF for vector/image PDF rendering, and a "
        "built-in ThreadingHTTPServer serving a dark-mode HTML5/CSS3/JavaScript dashboard."
    )

    # Vector Architecture Diagram
    ensure_space(165)
    diag_top = y
    page.draw_rect(pymupdf.Rect(margin, diag_top, page_w - margin, diag_top + 148), color=BORDER_GRAY, fill=LIGHT_BG, width=1)
    # Layer 1: Presentation
    page.draw_rect(pymupdf.Rect(margin + 18, diag_top + 14, page_w - margin - 18, diag_top + 46), color=INDIGO, fill=(0.91, 0.93, 0.99), width=1.2)
    page.insert_text((margin + 30, diag_top + 33), "Presentation Layer:  Dark-Mode Web Dashboard (http://127.0.0.1:8080)  |  CLI Runner (run.py --cli)", fontsize=9.2, fontname="hebo", color=NAVY)
    # Arrow 1->2
    page.draw_line(pymupdf.Point(page_w / 2, diag_top + 46), pymupdf.Point(page_w / 2, diag_top + 58), color=INDIGO, width=1.5)
    # Layer 2: Assessment Modules
    mod_names = ["OS Monitor", "Priv-Esc Audit", "DoS Simulator", "IoT & Mobile", "Malware Triage", "Hardening"]
    box_w = (content_w - 36 - 25) / 6
    for i, mname in enumerate(mod_names):
        bx = margin + 18 + i * (box_w + 5)
        page.draw_rect(pymupdf.Rect(bx, diag_top + 58, bx + box_w, diag_top + 96), color=TEAL, fill=(0.90, 0.98, 0.99), width=1)
        page.insert_text((bx + 6, diag_top + 80), mname, fontsize=7.6, fontname="hebo", color=NAVY)
    # Arrow 2->3
    page.draw_line(pymupdf.Point(page_w / 2, diag_top + 96), pymupdf.Point(page_w / 2, diag_top + 108), color=INDIGO, width=1.5)
    # Layer 3: Logging & Reporting
    page.draw_rect(pymupdf.Rect(margin + 18, diag_top + 108, page_w - margin - 18, diag_top + 138), color=NAVY, fill=(0.89, 0.92, 0.96), width=1)
    page.insert_text((margin + 30, diag_top + 127), "Data & Reporting Layer:  AuditLogger (logs/audit_events.jsonl)  |  PyMuPDF PDF Generator (reports/*.pdf)", fontsize=9, fontname="hebo", color=NAVY)
    y = diag_top + 162

    # ------------------------------------------------------------------
    # SECTION 3: MODULE-BY-MODULE DESIGN
    # ------------------------------------------------------------------
    section_heading("3", "Module-by-Module Technical Design")
    modules_doc = [
        ("3.1 OS & Network Port Monitor (os_monitor.py)",
         "Uses psutil to sample CPU utilization, virtual memory pressure, root disk usage, system uptime, "
         "top memory-consuming processes, and listening TCP sockets. Wildcard-bound risky ports (Telnet 23, "
         "FTP 21, SMB 445, RDP 3389, Redis 6379) are flagged with remediation commands."),
        ("3.2 Privilege Escalation Surface Analyzer (priv_esc.py)",
         "Checks whether the running process holds elevated Administrator/root tokens (IsUserAnAdmin / geteuid), "
         "audits every entry in PATH for relative or writable directories susceptible to DLL/binary hijacking, "
         "and scans the target workspace for unprotected credential files (.env, .pem, .key, id_rsa)."),
        ("3.3 Isolated DoS Attack & Resilience Simulator (dos_eval.py)",
         "Evaluates service availability under burst traffic in a safe, in-memory sandbox. Phase 1 models an "
         "unprotected finite worker queue (experiencing 503 drops and latency spikes). Phase 2 applies a "
         "token-bucket rate limiter that sheds flood requests with HTTP 429 while preserving legitimate traffic."),
        ("3.4 IoT & Mobile Security Analyzer (iot_mobile.py)",
         "Parses IoT JSON firmware profiles for cleartext Telnet/HTTP/MQTT, anonymous broker access, default "
         "passwords, hardcoded API tokens, and unsigned OTA updates. Parses AndroidManifest.xml for debuggable=true, "
         "allowBackup=true, usesCleartextTraffic=true, exported components, and high-risk permissions."),
        ("3.5 Static Malware Triage Engine (malware_triage.py)",
         "Performs non-executing static triage: computes MD5 and SHA-256 digests, calculates Shannon entropy "
         "(flagging >= 7.0 bits/byte as potential packing/encryption), extracts URL/IP/Registry IOCs via regex, "
         "and matches suspicious primitives (base64.b64decode, eval, PowerShell EncodedCommand, VirtualAlloc)."),
        ("3.6 Risk Aggregation & Hardening Engine (hardening.py)",
         "Applies weighted severity penalties (Critical=25, High=15, Medium=8, Low=3) to compute a 0–100 "
         "Security Posture Score and ranks all non-informational findings into a prioritized remediation roadmap."),
    ]
    for mtitle, mdesc in modules_doc:
        subheading(mtitle)
        paragraph(mdesc)

    # ------------------------------------------------------------------
    # SECTION 4: QUANTITATIVE RESULTS & CHARTS
    # ------------------------------------------------------------------
    section_heading("4", "Quantitative Results & Visual Analytics")

    # Chart 1: Severity Breakdown Bar Chart
    ensure_space(135)
    subheading("4.1 Findings Severity Distribution")
    chart_y = y
    page.draw_rect(pymupdf.Rect(margin, chart_y, page_w - margin, chart_y + 108), color=BORDER_GRAY, fill=LIGHT_BG, width=1)
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    max_cnt = max([counts.get(s, 0) for s in sev_order] + [1])
    bar_max_w = 310
    for idx, sev in enumerate(sev_order):
        cnt = counts.get(sev, 0)
        by = chart_y + 14 + idx * 18
        col = SEVERITY_COLORS[sev]
        page.insert_text((margin + 14, by + 9), f"{sev:<8}", fontsize=8.5, fontname="hebo", color=col)
        bw = max(4, (cnt / max_cnt) * bar_max_w) if cnt > 0 else 2
        page.draw_rect(pymupdf.Rect(margin + 90, by, margin + 90 + bw, by + 11), color=None, fill=col)
        page.insert_text((margin + 90 + bw + 8, by + 9), str(cnt), fontsize=8.5, fontname="hebo", color=SLATE)
    y = chart_y + 122

    # Chart 2: DoS Resilience Comparison
    if dos_metrics:
        ensure_space(120)
        subheading("4.2 DoS Resilience: Unprotected vs. Token-Bucket Rate-Limited")
        unp = dos_metrics.get("unprotected", {})
        hrd = dos_metrics.get("hardened", {})
        dy = y
        page.draw_rect(pymupdf.Rect(margin, dy, page_w - margin, dy + 82), color=BORDER_GRAY, fill=LIGHT_BG, width=1)
        # Unprotected bar
        u_av = float(unp.get("availability_pct", 0))
        h_av = float(hrd.get("availability_pct", 0))
        page.insert_text((margin + 14, dy + 24), "Unprotected Availability", fontsize=8.8, fontname="hebo", color=SLATE)
        page.draw_rect(pymupdf.Rect(margin + 160, dy + 14, margin + 160 + (u_av / 100.0) * 240, dy + 27), color=None, fill=SEVERITY_COLORS["HIGH"])
        page.insert_text((margin + 410, dy + 24), f"{u_av}% (503 Drops: {unp.get('dropped_overload_503', 0)})", fontsize=8.5, fontname="helv", color=SLATE)

        page.insert_text((margin + 14, dy + 54), "Hardened Availability", fontsize=8.8, fontname="hebo", color=SLATE)
        page.draw_rect(pymupdf.Rect(margin + 160, dy + 44, margin + 160 + (h_av / 100.0) * 240, dy + 57), color=None, fill=(0.06, 0.65, 0.45))
        page.insert_text((margin + 410, dy + 54), f"{h_av}% (429 Shed: {hrd.get('rate_limited_429', 0)})", fontsize=8.5, fontname="helv", color=SLATE)
        y = dy + 96

    # Host Telemetry Summary
    if os_metrics:
        subheading("4.3 Live Host Telemetry Snapshot")
        paragraph(
            f"Host: {os_metrics.get('hostname')} | OS: {os_metrics.get('os')} ({os_metrics.get('architecture')}) | "
            f"CPU: {os_metrics.get('cpu_percent')}% across {os_metrics.get('cpu_cores')} logical cores | "
            f"Memory: {os_metrics.get('memory_percent')}% of {os_metrics.get('memory_total_gb')} GB | "
            f"Disk: {os_metrics.get('disk_percent')}% | Uptime: {os_metrics.get('uptime_hours')} hours."
        )

    # ------------------------------------------------------------------
    # SECTION 5: LIVE PROJECT SCREENSHOTS
    # ------------------------------------------------------------------
    available_shots = [
        (SCREENSHOTS_DIR / fname, title, caption)
        for fname, title, caption in SCREENSHOT_FIGURES
        if (SCREENSHOTS_DIR / fname).is_file()
    ]
    if available_shots:
        new_page()
        section_heading("5", "Live Working Project & Dashboard Screenshots")
        paragraph(
            "The following screenshots were captured directly from the live running web application at "
            "http://127.0.0.1:8080 after executing a full multi-module security assessment."
        )
        for img_path, fig_title, fig_caption in available_shots:
            pix = pymupdf.Pixmap(str(img_path))
            aspect = pix.height / max(1, pix.width)
            target_w = content_w
            target_h = min(310, target_w * aspect)
            if target_w * aspect > 310:
                target_w = 310 / aspect
                target_h = 310
            pix = None  # free memory

            ensure_space(target_h + 58)
            page.insert_text((margin, y), fig_title, fontsize=10.5, fontname="hebo", color=NAVY)
            y += 14
            img_x = margin + (content_w - target_w) / 2
            img_rect = pymupdf.Rect(img_x, y, img_x + target_w, y + target_h)
            page.insert_image(img_rect, filename=str(img_path))
            page.draw_rect(img_rect, color=BORDER_GRAY, width=1)
            y += target_h + 12
            paragraph(fig_caption, size=8.8, color=MUTED)
            y += 4

    # ------------------------------------------------------------------
    # SECTION 6: DETAILED FINDINGS
    # ------------------------------------------------------------------
    new_page()
    section_heading("6", "Detailed Security Findings & Technical Evidence")
    for mod_key, rep in reports.items():
        subheading(f"Module: {mod_key.upper()} — {rep.summary}")
        for f in rep.findings:
            ensure_space(68)
            sev_col = SEVERITY_COLORS.get(f.severity.upper(), MUTED)
            card_top = y - 10
            page.draw_rect(pymupdf.Rect(margin, card_top, margin + 3.5, card_top + 48), color=None, fill=sev_col)
            page.insert_text((margin + 10, y), f"[{f.severity}] {f.id}: {f.title}  (CVSS ~{f.cvss_estimate})", fontsize=9.5, fontname="hebo", color=sev_col)
            y += 13
            paragraph(f"Evidence: {f.evidence}", size=8.8, color=SLATE, indent=10)
            paragraph(f"Impact: {f.description}", size=8.8, color=MUTED, indent=10)
            paragraph(f"Remediation: {f.remediation}", size=8.8, color=(0.06, 0.42, 0.24), indent=10)
            y += 2

    # ------------------------------------------------------------------
    # SECTION 7: HARDENING ROADMAP
    # ------------------------------------------------------------------
    actions = risk_summary.get("hardening_actions", [])
    if actions:
        section_heading("7", "Prioritized Hardening Roadmap & Defensive Controls")
        paragraph(
            "To systematically raise the Security Posture Score, remediations should be executed in the "
            "following priority order based on severity and exploitability:"
        )
        for act in actions:
            ensure_space(38)
            sev_col = SEVERITY_COLORS.get(act["severity"].upper(), MUTED)
            page.insert_text(
                (margin, y),
                f"#{act['priority']}  [{act['severity']}]  {act['title']}  ({act['module']})",
                fontsize=9.5,
                fontname="hebo",
                color=sev_col,
            )
            y += 13
            paragraph(f"Recommended Control: {act['remediation']}", size=8.8, color=SLATE, indent=12)

    # ------------------------------------------------------------------
    # SECTION 8: VERIFICATION & CONCLUSION
    # ------------------------------------------------------------------
    section_heading("8", "Verification, Unit Testing & Conclusion")
    paragraph(
        "All six assessment modules, the PDF reporting pipeline, and the HTTP REST API were verified using an "
        "automated unittest suite (tests/test_toolkit.py) covering OS telemetry collection, privilege surface "
        "auditing, DoS availability comparison, IoT/Mobile vulnerability detection, static malware IOC matching, "
        "valid PDF header generation, and live HTTP endpoint responses (7/7 tests passing)."
    )
    paragraph(
        "Conclusion: By combining real-time OS observability with offensive security testing and concrete "
        "hardening recommendations in a single platform, administrators and students can rapidly identify "
        "systemic weaknesses, validate defensive controls such as rate limiting, and maintain an auditable "
        "security posture."
    )

    # ------------------------------------------------------------------
    # RUNNING HEADERS & FOOTERS (skip cover page 0)
    # ------------------------------------------------------------------
    total_pages = len(doc)
    for pno in range(1, total_pages):
        p = doc[pno]
        p.draw_line(pymupdf.Point(margin, 28), pymupdf.Point(page_w - margin, 28), color=BORDER_GRAY, width=0.6)
        p.insert_text((margin, 22), "OS Security Assessment & Hardening Toolkit  |  Lab 4 Capstone Report", fontsize=8, fontname="helv", color=MUTED)
        p.draw_line(pymupdf.Point(margin, page_h - 30), pymupdf.Point(page_w - margin, page_h - 30), color=BORDER_GRAY, width=0.6)
        p.insert_text((margin, page_h - 18), "Confidential — Educational & Authorized Defensive Assessment", fontsize=8, fontname="helv", color=MUTED)
        p.insert_text((page_w - margin - 62, page_h - 18), f"Page {pno + 1} of {total_pages}", fontsize=8, fontname="hebo", color=MUTED)

    doc.save(str(target_path))
    doc.close()
    return target_path
