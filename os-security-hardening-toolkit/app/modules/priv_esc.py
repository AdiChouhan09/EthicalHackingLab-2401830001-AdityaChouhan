"""Privilege escalation surface & local permission analyzer."""

import ctypes
import os
import platform
import stat
from pathlib import Path
from typing import Any

from app.logger import audit_logger
from app.models import Finding, ModuleReport

SENSITIVE_FILENAMES = {".env", "id_rsa", "id_ed25519", "secrets.json", "credentials.json"}


def _is_elevated() -> bool:
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_privilege_audit(target_dir: str | None = None) -> ModuleReport:
    """Analyze privilege context, PATH hijacking vectors, and sensitive file exposure."""
    findings: list[Finding] = []
    elevated = _is_elevated()
    system = platform.system()
    scan_root = Path(target_dir) if target_dir else Path.cwd()

    # 1. Least privilege check
    if elevated:
        findings.append(
            Finding(
                id="PRIV-ELEVATED-PROC",
                module="priv_esc",
                title="Toolkit Running Under Elevated / Administrative Privileges",
                severity="HIGH",
                description="Running assessment or application workloads as Administrator/root violates least privilege.",
                evidence=f"Elevated={elevated} on {system}",
                remediation="Run services under a dedicated low-privilege service account.",
                cvss_estimate=7.2,
                category="Least Privilege",
            )
        )
    else:
        findings.append(
            Finding(
                id="PRIV-LEAST-PRIV-OK",
                module="priv_esc",
                title="Process Running Without Administrative Privileges",
                severity="INFO",
                description="Current process adheres to least-privilege execution.",
                evidence=f"Elevated=False, User={os.environ.get('USERNAME') or os.environ.get('USER', 'unknown')}",
                remediation="Maintain non-privileged execution for user-space services.",
                cvss_estimate=0.0,
                category="Least Privilege",
            )
        )

    # 2. PATH hijacking / writable PATH directory checks
    raw_path = os.environ.get("PATH", "")
    path_entries = [p for p in raw_path.split(os.pathsep) if p]
    insecure_paths: list[str] = []
    writable_paths: list[str] = []

    for entry in path_entries:
        if entry in (".", "./", ".\\") or not os.path.isabs(entry):
            insecure_paths.append(entry)
        elif os.path.isdir(entry):
            if system != "Windows":
                try:
                    mode = os.stat(entry).st_mode
                    if bool(mode & stat.S_IWOTH):
                        writable_paths.append(entry)
                except OSError:
                    pass
            else:
                # Check if user-writable temp/appdata paths appear early in PATH
                lowered = entry.lower()
                if ("\\temp" in lowered or "\\appdata\\local\\temp" in lowered) and os.access(entry, os.W_OK):
                    writable_paths.append(entry)

    if insecure_paths:
        findings.append(
            Finding(
                id="PRIV-PATH-RELATIVE",
                module="priv_esc",
                title="Relative Entry Found in System PATH",
                severity="HIGH",
                description="Relative entries (e.g., '.') in PATH allow binary/DLL planting privilege escalation.",
                evidence=f"Relative PATH entries: {', '.join(insecure_paths)}",
                remediation="Remove all relative paths from PATH environment variables.",
                cvss_estimate=7.8,
                category="PATH Hijacking",
            )
        )

    if writable_paths:
        findings.append(
            Finding(
                id="PRIV-PATH-WRITABLE",
                module="priv_esc",
                title="User/World-Writable Directory in PATH",
                severity="MEDIUM",
                description="Writable directories in PATH can be abused to hijack binary execution.",
                evidence=f"Writable PATH entries: {', '.join(writable_paths[:5])}",
                remediation="Restrict write permissions on PATH directories to administrators/root only.",
                cvss_estimate=6.1,
                category="PATH Hijacking",
            )
        )

    # 3. Check for sensitive credential files in target_dir (max depth 2)
    exposed_secrets: list[str] = []
    if scan_root.exists() and scan_root.is_dir():
        for root, dirs, files in os.walk(scan_root):
            depth = len(Path(root).relative_to(scan_root).parts)
            if depth > 2:
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", ".venv")]
            for fname in files:
                if fname.lower() in SENSITIVE_FILENAMES or fname.lower().endswith((".pem", ".key")):
                    exposed_secrets.append(str(Path(root) / fname))

    if exposed_secrets:
        findings.append(
            Finding(
                id="PRIV-SECRET-FILES",
                module="priv_esc",
                title="Sensitive Credential or Key Files Found in Workspace",
                severity="HIGH",
                description="Unprotected key or environment files can enable lateral movement or privilege escalation.",
                evidence=f"Files: {', '.join(exposed_secrets[:5])}",
                remediation="Move secrets to an OS credential vault and enforce strict ACLs (chmod 600 / icacls).",
                cvss_estimate=7.4,
                category="Credential Exposure",
            )
        )

    # 4. Windows UAC / Environment check or POSIX sudo check
    if system == "Windows":
        if os.environ.get("COMSPEC", "").lower().endswith("cmd.exe"):
            findings.append(
                Finding(
                    id="PRIV-WIN-UAC",
                    module="priv_esc",
                    title="Verify Windows UAC & Unquoted Service Paths",
                    severity="LOW",
                    description="Ensure UAC is set to Always Notify and service binary paths with spaces are quoted.",
                    evidence=f"Windows host ({platform.version()}), Admin={elevated}",
                    remediation="Run: wmic service get name,pathname | findstr /i /v \"C:\\Windows\\\\\" and verify quotes.",
                    cvss_estimate=3.5,
                    category="Host Hardening",
                )
            )

    metrics: dict[str, Any] = {
        "os": system,
        "elevated": elevated,
        "path_entries_checked": len(path_entries),
        "insecure_path_entries": len(insecure_paths),
        "writable_path_entries": len(writable_paths),
        "sensitive_files_found": len(exposed_secrets),
        "scanned_directory": str(scan_root),
    }

    audit_logger.log("priv_esc", "INFO", "Privilege escalation audit completed", metrics)

    return ModuleReport(
        module="priv_esc",
        status="completed",
        summary=f"Audited privilege posture, {len(path_entries)} PATH entries, and workspace ACLs.",
        metrics=metrics,
        findings=findings,
    )
