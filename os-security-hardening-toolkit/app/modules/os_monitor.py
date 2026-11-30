"""OS performance, listening ports, process telemetry, and baseline security checks."""

import os
import platform
import socket
import time
from typing import Any

import psutil

from app.logger import audit_logger
from app.models import Finding, ModuleReport

RISKY_PORTS = {
    21: ("FTP", "HIGH", "Unencrypted file transfer protocol exposed."),
    23: ("Telnet", "CRITICAL", "Cleartext remote shell protocol exposed."),
    135: ("MSRPC", "MEDIUM", "RPC endpoint mapper exposed on all interfaces."),
    139: ("NetBIOS", "MEDIUM", "Legacy NetBIOS session service exposed."),
    445: ("SMB", "HIGH", "SMB file sharing exposed; common lateral-movement vector."),
    3389: ("RDP", "HIGH", "Remote Desktop exposed on wildcard interface."),
    5900: ("VNC", "HIGH", "VNC remote desktop exposed without SSH tunnel."),
    6379: ("Redis", "CRITICAL", "In-memory datastore often exposed without auth."),
    27017: ("MongoDB", "HIGH", "Database port exposed on wildcard interface."),
}


def run_os_monitor() -> ModuleReport:
    """Collect live OS metrics, listening sockets, and baseline security findings."""
    findings: list[Finding] = []
    cpu_pct = psutil.cpu_percent(interval=0.15)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage(os.path.abspath(os.sep))
    boot_ts = psutil.boot_time()
    uptime_hours = round((time.time() - boot_ts) / 3600.0, 2)

    # Top 6 processes by memory
    top_procs: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            top_procs.append({
                "pid": info["pid"],
                "name": info["name"] or "unknown",
                "cpu_percent": round(info["cpu_percent"] or 0.0, 1),
                "memory_percent": round(info["memory_percent"] or 0.0, 2),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    top_procs.sort(key=lambda p: p["memory_percent"], reverse=True)
    top_procs = top_procs[:6]

    # Listening TCP ports
    listening_ports: list[dict[str, Any]] = []
    seen_ports: set[tuple[str, int]] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                ip, port = conn.laddr.ip, conn.laddr.port
                if (ip, port) in seen_ports:
                    continue
                seen_ports.add((ip, port))
                listening_ports.append({"ip": ip, "port": port, "pid": conn.pid})
                if port in RISKY_PORTS and ip in ("0.0.0.0", "::", "*"):
                    svc, sev, desc = RISKY_PORTS[port]
                    findings.append(
                        Finding(
                            id=f"OS-PORT-{port}",
                            module="os_monitor",
                            title=f"Risky Service Listening on All Interfaces: {svc} ({port})",
                            severity=sev,
                            description=desc,
                            evidence=f"TCP {ip}:{port} (PID {conn.pid})",
                            remediation=f"Bind {svc} to 127.0.0.1 or restrict port {port} via host firewall.",
                            cvss_estimate=7.5 if sev == "HIGH" else (9.0 if sev == "CRITICAL" else 5.3),
                            category="Network Exposure",
                        )
                    )
    except (psutil.AccessDenied, PermissionError, RuntimeError, OSError) as exc:
        findings.append(
            Finding(
                id="OS-NET-PERM",
                module="os_monitor",
                title="Limited Socket Enumeration Privileges",
                severity="INFO",
                description="OS or sandbox restricted full socket enumeration for this session.",
                evidence=f"psutil.net_connections() unavailable: {exc}",
                remediation="Run in a standard user/admin host session if full host port inventory is required.",
                cvss_estimate=0.0,
                category="Telemetry",
            )
        )

    if cpu_pct > 85.0:
        findings.append(
            Finding(
                id="OS-CPU-HIGH",
                module="os_monitor",
                title="High CPU Utilization Detected",
                severity="MEDIUM",
                description="Sustained CPU usage above 85% may indicate resource contention or crypto-mining/DoS.",
                evidence=f"CPU usage: {cpu_pct}%",
                remediation="Inspect top CPU processes and enforce cgroup/job-object CPU quotas.",
                cvss_estimate=4.0,
                category="Performance",
            )
        )

    if mem.percent > 85.0:
        findings.append(
            Finding(
                id="OS-MEM-HIGH",
                module="os_monitor",
                title="High Memory Pressure Detected",
                severity="MEDIUM",
                description="Memory usage exceeds 85%, increasing swap thrashing and OOM risk.",
                evidence=f"Memory usage: {mem.percent}% ({round(mem.used / (1024**3), 2)} GB used)",
                remediation="Identify memory-heavy processes and configure memory limits.",
                cvss_estimate=4.3,
                category="Performance",
            )
        )

    if disk.percent > 90.0:
        findings.append(
            Finding(
                id="OS-DISK-HIGH",
                module="os_monitor",
                title="Low Free Disk Space",
                severity="HIGH",
                description="Root volume utilization exceeds 90%, risking log truncation and service crashes.",
                evidence=f"Disk usage: {disk.percent}%",
                remediation="Rotate logs, purge temporary artifacts, and set disk quota alerts.",
                cvss_estimate=5.5,
                category="Storage",
            )
        )

    if not findings:
        findings.append(
            Finding(
                id="OS-BASELINE-OK",
                module="os_monitor",
                title="Host Resource & Port Baseline Healthy",
                severity="INFO",
                description="CPU, memory, disk, and exposed listening ports are within safe thresholds.",
                evidence=f"CPU {cpu_pct}%, RAM {mem.percent}%, Disk {disk.percent}%",
                remediation="Continue periodic baseline monitoring.",
                cvss_estimate=0.0,
                category="Baseline",
            )
        )

    metrics = {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "architecture": platform.machine(),
        "cpu_percent": cpu_pct,
        "cpu_cores": psutil.cpu_count(logical=True),
        "memory_percent": mem.percent,
        "memory_total_gb": round(mem.total / (1024**3), 2),
        "disk_percent": disk.percent,
        "uptime_hours": uptime_hours,
        "listening_ports_count": len(listening_ports),
        "listening_ports": listening_ports[:15],
        "top_processes": top_procs,
    }

    audit_logger.log("os_monitor", "INFO", f"OS monitor completed on {metrics['hostname']}", {
        "cpu": cpu_pct, "mem": mem.percent, "ports": len(listening_ports)
    })

    return ModuleReport(
        module="os_monitor",
        status="completed",
        summary=f"Collected live telemetry on {metrics['os']} ({len(findings)} findings).",
        metrics=metrics,
        findings=findings,
    )
