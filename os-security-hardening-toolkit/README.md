# OS Security Assessment & Hardening Toolkit (Lab 4 Capstone)

An integrated Operating Systems & Security platform that collects live host telemetry, evaluates privilege escalation surfaces, simulates isolated Denial-of-Service (DoS) resilience, analyzes IoT/Mobile configurations, performs static malware triage, logs structured audit events, and exports a submission-ready PDF hardening report.

> **Ethical Notice:** Built strictly for educational use, authorized local host auditing, and defensive security hardening. DoS evaluation runs exclusively in an isolated in-memory sandbox.

## Features
- **OS & Port Telemetry (`os_monitor.py`)**: Real-time CPU, memory, disk, top processes, and listening TCP socket exposure checks.
- **Privilege Escalation Analysis (`priv_esc.py`)**: Least-privilege process check, `PATH` hijacking detection, and sensitive credential file discovery.
- **DoS Attack & Resilience Evaluation (`dos_eval.py`)**: Side-by-side simulation comparing an unprotected service queue against a token-bucket rate-limited service.
- **IoT & Mobile Security Testing (`iot_mobile.py`)**: Detects cleartext Telnet/HTTP/MQTT, hardcoded secrets, unsigned OTA updates, and insecure `AndroidManifest.xml` flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`, exported components).
- **Static Malware Triage (`malware_triage.py`)**: Computes MD5/SHA-256 hashes, Shannon entropy, extracts network/registry IOCs, and matches suspicious execution patterns.
- **Automated Hardening & PDF Report (`hardening.py`, `pdf_report.py`)**: Calculates a 0–100 Security Posture Score, prioritizes remediations, and generates a multi-page PDF report (`reports/os_security_assessment_report.pdf`).

## Quick Start

```bash
pip install -r requirements.txt
```

### Run the Web Dashboard
```bash
python run.py
```
Open `http://127.0.0.1:8080` in your browser, explore the modules, and click **Export PDF Report**.

### Run in CLI Mode (Generates PDF Directly)
```bash
python run.py --cli
```

### Run Tests
```bash
python -m unittest discover -s tests -v
```
