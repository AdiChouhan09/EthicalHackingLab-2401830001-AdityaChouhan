"""IoT firmware/configuration and Mobile AndroidManifest security analyzer."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from app.config import SAMPLES_DIR
from app.logger import audit_logger
from app.models import Finding, ModuleReport

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.READ_EXTERNAL_STORAGE",
}
WEAK_PASSWORDS = {"admin", "password", "password123", "123456", "root", "default"}


def analyze_iot_config(raw_json: str, source_name: str = "iot_config.json") -> list[Finding]:
    """Inspect IoT device configuration JSON for insecure services, credentials, and OTA gaps."""
    findings: list[Finding] = []
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return [
            Finding(
                id="IOT-PARSE-ERR",
                module="iot_mobile",
                title="Invalid IoT Configuration JSON",
                severity="LOW",
                description=f"Could not parse {source_name}: {exc}",
                evidence=source_name,
                remediation="Provide valid JSON device configuration.",
                cvss_estimate=0.0,
                category="IoT Security",
            )
        ]

    services = data.get("services", {})
    if services.get("telnet", {}).get("enabled"):
        findings.append(
            Finding(
                id="IOT-TELNET-ENABLED",
                module="iot_mobile",
                title="IoT Device Has Cleartext Telnet Enabled",
                severity="CRITICAL",
                description="Telnet transmits credentials and shell commands in plaintext.",
                evidence=f"{source_name}: services.telnet.enabled = true (port {services['telnet'].get('port', 23)})",
                remediation="Disable Telnet and enforce key-authenticated SSH.",
                cvss_estimate=9.1,
                category="IoT Security",
            )
        )

    http_admin = services.get("http_admin", {})
    if http_admin.get("enabled") and not http_admin.get("tls", False):
        findings.append(
            Finding(
                id="IOT-HTTP-NOTLS",
                module="iot_mobile",
                title="IoT Admin Interface Exposed Over Unencrypted HTTP",
                severity="HIGH",
                description="Administrative panel lacks TLS encryption, exposing session tokens on LAN/WAN.",
                evidence=f"{source_name}: http_admin.tls = false",
                remediation="Enforce HTTPS with TLS 1.2+ and redirect/disable port 80.",
                cvss_estimate=7.4,
                category="IoT Security",
            )
        )

    mqtt = services.get("mqtt", {})
    if mqtt.get("enabled") and (not mqtt.get("tls", False) or mqtt.get("anonymous_access", False)):
        findings.append(
            Finding(
                id="IOT-MQTT-INSECURE",
                module="iot_mobile",
                title="Insecure MQTT Broker Configuration",
                severity="HIGH",
                description="MQTT broker allows anonymous access or lacks TLS transport security.",
                evidence=f"{source_name}: mqtt={mqtt}",
                remediation="Enable MQTTS (port 8883) with client certificates or strong token auth.",
                cvss_estimate=7.5,
                category="IoT Security",
            )
        )

    auth = data.get("auth", {})
    pwd = str(auth.get("default_password", "")).lower()
    if pwd in WEAK_PASSWORDS or auth.get("api_token"):
        findings.append(
            Finding(
                id="IOT-HARDCODED-CREDS",
                module="iot_mobile",
                title="Default Password or Hardcoded API Token in IoT Config",
                severity="CRITICAL",
                description="Default credentials and hardcoded tokens are primary targets for IoT botnets.",
                evidence=f"{source_name}: default_username={auth.get('default_username')}, hardcoded_token_present={bool(auth.get('api_token'))}",
                remediation="Force unique per-device credential provisioning and store secrets in secure hardware/TPM.",
                cvss_estimate=9.4,
                category="IoT Security",
            )
        )

    ota = data.get("ota_updates", {})
    if not ota.get("signed_firmware_required", True):
        findings.append(
            Finding(
                id="IOT-UNSIGNED-OTA",
                module="iot_mobile",
                title="Unsigned OTA Firmware Updates Permitted",
                severity="HIGH",
                description="Without cryptographic signature verification, attackers can flash malicious firmware.",
                evidence=f"{source_name}: signed_firmware_required = false",
                remediation="Enforce asymmetric signature verification (e.g., ECDSA/Ed25519) before applying OTA images.",
                cvss_estimate=8.1,
                category="IoT Security",
            )
        )

    return findings


def analyze_android_manifest(raw_xml: str, source_name: str = "AndroidManifest.xml") -> list[Finding]:
    """Inspect AndroidManifest.xml for debuggable flags, cleartext traffic, and exported components."""
    findings: list[Finding] = []
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        return [
            Finding(
                id="MOB-PARSE-ERR",
                module="iot_mobile",
                title="Invalid AndroidManifest XML",
                severity="LOW",
                description=f"Could not parse {source_name}: {exc}",
                evidence=source_name,
                remediation="Provide valid AndroidManifest.xml content.",
                cvss_estimate=0.0,
                category="Mobile Security",
            )
        ]

    app_el = root.find("application")
    if app_el is not None:
        if app_el.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            findings.append(
                Finding(
                    id="MOB-DEBUGGABLE",
                    module="iot_mobile",
                    title="Android App Built With android:debuggable='true'",
                    severity="HIGH",
                    description="Debuggable production apps allow attackers to attach debuggers and inspect memory.",
                    evidence=f"{source_name}: android:debuggable='true'",
                    remediation="Set android:debuggable='false' in release builds.",
                    cvss_estimate=7.1,
                    category="Mobile Security",
                )
            )
        if app_el.attrib.get(f"{ANDROID_NS}allowBackup") == "true":
            findings.append(
                Finding(
                    id="MOB-ALLOW-BACKUP",
                    module="iot_mobile",
                    title="Application Data Backup Enabled (allowBackup='true')",
                    severity="MEDIUM",
                    description="ADB backup can extract sensitive app preferences and local databases.",
                    evidence=f"{source_name}: android:allowBackup='true'",
                    remediation="Set android:allowBackup='false' or configure strict backup rules.",
                    cvss_estimate=5.3,
                    category="Mobile Security",
                )
            )
        if app_el.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            findings.append(
                Finding(
                    id="MOB-CLEARTEXT",
                    module="iot_mobile",
                    title="Cleartext HTTP Traffic Permitted (usesCleartextTraffic='true')",
                    severity="HIGH",
                    description="App permits unencrypted HTTP connections vulnerable to MITM interception.",
                    evidence=f"{source_name}: android:usesCleartextTraffic='true'",
                    remediation="Set usesCleartextTraffic='false' and enforce Network Security Config with TLS.",
                    cvss_estimate=7.4,
                    category="Mobile Security",
                )
            )

        exported_components: list[str] = []
        for tag in ("activity", "service", "receiver", "provider"):
            for comp in app_el.findall(tag):
                if comp.attrib.get(f"{ANDROID_NS}exported") == "true":
                    name = comp.attrib.get(f"{ANDROID_NS}name", tag)
                    exported_components.append(f"{tag}:{name}")
        if exported_components:
            findings.append(
                Finding(
                    id="MOB-EXPORTED-COMP",
                    module="iot_mobile",
                    title="Exported Android Components Without Permission Guards",
                    severity="MEDIUM",
                    description="Exported activities/services can be invoked by arbitrary third-party apps.",
                    evidence=f"Exported: {', '.join(exported_components)}",
                    remediation="Set android:exported='false' or enforce custom signature-level permissions.",
                    cvss_estimate=5.9,
                    category="Mobile Security",
                )
            )

    dangerous_found: list[str] = []
    for perm in root.findall("uses-permission"):
        pname = perm.attrib.get(f"{ANDROID_NS}name", "")
        if pname in DANGEROUS_PERMISSIONS:
            dangerous_found.append(pname.split(".")[-1])

    if dangerous_found:
        findings.append(
            Finding(
                id="MOB-DANGEROUS-PERMS",
                module="iot_mobile",
                title="High-Risk Mobile Permissions Requested",
                severity="MEDIUM",
                description="App requests sensitive permissions; verify least-privilege justification.",
                evidence=f"Permissions: {', '.join(dangerous_found)}",
                remediation="Remove unused permissions and request runtime consent only when needed.",
                cvss_estimate=4.8,
                category="Mobile Security",
            )
        )

    return findings


def run_iot_mobile_audit(
    iot_json: str | None = None,
    manifest_xml: str | None = None,
) -> ModuleReport:
    """Run IoT and Mobile security analysis using provided payloads or built-in samples."""
    iot_source = "uploaded_iot_config.json" if iot_json else "sample_iot_config.json"
    mob_source = "uploaded_AndroidManifest.xml" if manifest_xml else "sample_android_manifest.xml"

    if not iot_json:
        iot_json = (SAMPLES_DIR / "sample_iot_config.json").read_text(encoding="utf-8")
    if not manifest_xml:
        manifest_xml = (SAMPLES_DIR / "sample_android_manifest.xml").read_text(encoding="utf-8")

    iot_findings = analyze_iot_config(iot_json, iot_source)
    mob_findings = analyze_android_manifest(manifest_xml, mob_source)
    all_findings = iot_findings + mob_findings

    metrics: dict[str, Any] = {
        "iot_source": iot_source,
        "mobile_source": mob_source,
        "iot_findings_count": len(iot_findings),
        "mobile_findings_count": len(mob_findings),
        "total_findings": len(all_findings),
    }

    audit_logger.log("iot_mobile", "INFO", "Completed IoT & Mobile security analysis", metrics)

    return ModuleReport(
        module="iot_mobile",
        status="completed",
        summary=f"Found {len(iot_findings)} IoT issues and {len(mob_findings)} Mobile issues.",
        metrics=metrics,
        findings=all_findings,
    )
