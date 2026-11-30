"""Application configuration and constants."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLES_DIR = Path(__file__).resolve().parent / "samples"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080

ETHICAL_NOTICE = (
    "For educational, authorized local assessment, and defensive hardening use only. "
    "DoS evaluation runs strictly against an isolated in-process/localhost sandbox."
)

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}
