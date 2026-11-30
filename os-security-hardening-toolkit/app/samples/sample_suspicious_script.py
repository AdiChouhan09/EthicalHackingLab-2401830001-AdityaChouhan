"""Benign educational sample containing static IOC patterns for malware triage testing."""

# Simulated C2 URL and IP (RFC 5737 documentation range)
C2_URL = "http://198.51.100.42:8080/beacon"
FALLBACK_HOST = "http://203.0.113.10/stage2.bin"

# Simulated persistence registry key string
PERSISTENCE_KEY = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"

# Simulated obfuscated loader patterns (non-executing)
ENCODED_STUB = "cHJpbnQoJ2VkdWNhdGlvbmFsX3NhbXBsZScp"

def simulated_stub():
    # Static pattern markers: base64.b64decode / eval / powershell
    hint_1 = "base64.b64decode"
    hint_2 = "powershell -EncodedCommand"
    hint_3 = "eval(payload)"
    return (hint_1, hint_2, hint_3)
