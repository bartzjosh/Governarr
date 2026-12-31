"""Fail closed on common accidental public-release leaks.

This lightweight guard complements, not replaces, a full secret scanner
and human code review. It reports only file names and rule IDs, never values.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "node_modules"}
FORBIDDEN_DIRS = {"state", "vault-key", "backups", ".upgrade-backups", "tls"}
BINARY_ASSETS = {".png", ".ico", ".jpg", ".jpeg", ".webp"}
FORBIDDEN_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".crt", ".db", ".sqlite", ".sqlite3", ".bak", ".log", ".zip"}
PATTERNS = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "credential-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{20,})"),
    "real-webhook": re.compile(r"https://(?:discord(?:app)?\.com/api/webhooks/\d{8,}/[A-Za-z0-9_-]{20,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"),
}


def check():
    issues = []
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if not path.is_file():
            continue
        if (any(part in FORBIDDEN_DIRS or part.endswith("-vault-key") for part in relative.parts[:-1])
            or path.suffix.lower() in FORBIDDEN_SUFFIXES
            or (path.name.startswith(".env") and path.name != ".env.example")
            or relative.as_posix() == "agent/config.json"):
            issues.append((relative, "runtime-or-secret-file"))
            continue
        if path.suffix.lower() in BINARY_ASSETS:
            # Screenshot and icon assets must separately receive visual review.
            continue
        try:
            value = path.read_text(encoding="utf-8")
        except UnicodeError:
            issues.append((relative, "unexpected-binary"))
            continue
        for name, pattern in PATTERNS.items():
            if pattern.search(value):
                issues.append((relative, name))
        if path.name == ".env.example":
            for line in value.splitlines():
                key, separator, setting = line.partition("=")
                if separator and re.search(r"(?:_TOKEN|_PASSWORD|_API_KEY|_WEBHOOK_URL)$", key):
                    if setting.strip() and setting.strip() != "CHANGE_ME_16_CHARACTERS":
                        issues.append((relative, "non-placeholder-example-credential"))
                if separator and (key.endswith(("_URL", "_HOST_PATH", "_MOUNTPOINT", "_DISK_DEVICE", "_NODE_NAME")) or key == "SMB_SHARE_MATCH"):
                    if setting.strip():
                        issues.append((relative, "configured-deployment-example"))
    if issues:
        for relative, reason in issues:
            print(f"FAIL: {relative.as_posix()} — {reason}", file=sys.stderr)
        return 1
    print("Public-release hygiene checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(check())
