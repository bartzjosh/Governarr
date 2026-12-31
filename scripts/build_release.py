"""Build a reproducible Unraid ZIP and SHA-256 digest from audited source."""
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.search(r'^VERSION\s*=\s*"([^"]+)"', (ROOT / "companion.py").read_text("utf-8"), re.M).group(1)
OUTPUT = ROOT / "dist"
EXCLUDED = {".github", ".git", ".venv", "venv", "dist", "__pycache__", ".pytest_cache", "node_modules"}
if len(sys.argv) > 1 and sys.argv[1].removeprefix("v") != VERSION:
    raise SystemExit("Release tag and application VERSION do not match")
subprocess.run([sys.executable, str(ROOT / "scripts" / "check_public_release.py")], check=True)

OUTPUT.mkdir(exist_ok=True)
archive = OUTPUT / f"Governarr_Unraid_v{VERSION}.zip"
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
    for path in sorted(ROOT.rglob("*")):
        relative = path.relative_to(ROOT)
        if not path.is_file() or any(part in EXCLUDED for part in relative.parts):
            continue
        # Fixed metadata makes archives consistent between builds.
        info = zipfile.ZipInfo(f"governarr-v{VERSION}/{relative.as_posix()}", (2020, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = ((0o755 if path.suffix == ".sh" else 0o644) & 0xFFFF) << 16
        bundle.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
with zipfile.ZipFile(archive) as bundle:
    if bundle.testzip() is not None:
        raise SystemExit("ZIP integrity check failed")
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix(".zip.sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
print(f"{archive.name}: {digest}")
