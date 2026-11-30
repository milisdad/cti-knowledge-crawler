"""
env.py: Pemuat berkas .env sederhana tanpa dependensi tambahan.

README meminta `cp .env.example .env` lalu mengisi NVD_API_KEY. Python
tidak membaca .env secara otomatis, jadi modul ini memuatnya ke
os.environ. Variabel yang sudah di-set di shell tidak ditimpa.
"""
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path | None = None) -> None:
    """Muat KEY=VALUE dari .env (default: .env di direktori kerja, lalu root repo)."""
    candidates = [path] if path else [Path.cwd() / ".env", REPO_ROOT / ".env"]
    for env_path in candidates:
        if env_path and env_path.is_file():
            break
    else:
        return

    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.removeprefix("export ").strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def get_nvd_api_key() -> str | None:
    """Ambil NVD_API_KEY dari lingkungan; string kosong dianggap tidak ada."""
    key = (os.getenv("NVD_API_KEY") or "").strip()
    return key or None
