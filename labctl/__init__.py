"""soc-lab: local SOC analyst training lab."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
OUT = DATA / "out"
STACKS = ROOT / "stacks"
DETECTIONS = ROOT / "detections"
SAMPLES = ROOT / "samples"


def load_local_env(path: Path) -> None:
    """Personal settings from a git-ignored `.env` (KEY=VALUE lines). Real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_local_env(ROOT / ".env")
