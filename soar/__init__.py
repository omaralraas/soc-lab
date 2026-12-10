"""Custom SOAR for the SOC lab: webhooks in, cases + playbooks + a small web console out."""
from pathlib import Path

SOAR_DIR = Path(__file__).resolve().parent
STATE = SOAR_DIR / "state"
PLAYBOOKS = SOAR_DIR / "playbooks"
