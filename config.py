import os
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MASTER_JSON = os.path.join(BASE_DIR, "master.json")
VAULT_FILE = os.path.join(BASE_DIR, "vault.bin")

USB_KEY_FILE = "pm_install.key"

# scrypt cost parameters. Raising n increases memory and time per derivation.
KDF_N = 2**17
KDF_R = 8
KDF_P = 1


def now_iso():
    return datetime.now(timezone.utc).isoformat()
