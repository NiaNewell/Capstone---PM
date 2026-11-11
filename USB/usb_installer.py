import os, json
import base64
import getpass
from config import KDF_N, KDF_P, KDF_R, USB_KEY_FILE
from cryptography.exceptions import InvalidTag
from crypto.crypto_utils import derive_kek, wrap, unwrap, write_json
from USB.usb_auth import find_file_usb

AAD = "usb-secret:v2"


def load_usb_record(usb_path):
    """Read and validate pm_install.key. Returns a dict, or None if unusable."""
    try:
        with open(usb_path, "r", encoding="utf-8") as f:
            record = json.load(f)
        return {
            "salt": base64.b64decode(record["salt"]),
            "blob": base64.b64decode(record["wrapped_secret"]),
            "aad": record["aad"],
            # use the values stored in the file, not config, so older USB records still open
            "n": record["kdf"]["n"],
            "r": record["kdf"]["r"],
            "p": record["kdf"]["p"],
        }
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None


def unwrap_usb_secret(record, pin):
    """Pure: returns the USB secret, or None if the PIN is wrong."""
    kek = derive_kek(
        pin.encode(), b"", record["salt"], record["n"], record["r"], record["p"]
    )
    try:
        return unwrap(kek, record["blob"], record["aad"])
    except InvalidTag:
        return None


def wrap_store_secret(secret: bytes, pin: str, usb_root: str):
    if not usb_root:
        print("USB not found.")
        return False

    usb_path = os.path.join(usb_root, USB_KEY_FILE)

    salt = os.urandom(16)
    kek = derive_kek(
        pin.encode(), b"", salt, KDF_N, KDF_R, KDF_P
    )  # PIN is the only factor here; b"" fills the unused second slot.
    blob = wrap(kek, secret, AAD)

    record = {
        "version": 2,
        "kdf": {"name": "scrypt", "n": KDF_N, "r": KDF_R, "p": KDF_P},
        "salt": base64.b64encode(salt).decode(),
        "wrapped_secret": base64.b64encode(blob).decode(),
        "aad": AAD,
    }
    write_json(usb_path, record)
    return True


def read_unwrap_secret():
    """CLI wrapper: find the drive, prompt for the PIN up to 3 times."""
    usb_path, _ = find_file_usb()
    if not usb_path:
        print("USB not found.")
        return None

    record = load_usb_record(usb_path)
    if record is None:
        print("USB key file is missing or corrupted.")
        return None

    for attempt in range(3):
        pin = getpass.getpass("Enter USB PIN: ")
        secret = unwrap_usb_secret(record, pin)
        if secret is not None:
            return secret
        print("Incorrect PIN.")

    print("Too many failed attempts.")
    return None
