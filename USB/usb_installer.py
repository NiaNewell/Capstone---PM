import os, json
import base64
import getpass
from config import KDF_N, KDF_P, KDF_R
from cryptography.exceptions import InvalidTag
from crypto.crypto_utils import derive_kek, wrap, unwrap, write_json
from USB.usb_auth import find_file_usb


AAD = "usb-secret:v2"

def wrap_store_secret(secret: bytes, pin: str, usb_root: str):
    if not usb_root:
        print("USB not found.")
        return False

    usb_path = os.path.join(usb_root, "pm_install.key")

    salt = os.urandom(16)
    kek = derive_kek(pin.encode(), b"", salt, KDF_N, KDF_R, KDF_P) # PIN is the only factor here; b"" fills the unused second slot.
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
    
    usb_path, _ = find_file_usb()
    if not usb_path:
        print("USB not found.")
        return None

    try:
        with open(usb_path, "r", encoding="utf-8") as f:
            record = json.load(f)

        salt = base64.b64decode(record["salt"])
        blob = base64.b64decode(record["wrapped_secret"])
        aad = record["aad"]

        kdf = record["kdf"]
        n_, r_, p_ = kdf["n"], kdf["r"], kdf["p"]

    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        print("USB key file is missing or corrupted.")
        return None


    for attempt in range(3):
        pin = getpass.getpass("Enter USB PIN: ")
        kek = derive_kek(pin.encode(), b"", salt, n_, r_, p_) # use the values stored in the file, not config, so older USB records still open.

        try:
            return unwrap(kek, blob, aad)
        except InvalidTag:
            print("Incorrect PIN.")

    print("Too many failed attempts.")
    return None
