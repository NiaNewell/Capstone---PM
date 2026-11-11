import json, base64, secrets, getpass, os
from auth.slots import rewrite_slots
from auth.auth import get_confirm_pass, get_confirm_pin
from crypto.crypto_utils import unwrap, derive_kek
from config import MASTER_JSON, now_iso
from USB.usb_installer import read_unwrap_secret, wrap_store_secret
from USB.usb_auth import find_usb_drive
from cryptography.exceptions import InvalidTag


def load_master():
    with open(MASTER_JSON) as f:
        return json.load(f)


def unwrap_slot(slot_name, f1, f2):
    master = load_master()
    slot = master["slots"][slot_name]
    kdf = master["kdf"]
    salt = base64.b64decode(slot["salt"])
    kek = derive_kek(f1, f2, salt, kdf["n"], kdf["r"], kdf["p"])
    try:
        return unwrap(kek, base64.b64decode(slot["wrapped_key"]), slot["aad"])
    except InvalidTag:
        return None


def unlock_lpass(recovery_key, usb_secret):
    return unwrap_slot("lost_password", recovery_key.encode(), usb_secret)


def unlock_lusb(recovery_key, master_password):
    return unwrap_slot("lost_usb", recovery_key.encode(), master_password.encode())


def recover_masterpass():
    usb_secret = read_unwrap_secret()
    if usb_secret is None:
        return None

    recovery_key = input("Enter recovery key: ").strip()
    vault_key = unlock_lpass(recovery_key, usb_secret)
    if vault_key is None:
        print("Recovery failed.")
        return None

    new_pass = get_confirm_pass()
    new_rk = secrets.token_hex(16)

    rewrite_slots(vault_key, new_pass, usb_secret, new_rk, now_iso())
    return vault_key, usb_secret, new_rk


def recover_lost_usb():
    master_pass = getpass.getpass("Enter master password: ")
    recovery_key = input("Enter recovery key: ").strip()

    vault_key = unlock_lusb(recovery_key, master_pass)
    if vault_key is None:
        print("Recovery failed.")
        return None

    new_usb_secret = os.urandom(32)
    new_pin = get_confirm_pin()

    new_usb_root = find_usb_drive()

    if not new_usb_root:
        print("New USB not found.")
        return None

    if not wrap_store_secret(new_usb_secret, new_pin, new_usb_root):
        print("Failed to install new USB secret.")
        return None

    new_rk = secrets.token_hex(16)
    created = now_iso()

    rewrite_slots(vault_key, master_pass, new_usb_secret, new_rk, created)
    return vault_key, new_usb_secret, new_rk
