import json, base64, string
import getpass, os, secrets
from auth.session import store
from auth.slots import rewrite_slots
from crypto.crypto_utils import generate_vk, derive_kek, unwrap
from cryptography.fernet import Fernet
from cryptography.exceptions import InvalidTag
from config import MASTER_JSON, now_iso
from vault.vault import save_vault
from USB.usb_installer import wrap_store_secret, read_unwrap_secret
from USB.usb_auth import find_usb_drive


def unlock_normal(password: str, usb_secret: bytes):
    with open(MASTER_JSON) as f:
        master = json.load(f)
    slot = master["slots"]["normal"]
    kdf = master["kdf"]
    salt = base64.b64decode(slot["salt"])
    kek = derive_kek(password.encode(), usb_secret, salt, kdf["n"], kdf["r"], kdf["p"])
    try:
        return unwrap(kek, base64.b64decode(slot["wrapped_key"]), slot["aad"])
    except InvalidTag:
        return None

def perform_setup(password, pin, usb_root):

    vault_key = generate_vk()
    usb_secret = os.urandom(32)

    if not wrap_store_secret(usb_secret, pin, usb_root):
        return None

    recovery_key = secrets.token_hex(16)
    rewrite_slots(vault_key, password, usb_secret, recovery_key, now_iso())

    fernet = Fernet(base64.urlsafe_b64encode(vault_key))
    save_vault({"groups": {}}, fernet)

    return recovery_key

# Master Password Set-up
def setup_master_password():
    pw1 = get_confirm_pass()
    pin = get_confirm_pin()

    usb_root = find_usb_drive()
    if not usb_root:
        print("Setup failed: USB not found.")
        return False

    recovery_key = perform_setup(pw1, pin, usb_root)
    if recovery_key is None:
        print("Setup failed: could not install USB authentication.")
        return False

    return recovery_key


def login():
    usb_secret = read_unwrap_secret()
    if usb_secret is None:
        return None, None

    for attempt in range(3):
        pw = getpass.getpass("Enter master password: ")

        vault_key = unlock_normal(pw, usb_secret)
        if vault_key is not None:
            token = store.create(vault_key, usb_secret)
            fernet = Fernet(base64.urlsafe_b64encode(vault_key))
            return fernet, token
        
        print(f"Authentication failed. {2 - attempt} attempt(s) remaining")

    return None, None


def validate_pass(password):
    if len(password) < 8:
        return "Password must be at least 8 characters long."

    if not any(c.isupper() for c in password):
        return "Password must contain at least one uppercase letter."

    if not any(c.islower() for c in password):
        return "Password must contain at least one lowercase letter."

    if not any(c.isdigit() for c in password):
        return "Password must contain at least one number."

    if not any(c in string.punctuation for c in password):
        return "Password must contain at least one special character."
    return None


def get_confirm_pass():
    while True:
        pw1 = getpass.getpass("Create master password: ")
        pw2 = getpass.getpass("Confirm master password: ")

        error = validate_pass(pw1)

        if error:
            print(error)
            continue

        if pw1 != pw2:
            print("Passwords do not match.")
            continue

        return pw1


def get_confirm_pin():
    while True:
        pin = getpass.getpass("Create USB PIN: ")

        if not pin.isdigit() or len(pin) < 6:
            print("PIN must be at least 6 digits.")
            continue

        pin2 = getpass.getpass("Confirm USB PIN: ")
        if pin != pin2:
            print("PINs do not match.")
            continue

        return pin



