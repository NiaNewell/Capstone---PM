import secrets, getpass
from USB.usb_installer import wrap_store_secret
from USB.usb_auth import find_file_usb
from auth.auth import unlock_normal, get_confirm_pin, get_confirm_pass
from auth.slots import rewrite_slots
from config import now_iso


def apply_newpass(vault_key, usb_secret, new_pass):
    # rewrite all slots under a new password. Returns the new recovery key.
    new_rk = secrets.token_hex(16)
    rewrite_slots(vault_key, new_pass, usb_secret, new_rk, now_iso())
    return new_rk


def apply_newpin(usb_secret, new_pin, usb_root):
    # re-wrap the USB secret under a new PIN. Returns True or False.
    return wrap_store_secret(usb_secret, new_pin, usb_root)


def change_masterpass(vault_key, usb_secret):
    if vault_key is None or usb_secret is None:
        return False

    # Re-authenticate before changing Master Password
    for attempt in range(3):
        current_password = getpass.getpass("Enter current master password: ")
        unlocked = unlock_normal(current_password, usb_secret)

        if unlocked is not None:
            break

        print(f"Authentication failed. {2 - attempt} attempt(s) remaining")
    else:
        print("Too many failed attempts.")
        return False

    new_password = get_confirm_pass()

    new_rk = secrets.token_hex(16)
    created = now_iso()

    rewrite_slots(vault_key, new_password, usb_secret, new_rk, created)

    return new_rk


def change_usb_pin(usb_secret):
    if usb_secret is None:
        return False

    # Re-authenticate before changing PIN
    for attempt in range(3):
        masterpass = getpass.getpass("Enter current master password: ")

        if unlock_normal(masterpass, usb_secret) is not None:
            break

        print(f"Authentication failed. {2 - attempt} attempt(s) remaining")
    else:
        print("Too many failed attempts.")
        return False

    new_pin = get_confirm_pin()

    _, usb_root = find_file_usb()

    if not usb_root:
        print("USB not found.")
        return False

    if not apply_newpin(usb_secret, new_pin, usb_root):
        print("Failed to update USB PIN.")
        return False

    # The PIN only wraps the USB secret, so no slot depends on it.
    # master.json is unchanged; only pm_install.key is rewritten.

    return True
