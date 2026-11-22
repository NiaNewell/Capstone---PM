import getpass, json, base64
from cryptography.fernet import Fernet
import threading
from config import VAULT_FILE
from crypto.crypto_utils import write_bytes

VAULT_LOCK = threading.Lock()


def fernet_from_key(vault_key):
    return Fernet(base64.urlsafe_b64encode(vault_key))

def create_group(vault, name):
    # Returns 'ok', 'empty', or 'exists'.
    name = name.strip().lower()
    if not name:
        return "empty"
    if name in vault["groups"]:
        return "exists"
    vault["groups"][name] = {}
    return "ok"


def put_cred(vault, group, site, username, password, overwrite=False):
    # Returns 'ok', 'no_group', 'empty_site', or 'exists.
    group, site = group.strip().lower(), site.strip().lower()
    if group not in vault["groups"]:
        return "no_group"
    if not site:
        return "empty_site"
    if site in vault["groups"][group] and not overwrite:
        return "exists"
    vault["groups"][group][site] = {"username": username, "password": password}
    return "ok"


def remove_cred(vault, group, site):
    # Returns 'ok', 'no_group', or 'no_site'.
    group, site = group.strip().lower(), site.strip().lower()
    if group not in vault["groups"]:
        return "no_group"
    if site not in vault["groups"][group]:
        return "no_site"
    del vault["groups"][group][site]
    return "ok"


# opens and decrypts Vault File.
def load_vault(fernet):

    try:
        with open(VAULT_FILE, "rb") as f:
            encrypted = f.read()
        decrypted = fernet.decrypt(encrypted)
        vault = json.loads(decrypted.decode("utf-8"))
        return vault

    except FileNotFoundError:
        print("Vault file not found.")
        return None

    except Exception as e:
        print(f"Unexpected error: {e}")
        return None


# Encrypts and closes Vault File.
def save_vault(vault, fernet):

    vault_json = json.dumps(vault).encode("utf-8")
    encrypted = fernet.encrypt(vault_json)

    write_bytes(VAULT_FILE, encrypted)


# Creates New Groups
def add_group(vault, fernet):

    name = input("Enter new group name: ").strip().lower()
    result = create_group(vault, name)

    if result == "ok":
        save_vault(vault, fernet)
        print("Group successfully created.")
    elif result == "exists":
        print("Category already exists.")
    pause()


def view_groups(vault):
    print("\n----VAULT VIEWING----")

    if not vault["groups"]:
        print("No categories yet.")
        pause()
        return

    print("\nType the name of the category you would like to see")
    print("\nType 'List' to see all the categories in the vault")
    print("\nType 'Exit' if you want to return to the main menu")

    while True:
        choice = input("\nWhich category would you like to enter? ").strip().lower()

        if choice == "exit":
            print("Returning to menu. ")
            break

        elif choice == "list":
            print("\nSTORED CATEGORIES:")
            for key in vault["groups"]:
                print(f"- {key}")
            print()
            continue

        elif choice in vault["groups"]:
            view_category(vault, choice)

        else:
            print("\nCategory not found. Try Again\n")


def view_category(vault, category):
    entries = vault["groups"][category]

    # shows masked credentials
    for site, creds in sorted(entries.items()):
        print(f"\nSite: {site}")
        print(f"User: {creds['username']}")
        print(f"Password: {'*' * 12}")
    print()

    # reveals specific credential
    reveal = (
        input("Enter the site name to reveal the password (or press Enter to skip): ")
        .strip()
        .lower()
    )

    if reveal in entries:
        reveal_pass(entries[reveal])
    elif reveal:
        print("Credential not found.")


def add_credential(vault, fernet):
    if not vault["groups"]:
        print("No Groups have been created yet.")
        pause()
        return

    print("Available Groups:")
    for g in vault["groups"]:
        print("-", g)

    while True:

        group = input("Enter Group Name (or 'exit' to cancel): \n").strip().lower()
        if group == "exit":
            return
        if group in vault["groups"]:
            break
        print("Group does not exist.")

    site = input("Site/Application: ").strip().lower()
    if not site:
        print("Site name cannot be empty.")
        pause()
        return

    overwrite = False
    if site in vault["groups"][group]:
        print(f"A credential for '{site}' already exists in this group.")
        if input("Overwrite it? (y/n): ").strip().lower() != "y":
            print("Cancelled.")
            pause()
            return
        overwrite = True

    username = input("Username: ")
    password = getpass.getpass("Password: ")

    result = put_cred(vault, group, site, username, password, overwrite)

    if result == "ok":
        save_vault(vault, fernet)
        print("Credential added successfully.")
    else:
        print(f"Could not add credential ({result}).")
    pause()


def delete_credential(vault, fernet):

    if not vault["groups"]:
        print("No Groups have been created yet.")
        pause()
        return

    print("\nAvailable Groups:")
    for g in vault["groups"]:
        print(f"- {g}")

    while True:
        group = input("Enter Group Name (or 'exit' to cancel): ").strip().lower()
        if group == "exit":
            return
        if group in vault["groups"]:
            break
        print("Group does not exist.")

    entries = vault["groups"][group]

    if not entries:
        print("No credentials stored in this group.")
        pause()
        return

    # List stored credentials
    print("\nStored Credentials:")

    site_list = list(entries.keys())

    for i, site in enumerate(site_list, start=1):
        print(f"{i}. {site} ({entries[site]['username']})")

    try:
        choice = int(input("Select credential number: ")) - 1

        if choice < 0 or choice >= len(site_list):
            print("Invalid selection.")
            pause()
            return

        site = site_list[choice]
        entry = entries[site]

        # CONFIRMATION STEP (new part)
        print(f"\nYou selected:")
        print(f"Site: {site}")
        print(f"Username: {entry['username']}")

        confirm = (
            input("Are you sure you want to delete this credential? (y/n): ")
            .strip()
            .lower()
        )

        if confirm != "y":
            print("Deletion cancelled.")
            pause()
            return

        result = remove_cred(vault, group, site)

        if result == "ok":
            save_vault(vault, fernet)
            print(f"Credential for {site} deleted.")
        else:
            print(f"Could not delete credential ({result}).")
        pause()

    except (ValueError, IndexError):
        print("Invalid selection.")
        pause()


def reveal_pass(entry):
    reveal = input("Reveal password? (y/n): ").strip().lower()

    if reveal == "y":
        print(f"Password: {entry['password']}")


def pause():
    input("\nPress Enter to continue...")
