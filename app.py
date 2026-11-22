from flask import Flask, request, jsonify
from config import now_iso
from auth.recovery import rewrite_slots, unlock_lusb, unlock_lpass
from auth.session import store
from auth.auth import unlock_normal, wrap_store_secret, validate_pass
from vault.vault import fernet_from_key, load_vault, remove_cred, create_group, save_vault, put_cred, VAULT_LOCK
from auth.decorators import require_token
from USB.usb_auth import find_file_usb, find_usb_drive
from USB.usb_installer import load_usb_record, unwrap_usb_secret
import os, secrets, time
from collections import defaultdict

app=Flask(__name__, static_folder='Styles')


def rate_limited(client_id):
    now = time.time()
    attempts = [t for t in _login_attempts[client_id] if now - t < RATE_WINDOW]
    _login_attempts[client_id] = attempts
    if len(attempts) >= RATE_MAX:
        return True
    attempts.append(now)
    return False

#Login Route
@app.route('/')
@app.route('/auth/login', methods=['POST'])
def login_route():
    if rate_limited(request.remote_addr):
        return jsonify(error="Too many attempts. Try again later."), 429
    
    data = request.get_json(silent=True)

    if not data or "pin" not in data or "password" not in data:
        return jsonify(error="Authentication failed."), 400

    usb_path, _ = find_file_usb()
    if usb_path is None:
        return jsonify(error="USB not detected. Authentication failed."), 401

    record = load_usb_record(usb_path)
    if record is None:
        return jsonify(error="Authentication failed."), 401

    usb_secret = unwrap_usb_secret(record, data["pin"])
    if usb_secret is None:
        return jsonify(error="Authentication failed."), 401

    vault_key = unlock_normal(data["password"], usb_secret)
    if vault_key is None:
        return jsonify(error="Authentication failed."), 401

    token = store.create(vault_key, usb_secret)
    return jsonify(token=token), 200 #will eventually add templates for page rendering


@app.route("/auth/logout", methods=["POST"])
@require_token
def logout_route():
    store.destroy(request.token)
    return jsonify(message="Logged out."), 200
    
@app.route("/auth/session", methods=["GET"])
@require_token
def session_check():
    return jsonify(authenticated=True), 200
    
@app.route("/groups", methods=["GET"])
@require_token
def list_groups():
    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)

    if vault is None:
        return jsonify(error="Vault unavailable."), 500

    return jsonify(groups=list(vault["groups"].keys())), 200


@app.route("/groups", methods=["POST"])
@require_token
def create_group_route():
    data = request.get_json(silent=True)
    name = data.get("name") if data else None

    if not isinstance(name, str):
        return jsonify(error="Group name required."), 400

    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)
        if vault is None:
            return jsonify(error="Vault unavailable."), 500

        result = create_group(vault, name)

        if result == "ok":
            save_vault(vault, fernet)
        elif result not in ("exists", "empty"):
            return jsonify(error="Unexpected result."), 500

    status = {"ok": 201, "exists": 409, "empty": 400}[result]
    if result == "ok":
        return jsonify(message="Group created."), status
    if result == "exists":
        return jsonify(error="Group already exists."), status
    return jsonify(error="Group name cannot be empty."), status


@app.route("/groups/<group>/entries", methods=["GET"])
@require_token
def list_entries(group):
    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)

    if vault is None:
        return jsonify(error="Vault unavailable."), 500

    entries = vault["groups"].get(group)
    if entries is None:
        return jsonify(error="Group not found."), 404

    # usernames only; passwords never appear in a list response
    return jsonify(
        entries=[{"site": s, "username": e["username"]} for s, e in entries.items()]
    ), 200

@app.route("/groups/<group>/entries", methods=["POST"])
@require_token
def create_entry(group):
    data = request.get_json(silent=True) or {}

    site = data.get("site")
    username = data.get("username")
    password = data.get("password")

    if not all(isinstance(v, str) for v in (site, username, password)):
        return jsonify(error="site, username and password are required."), 400

    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)
        if vault is None:
            return jsonify(error="Vault unavailable."), 500

        result = put_cred(vault, group, site, username, password,
                          overwrite=bool(data.get("overwrite")))

        if result == "ok":
            save_vault(vault, fernet)

    if result == "ok":
        return jsonify(message="Credential created."), 201
    if result == "exists":
        return jsonify(error="Credential already exists."), 409
    if result == "no_group":
        return jsonify(error="Group not found."), 404
    return jsonify(error="Site cannot be empty."), 400

@app.route("/entries/<group>/<site>", methods=["DELETE"])
@require_token
def delete_entry(group, site):
    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)
        if vault is None:
            return jsonify(error="Vault unavailable."), 500

        result = remove_cred(vault, group, site)

        if result == "ok":
            save_vault(vault, fernet)

    if result == "ok":
        return jsonify(message="Credential deleted."), 200
    return jsonify(error="Not found."), 404




@app.route("/entries/<group>/<site>/secret", methods=["GET"])
@require_token
def reveal_secret(group, site):
    fernet = fernet_from_key(request.session_obj.vault_key)

    with VAULT_LOCK:
        vault = load_vault(fernet)

    if vault is None:
        return jsonify(error="Vault unavailable."), 500

    entry = vault["groups"].get(group, {}).get(site)
    if entry is None:
        return jsonify(error="Not found."), 404

    return jsonify(site=site, username=entry["username"], password=entry["password"]), 200


@app.route("/auth/recover/password", methods=["POST"])
def recover_password_route():
    if rate_limited(request.remote_addr):
        return jsonify(error="Too many attempts. Try again later."), 429
    
    data = request.get_json(silent=True) or {}

    pin = data.get("pin")
    recovery_key = data.get("recovery_key")
    new_password = data.get("new_password")

    if not all(isinstance(v, str) for v in (pin, recovery_key, new_password)):
        return jsonify(error="Recovery failed."), 400

    error = validate_pass(new_password)
    if error:
        return jsonify(error=error), 400

    usb_path, _ = find_file_usb()
    if usb_path is None:
        return jsonify(error="Recovery failed."), 401

    record = load_usb_record(usb_path)
    if record is None:
        return jsonify(error="Recovery failed."), 401

    usb_secret = unwrap_usb_secret(record, pin)
    if usb_secret is None:
        return jsonify(error="Recovery failed."), 401

    vault_key = unlock_lpass(recovery_key, usb_secret)
    if vault_key is None:
        return jsonify(error="Recovery failed."), 401

    new_rk = secrets.token_hex(16)
    rewrite_slots(vault_key, new_password, usb_secret, new_rk, now_iso())

    token = store.create(vault_key, usb_secret)
    return jsonify(token=token, recovery_key=new_rk), 200


@app.route("/auth/recover/usb", methods=["POST"])
def recover_usb_route():
    if rate_limited(request.remote_addr):
        return jsonify(error="Too many attempts. Try again later."), 429

    data = request.get_json(silent=True) or {}

    password = data.get("password")
    recovery_key = data.get("recovery_key")
    new_pin = data.get("new_pin")

    if not all(isinstance(v, str) for v in (password, recovery_key, new_pin)):
        return jsonify(error="Recovery failed."), 400

    if not new_pin.isdigit() or len(new_pin) < 6:
        return jsonify(error="PIN must be at least 6 digits."), 400

    vault_key = unlock_lusb(recovery_key, password)
    if vault_key is None:
        return jsonify(error="Recovery failed."), 401

    new_usb_secret = os.urandom(32)
    usb_root = find_usb_drive()
    if not usb_root:
        return jsonify(error="USB not found."), 503

    if not wrap_store_secret(new_usb_secret, new_pin, usb_root):
        return jsonify(error="Failed to write new USB secret."), 500

    new_rk = secrets.token_hex(16)
    rewrite_slots(vault_key, password, new_usb_secret, new_rk, now_iso())

    token = store.create(vault_key, new_usb_secret)
    return jsonify(token=token, recovery_key=new_rk), 200

@app.errorhandler(404)
def not_found(e):
    return jsonify(error="Not found."), 404


@app.errorhandler(405)
def bad_method(e):
    return jsonify(error="Method not allowed."), 405


@app.errorhandler(500)
def server_error(e):
    return jsonify(error="Server error."), 500


def current_vault(fernet):
    """Load the vault under the lock. Returns the dict, or None."""
    with VAULT_LOCK:
        return load_vault(fernet)

_login_attempts = defaultdict(list)
RATE_WINDOW = 60      # seconds
RATE_MAX = 5          # attempts per window





if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)