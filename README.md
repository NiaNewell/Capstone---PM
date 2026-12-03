# PORTCULLIS PASSWORD MANAGER 

A self-hosted, security-focused password manager. Credentials are encrypted and stored locally, and access is gated by multi-factor authentication combining a master password, a USB key file and a PIN,  with a recovery key for account recovery.

The project was developed in three stages: a working CLI, a rewritten cryptographic core, and a local REST API with a web front end.
All three are implemented.

Status: COMPLETE. Test credentials only. Not advised for official use until
an external audit has been carried out.


## ABOUT V1:  

A self-audit found that v1 stored the derived vault key in the `verifier` field of `master.json`. Anyone holding that single file could decrypt the vaultwithout supplying any authentication factor, which invalidated the key-derivation design. 

The core was therefore rebuilt around a wrapped-key architecture before the API work began. The full design and threat model: 
[`vault-key-recovery-spec.md`](vault-key-recovery-spec.md)


## Why Self-Hosted:
Commercial password managers require trusting a third party with an encrypted vault and the infrastructure that serves it. This project keeps the vault, the key material, and the authentication data entirely on the user's own machine. The API binds to localhost only and has no outbound network dependency.

**Risk:** The user takes on backup and availability. If the vault file is lost or damaged without a backup, the data is gone — there is no provider to restore it.


## Authentication Model
Three factors, any two of which grant access:

| Factor | Type | Storage |
|---|---|---|
| Master password | Something you know | Never stored |
| USB key file + PIN | Something you have | Secret wrapped by the PIN, on the drive |
| Recovery key | Pre-generated secret | Never stored |


The vault key is a random 32-byte value generated once at setup. It is wrapped three times — once per pair of factors — and any one of those wrapped copies unwraps to the same key:

| Slot | Factor pair required | Scenario |
|---|---|---|
| `normal` | master password + USB secret | Everyday login |
| `lost_password` | recovery key + USB secret | Master password forgotten |
| `lost_usb` | recovery key + master password | USB lost, destroyed, or PIN forgotten |

 

**NOTE:**
1. Recovery never re-encrypts the vault. Because the vault key never changes, recovering from a lost factor rewrites a few hundred bytes of wrapped key material. The vault file is untouched, so there is no window in which a crash mid-rewrite destroys the data.
2. 2/3 authentication is enforced by cryptography, not application logic. An attacker who copies the vault files does not run this program's checks — they attack the ciphertext directly. Because each slot's key-encryption key is derived from a pair of factors, a single factor unwraps nothing.


## Cryptography:
- Key derivation: scrypt (n=2^17, r=8, p=1) over length-prefixed factor material
- Key wrapping: AES-256-GCM, with the slot identity bound as additional authenticated data
- Vault encryption: Fernet (AES-128-CBC + HMAC-SHA256), keyed by the random vault key

**No verifier hashes.** AEAD authenticates on decrypt, so a failed unwrap *is* the wrong-credentials signal. 
Nothing is stored that can be attacked offline independently of the vault itself.


## PROJECT PLAN

**Stage 1 — CLI (complete)**
- [x] Encrypted local vault with group and credential CRUD
- [x] USB key file detection and PIN registration
- [x] Master password setup, verification and rotation
- [x] Recovery key generation


**Stage 2 — Cryptographic core (complete)**
- [x] Threat model and v2 specification
- [x] `wrap` / `unwrap` / `derive_kek` primitives
- [x] Slot unit tests
- [x] PIN-wrapped USB secret, replacing the PIN verifier hash
- [x] Slot-based setup and login
- [x] Recovery and credential-change flows
- [x] Atomic writes for all key material
- [x] Removable-drive check so the USB factor requires physical media

**Stage 3 — REST API (complete)**
- [x] Flask application exposing authentication, vault, group and credential endpoints
- [x] Token-based session handling with an idle timeout
- [x] Request validation and consistent, non-leaking error responses
- [x] Rate limiting on authentication endpoints
- [x] Web front end: setup, login, vault, recovery
- [ ] Container deployment (see Future work)

## Planned API surface

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Login page |
| GET | `/setup` | First-time setup page |
| POST | `/setup` | Create the vault, return the recovery key once |
| POST | `/auth/login` | Submit factors, receive a session token |
| POST | `/auth/logout` | Invalidate the session and drop the key from memory |
| GET | `/auth/session` | Check whether a token is still valid |
| POST | `/auth/recover/password` | Recover with USB + PIN + recovery key |
| POST | `/auth/recover/usb` | Recover with master password + recovery key |
| GET | `/groups` | List credential groups |
| POST | `/groups` | Create a group |
| GET | `/groups/<group>/entries` | List entries, secrets omitted |
| POST | `/groups/<group>/entries` | Create an entry |
| GET | `/entries/<group>/<site>/secret` | Retrieve one password, explicitly requested |
| DELETE | `/entries/<group>/<site>` | Delete an entry |
| GET | `/vault`, `/recover` | Front-end pages |



**API Rules:**
- The vault key exists only in server memory, only for the life of a session. It is never written to disk, never logged, and never returned to a client.

- Secrets are never included in list responses; Passwords are only returned when a specific entry is requested, so a list of credentials can never expose all of the passwords at once.

- Authentication failures return one generic message. The response never reveals
  which factor was wrong, so an attacker learns nothing from the difference.



## SECURITY CONCERNS/CONSIDERATIONS
- The USB is a file, not hardware-bound. Its secret can be copied. The PIN wrap raises the cost of a stolen drive but does not make the factor unclonable. True hardware binding would require a security key with an onboard secret.

- A compromised host defeats everything. A keylogger would capture the master password and PIN. Python strings are immutable, so secrets cannot be reliably scrubbed from process memory.

- The API is localhost-only by design. Exposing it to a network would require TLS and a much larger threat model than the one documented.

- Attempt limits are useless against an offline attacker. They deter online guessing; the real defence against a copied vault file is the cost of the KDF.

- The session token is stored in sessionStorage, so a script running on the page could read it. The front end loads no third-party resources and displays vault data as text rather than HTML, removing the usual ways a script could get onto the page.


## Setup

    git clone <repo-url>
    pip install -r requirements.txt
    python main.py     # command-line interface
    python app.py      # web API and front end, [127.0.0.1](http://127.0.0.1:5000)

The first run detects a missing vault. `/setup` creates it and shows the recovery
key once. The USB drive must be inserted, and `pm_install.key` must already exist
on it. Windows only: USB detection uses drive letters and the Windows drive-type API.

Never commit `master.json`, `vault.bin` or any file holding key material.


## Future work

- **Container deployment.** Dropped - a container can't read the host's USB drive
  without device passthrough, and the API is meant for one local machine.
- **Remote access.** Would need TLS, and key unwrapping would move to the client.
- **Hardware-backed keys** instead of a copyable USB file.
- **Per-user vaults.** There is currently one vault per installation.
- **Cross-platform USB detection.**