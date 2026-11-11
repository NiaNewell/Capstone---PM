import time, secrets
import threading

TIMEOUT = 15 * 60  # 15 minute idle timeout


class Session:
    def __init__(self):
        self.authenticated = False
        self.login_time = None
        self.last_activity = None
        self.vault_key = None
        self.usb_secret = None

    def start(self, vault_key: bytes, usb_secret: bytes):
        self.authenticated = True
        self.login_time = time.time()
        self.last_activity = time.time()
        self.vault_key = vault_key
        self.usb_secret = usb_secret

    def touch(self):
        self.last_activity = time.time()

    def is_valid(self):
        if not self.authenticated:
            return False

        if time.time() - self.last_activity > TIMEOUT:
            self.clear()
            return False
        return True

    def clear(self):
        self.authenticated = False
        self.login_time = None
        self.last_activity = None
        self.vault_key = None
        self.usb_secret = None

class SessionStore:
    # Maps tokens to live sessions. This is stored in memory: all sessions
    # are lost on restart, and the vault key is never written to disk

    def __init__(self):
        self._lock = threading.Lock()
        self.sessions = {}

    def create(self, vault_key: bytes, usb_secret: bytes) -> str:
        token = secrets.token_urlsafe(32)
        s = Session()
        s.start(vault_key, usb_secret)
        with self._lock:
            self.sessions[token] = s
        return token

    def get(self, token: str):
        with self._lock:
            s = self.sessions.get(token)
        if s is None:
            return None
        if not s.is_valid():
            self.destroy(token)
            return None 
        s.touch()
        return s

    def destroy(self, token: str):
        with self._lock:
            s = self.sessions.pop(token, None)
        if s is not None:
            s.clear()

store = SessionStore()
