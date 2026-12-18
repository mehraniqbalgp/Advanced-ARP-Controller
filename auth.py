"""Authentication, CSRF and audit helpers for the dashboard."""

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

AUTH_FILE = "auth.json"
SECRET_FILE = ".secret_key"
AUDIT_FILE = "audit.log"
PBKDF2_ITERATIONS = 200_000


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


class AuthManager:
    def __init__(self, app, logger=None):
        self.app = app
        self.logger = logger or (lambda msg: None)
        self.lock = threading.Lock()
        self.attempts = {}
        self.secret = self._load_secret()
        self.password_data = self._load_password()
        app.secret_key = self.secret
        app.config.update(
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            SESSION_COOKIE_SECURE=False,
            PERMANENT_SESSION_LIFETIME=60 * 60 * 12,
        )

    def _load_secret(self):
        try:
            with open(SECRET_FILE, "r") as fh:
                value = fh.read().strip()
            if value:
                return value
        except OSError:
            pass
        value = secrets.token_hex(32)
        try:
            fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(value)
        except OSError:
            pass
        return value

    @staticmethod
    def _hash(password, salt=None):
        salt = salt or secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )
        return _b64(salt), _b64(digest)

    def _load_password(self):
        try:
            with open(AUTH_FILE, "r") as fh:
                data = json.load(fh)
            if data.get("salt") and data.get("hash"):
                return data
        except (OSError, ValueError):
            pass
        env_password = os.environ.get("ARPCTRL_PASSWORD")
        if env_password:
            salt, digest = self._hash(env_password)
            data = {"salt": salt, "hash": digest}
            self._save_password(data)
            return data
        password = secrets.token_urlsafe(9)
        salt, digest = self._hash(password)
        data = {"salt": salt, "hash": digest}
        self._save_password(data)
        self.logger(
            "[!] Generated dashboard password: %s\n"
            "[!] Change it in the dashboard (Change Password), or delete %s to reset."
            % (password, AUTH_FILE)
        )
        return data

    def _save_password(self, data):
        tmp = None
        try:
            tmp = "%s.tmp.%s.%s" % (
                AUTH_FILE, os.getpid(), secrets.token_hex(4)
            )
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh)
            os.replace(tmp, AUTH_FILE)
            return True
        except OSError as exc:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            self.logger(f"could not save {AUTH_FILE}: {exc}")
            return False

    def verify(self, password):
        if not password:
            return False
        try:
            salt = base64.b64decode(self.password_data["salt"])
            expected = self.password_data["hash"]
        except Exception:
            return False
        _, actual = self._hash(password, salt)
        return hmac.compare_digest(actual, expected)

    @staticmethod
    def validate_new_password(new_password):
        if not isinstance(new_password, str) or not new_password:
            return False, "New password is required."
        if len(new_password) < 8:
            return False, "New password must be at least 8 characters."
        if len(new_password) > 256:
            return False, "New password must be 256 characters or fewer."
        if not new_password.strip():
            return False, "New password cannot be only whitespace."
        return True, ""

    def change_password(self, current_password, new_password):
        with self.lock:
            if not self.verify(current_password):
                return False, "Current password is incorrect.", "current"
            valid, message = self.validate_new_password(new_password)
            if not valid:
                return False, message, "new"
            if hmac.compare_digest(new_password, current_password):
                return False, "New password must be different from the current password.", "new"
            salt, digest = self._hash(new_password)
            data = {"salt": salt, "hash": digest}
            if not self._save_password(data):
                return False, "Could not save the new password.", "save"
            self.password_data = data
            return True, "Password changed successfully.", ""

    def login_allowed(self, client_ip):
        now = time.time()
        with self.lock:
            entry = self.attempts.get(client_ip, {"count": 0, "since": now})
            if now - entry["since"] > 300:
                entry = {"count": 0, "since": now}
            allowed = entry["count"] < 8
            self.attempts[client_ip] = entry
            if len(self.attempts) > 1024:
                cutoff = now - 900
                self.attempts = {
                    k: v for k, v in self.attempts.items() if v["since"] > cutoff
                }
        return allowed

    def record_failure(self, client_ip):
        with self.lock:
            entry = self.attempts.setdefault(
                client_ip, {"count": 0, "since": time.time()}
            )
            entry["count"] += 1

    def reset_attempts(self, client_ip):
        with self.lock:
            self.attempts.pop(client_ip, None)


def csrf_token():
    from flask import session
    token = session.get("csrf")
    if not token:
        token = secrets.token_hex(24)
        session["csrf"] = token
    return token


def csrf_ok(value):
    from flask import session
    expected = session.get("csrf")
    return bool(expected and value and hmac.compare_digest(str(value), str(expected)))


def audit(event, client_ip="", **details):
    record = {
        "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "event": event,
        "ip": client_ip,
    }
    record.update(details)
    try:
        with open(AUDIT_FILE, "a") as fh:
            fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except OSError:
        pass
