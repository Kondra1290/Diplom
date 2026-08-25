#!/usr/bin/env python3
"""Session-based target application used to demonstrate brokered access."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import html
import json
import os
import pathlib
import secrets
import threading
import time
from dataclasses import dataclass
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


SESSION_COOKIE = "demo_session"
MAX_REQUEST_BODY = 16 * 1024
PASSWORD_HASH_ITERATIONS = 310_000


@dataclass
class DemoSession:
    resource: str
    username: str
    expires_at: float
    action_count: int = 0


@dataclass
class CredentialRecord:
    username: str
    salt: bytes
    password_hash: bytes

    @classmethod
    def create(cls, username: str, password: str) -> CredentialRecord:
        salt = secrets.token_bytes(32)
        return cls(
            username=username,
            salt=salt,
            password_hash=hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                PASSWORD_HASH_ITERATIONS,
            ),
        )

    def verify(self, username: str, password: str) -> bool:
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.salt,
            PASSWORD_HASH_ITERATIONS,
        )
        return hmac.compare_digest(username, self.username) and hmac.compare_digest(
            candidate,
            self.password_hash,
        )


class DemoApplicationState:
    def __init__(
        self,
        credentials: dict[str, tuple[str, str]],
        session_ttl_seconds: int,
        credential_state_file: pathlib.Path | None = None,
    ) -> None:
        self.credentials = {
            resource: {username: CredentialRecord.create(username, password)}
            for resource, (username, password) in credentials.items()
        }
        self.dependency_credentials = {
            f"{resource}-consumer": {
                username: CredentialRecord.create(username, password)
            }
            for resource, (username, password) in credentials.items()
        }
        self.session_ttl_seconds = session_ttl_seconds
        self.credential_state_file = credential_state_file
        self.sessions: dict[str, DemoSession] = {}
        self.lock = threading.Lock()

        if self.credential_state_file is not None:
            self._save_credentials_locked()

    @classmethod
    def load(
        cls,
        credential_state_file: pathlib.Path,
        session_ttl_seconds: int,
    ) -> DemoApplicationState:
        payload = json.loads(credential_state_file.read_text(encoding="utf-8"))
        state = cls.__new__(cls)
        version = payload.get("version", 1)

        if version == 1:
            state.credentials = {
                resource: {
                    record["username"]: CredentialRecord(
                        username=record["username"],
                        salt=bytes.fromhex(record["salt"]),
                        password_hash=bytes.fromhex(record["passwordHash"]),
                    )
                }
                for resource, record in payload["credentials"].items()
            }
        elif version in (2, 3):
            state.credentials = {
                resource: {
                    username: CredentialRecord(
                        username=username,
                        salt=bytes.fromhex(record["salt"]),
                        password_hash=bytes.fromhex(record["passwordHash"]),
                    )
                    for username, record in accounts.items()
                }
                for resource, accounts in payload["credentials"].items()
            }
        else:
            raise ValueError("Unsupported credential state version")
        if version == 3:
            state.dependency_credentials = {
                dependency: {
                    username: CredentialRecord(
                        username=username,
                        salt=bytes.fromhex(record["salt"]),
                        password_hash=bytes.fromhex(record["passwordHash"]),
                    )
                    for username, record in accounts.items()
                }
                for dependency, accounts in payload["dependencies"].items()
            }
        else:
            state.dependency_credentials = {
                f"{resource}-consumer": {
                    username: CredentialRecord(
                        username=username,
                        salt=bytes(record.salt),
                        password_hash=bytes(record.password_hash),
                    )
                    for username, record in accounts.items()
                }
                for resource, accounts in state.credentials.items()
            }
        state.session_ttl_seconds = session_ttl_seconds
        state.credential_state_file = credential_state_file
        state.sessions = {}
        state.lock = threading.Lock()
        return state

    def authenticate(self, resource: str, username: str, password: str) -> str | None:
        expected = self.credentials.get(resource, {}).get(username)

        if expected is None or not expected.verify(username, password):
            return None

        token = secrets.token_urlsafe(48)

        with self.lock:
            self._remove_expired_locked()
            self.sessions[token] = DemoSession(
                resource=resource,
                username=username,
                expires_at=time.time() + self.session_ttl_seconds,
            )

        return token

    def rotate_password(
        self,
        resource: str,
        username: str,
        current_password: str,
        new_password: str,
    ) -> bool:
        if not new_password or len(new_password) < 20:
            return False

        with self.lock:
            accounts = self.credentials.get(resource, {})
            expected = accounts.get(username)

            if (
                expected is None
                or not expected.verify(username, current_password)
            ):
                return False

            accounts[username] = CredentialRecord.create(username, new_password)
            self._save_credentials_locked()
            expired_tokens = [
                token
                for token, session in self.sessions.items()
                if session.resource == resource
            ]

            for token in expired_tokens:
                del self.sessions[token]

        return True

    def add_account(
        self,
        resource: str,
        username: str,
        password: str,
        replace: bool = False,
    ) -> str:
        if resource not in self.credentials:
            return "resource_not_found"

        normalized_username = username.replace("-", "").replace("_", "")

        if not username or len(username) > 128 or not normalized_username.isalnum():
            return "invalid_username"

        if not password or len(password) < 20:
            return "weak_password"

        with self.lock:
            accounts = self.credentials[resource]

            if username in accounts and not replace:
                return "account_exists"

            accounts[username] = CredentialRecord.create(username, password)
            expired_tokens = [
                token
                for token, session in self.sessions.items()
                if session.resource == resource and session.username == username
            ]

            for token in expired_tokens:
                del self.sessions[token]

            self._save_credentials_locked()

        return "created"

    def rotate_dependency_password(
        self,
        dependency: str,
        username: str,
        current_password: str,
        new_password: str,
    ) -> bool:
        if not new_password or len(new_password) < 20:
            return False

        with self.lock:
            accounts = self.dependency_credentials.get(dependency, {})
            expected = accounts.get(username)

            if (
                expected is None
                or not expected.verify(username, current_password)
            ):
                return False

            accounts[username] = CredentialRecord.create(username, new_password)
            self._save_credentials_locked()

        return True

    def verify_dependency_password(
        self,
        dependency: str,
        username: str,
        password: str,
    ) -> bool:
        with self.lock:
            expected = self.dependency_credentials.get(dependency, {}).get(username)
            return expected is not None and expected.verify(username, password)

    def get_session(self, token: str | None, resource: str) -> DemoSession | None:
        if not token:
            return None

        with self.lock:
            self._remove_expired_locked()
            session = self.sessions.get(token)

            if session is None or session.resource != resource:
                return None

            return DemoSession(**vars(session))

    def register_action(self, token: str, resource: str) -> DemoSession | None:
        with self.lock:
            self._remove_expired_locked()
            session = self.sessions.get(token)

            if session is None or session.resource != resource:
                return None

            session.action_count += 1
            return DemoSession(**vars(session))

    def logout(self, token: str | None, resource: str) -> None:
        if not token:
            return

        with self.lock:
            session = self.sessions.get(token)

            if session is not None and session.resource == resource:
                del self.sessions[token]

    def close(self) -> None:
        with self.lock:
            self.sessions.clear()

        for accounts in list(self.credentials.values()):
            for credential in list(accounts.values()):
                credential.salt = b""
                credential.password_hash = b""

        for accounts in list(self.dependency_credentials.values()):
            for credential in list(accounts.values()):
                credential.salt = b""
                credential.password_hash = b""

        self.credentials.clear()
        self.dependency_credentials.clear()

    def _save_credentials_locked(self) -> None:
        if self.credential_state_file is None:
            return

        path = self.credential_state_file
        path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
        payload = {
            "version": 3,
            "credentials": {
                resource: {
                    username: {
                        "salt": record.salt.hex(),
                        "passwordHash": record.password_hash.hex(),
                    }
                    for username, record in accounts.items()
                }
                for resource, accounts in self.credentials.items()
            },
            "dependencies": {
                dependency: {
                    username: {
                        "salt": record.salt.hex(),
                        "passwordHash": record.password_hash.hex(),
                    }
                    for username, record in accounts.items()
                }
                for dependency, accounts in self.dependency_credentials.items()
            },
        }
        temporary.write_text(
            json.dumps(payload, separators=(",", ":")),
            encoding="utf-8",
        )
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)

    def _remove_expired_locked(self) -> None:
        now = time.time()
        expired = [
            token
            for token, session in self.sessions.items()
            if session.expires_at <= now
        ]

        for token in expired:
            del self.sessions[token]


def resource_page(resource: str) -> bytes:
    title = (
        "Тестовое приложение"
        if resource == "test-app"
        else "Панель администратора"
    )
    audience = "сотрудник" if resource == "test-app" else "администратор"

    return f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    :root {{ color-scheme: light; font-family: Inter, system-ui, sans-serif; }}
    body {{ margin: 0; min-height: 100vh; background: #eef3fb; color: #11213b; display: grid; place-items: center; }}
    main {{ width: min(760px, calc(100% - 48px)); padding: 36px; background: #fff; border-radius: 20px; box-shadow: 0 18px 55px #17233a20; }}
    .status {{ display: inline-block; padding: 7px 11px; border-radius: 999px; background: #e8fff1; color: #17633a; font-weight: 700; }}
    .details {{ margin: 24px 0; padding: 18px; border: 1px solid #dce5f2; border-radius: 12px; background: #f8faff; }}
    button {{ border: 0; border-radius: 10px; padding: 12px 18px; background: #2f62ef; color: white; font-weight: 700; cursor: pointer; }}
    button:disabled {{ opacity: .55; cursor: wait; }}
    code {{ padding: 3px 6px; border-radius: 5px; background: #e9eef7; }}
  </style>
</head>
<body>
  <main>
    <span class="status">Доступ предоставлен</span>
    <h1>{html.escape(title)}</h1>
    <p>Целевой ресурс для роли: <strong>{html.escape(audience)}</strong>.</p>
    <p>Backend выполнил вход самостоятельно. Логин, пароль и upstream-cookie в браузер не передавались.</p>
    <div class="details">
      <div>Служебная учётная запись: <code id="account">загрузка…</code></div>
      <div>Действий в этой сессии: <strong id="counter">0</strong></div>
    </div>
    <button id="action" type="button">Выполнить тестовое действие</button>
    <p id="message" aria-live="polite"></p>
  </main>
  <script>
    const account = document.querySelector('#account');
    const counter = document.querySelector('#counter');
    const button = document.querySelector('#action');
    const message = document.querySelector('#message');

    async function request(path, options) {{
      const response = await fetch(path, {{ cache: 'no-store', ...options }});
      if (!response.ok) throw new Error(`HTTP ${{response.status}}`);
      return response.json();
    }}

    request('api/me').then((data) => {{
      account.textContent = data.username;
      counter.textContent = String(data.actionCount);
    }}).catch(() => {{ message.textContent = 'Сессия целевого ресурса недоступна.'; }});

    button.addEventListener('click', async () => {{
      button.disabled = true;
      message.textContent = '';
      try {{
        const data = await request('api/action', {{ method: 'POST' }});
        counter.textContent = String(data.actionCount);
        message.textContent = 'Тестовое действие выполнено целевым приложением.';
      }} catch {{
        message.textContent = 'Не удалось выполнить действие.';
      }} finally {{
        button.disabled = false;
      }}
    }});
  </script>
</body>
</html>""".encode("utf-8")


def create_handler(state: DemoApplicationState):
    class DemoHandler(BaseHTTPRequestHandler):
        server_version = "PasswordManagerDemo/2.0"

        def do_GET(self) -> None:  # noqa: N802
            route = urlsplit(self.path).path

            if route == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "sessionMode": "cookie",
                        "credentialRotation": True,
                        "dependencyAdapters": [
                            "demo_resource_password_consumer"
                        ],
                    },
                    headers={
                        "X-Credential-Rotation": "supported",
                        "X-Credential-Dependency-Adapter": (
                            "demo_resource_password_consumer"
                        ),
                    },
                )
                return

            resource, relative_path = self._parse_resource_path(route)

            if resource is None:
                self.send_error(404)
                return

            token = self._read_session_token()
            session = state.get_session(token, resource)

            if session is None:
                self._send_json(401, {"error": "session_required"})
                return

            if relative_path in {"", "app"}:
                self._send_bytes(200, resource_page(resource), "text/html; charset=utf-8")
                return

            if relative_path == "api/me":
                self._send_json(200, self._session_payload(session))
                return

            self.send_error(404)

        def do_POST(self) -> None:  # noqa: N802
            route = urlsplit(self.path).path
            dependency, dependency_path = self._parse_dependency_path(route)

            if dependency is not None:
                payload = self._read_json_body()

                if payload is None:
                    return

                username = payload.get("username")

                if dependency_path == "api/password":
                    current_password = payload.get("currentPassword")
                    new_password = payload.get("newPassword")

                    if not all(
                        isinstance(value, str)
                        for value in (username, current_password, new_password)
                    ):
                        self._send_json(400, {"error": "invalid_dependency_rotation"})
                        return

                    rotated = state.rotate_dependency_password(
                        dependency,
                        username,
                        current_password,
                        new_password,
                    )
                    current_password = ""
                    new_password = ""

                    if not rotated:
                        self._send_json(401, {"error": "dependency_rotation_rejected"})
                        return

                    self._send_json(200, {"status": "dependency_updated"})
                    return

                if dependency_path == "api/verify":
                    password = payload.get("password")

                    if not isinstance(username, str) or not isinstance(password, str):
                        self._send_json(400, {"error": "invalid_dependency_verification"})
                        return

                    verified = state.verify_dependency_password(
                        dependency,
                        username,
                        password,
                    )
                    password = ""
                    self._send_json(
                        200 if verified else 401,
                        {"status": "verified"} if verified else {"error": "rejected"},
                    )
                    return

                self.send_error(404)
                return

            resource, relative_path = self._parse_resource_path(route)

            if resource is None:
                self.send_error(404)
                return

            if relative_path == "api/login":
                payload = self._read_json_body()

                if payload is None:
                    return

                username = payload.get("username")
                password = payload.get("password")

                if not isinstance(username, str) or not isinstance(password, str):
                    self._send_json(400, {"error": "invalid_credentials"})
                    return

                token = state.authenticate(resource, username, password)
                password = ""

                if token is None:
                    self._send_json(401, {"error": "invalid_credentials"})
                    return

                session = state.get_session(token, resource)
                self._send_json(
                    201,
                    self._session_payload(session),
                    cookie=(
                        f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; "
                        f"Path=/{resource}/; Max-Age={state.session_ttl_seconds}"
                    ),
                )
                return

            if relative_path == "api/password":
                payload = self._read_json_body()

                if payload is None:
                    return

                username = payload.get("username")
                current_password = payload.get("currentPassword")
                new_password = payload.get("newPassword")

                if not all(
                    isinstance(value, str)
                    for value in (username, current_password, new_password)
                ):
                    self._send_json(400, {"error": "invalid_rotation_request"})
                    return

                rotated = state.rotate_password(
                    resource,
                    username,
                    current_password,
                    new_password,
                )
                current_password = ""
                new_password = ""

                if not rotated:
                    self._send_json(401, {"error": "rotation_rejected"})
                    return

                self._send_json(200, {"status": "password_rotated"})
                return

            if relative_path == "api/accounts":
                payload = self._read_json_body()

                if payload is None:
                    return

                username = payload.get("username")
                password = payload.get("password")
                replace = payload.get("replace", False)

                if (
                    not isinstance(username, str)
                    or not isinstance(password, str)
                    or not isinstance(replace, bool)
                ):
                    self._send_json(400, {"error": "invalid_account"})
                    return

                result = state.add_account(resource, username, password, replace)
                password = ""

                if result == "created":
                    self._send_json(201, {"status": "account_created"})
                    return

                status = 409 if result == "account_exists" else 400
                self._send_json(status, {"error": result})
                return

            token = self._read_session_token()

            if relative_path == "api/logout":
                state.logout(token, resource)
                self._send_json(
                    200,
                    {"status": "logged_out"},
                    cookie=(
                        f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; "
                        f"Path=/{resource}/; Max-Age=0"
                    ),
                )
                return

            if relative_path == "api/action" and token:
                session = state.register_action(token, resource)

                if session is None:
                    self._send_json(401, {"error": "session_required"})
                    return

                self._send_json(200, self._session_payload(session))
                return

            self.send_error(404)

        def _parse_resource_path(self, route: str) -> tuple[str | None, str]:
            segments = [segment for segment in route.split("/") if segment]

            if not segments or segments[0] not in state.credentials:
                return None, ""

            return segments[0], "/".join(segments[1:])

        def _parse_dependency_path(self, route: str) -> tuple[str | None, str]:
            segments = [segment for segment in route.split("/") if segment]

            if (
                len(segments) < 2
                or segments[0] != "dependencies"
                or segments[1] not in state.dependency_credentials
            ):
                return None, ""

            return segments[1], "/".join(segments[2:])

        def _read_session_token(self) -> str | None:
            cookie = SimpleCookie()

            try:
                cookie.load(self.headers.get("Cookie", ""))
            except Exception:
                return None

            morsel = cookie.get(SESSION_COOKIE)
            return morsel.value if morsel else None

        def _read_json_body(self) -> dict[str, object] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None

            if length <= 0 or length > MAX_REQUEST_BODY:
                self._send_json(413, {"error": "invalid_body_size"})
                return None

            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return None

            if not isinstance(payload, dict):
                self._send_json(400, {"error": "invalid_json"})
                return None

            return payload

        def _session_payload(self, session: DemoSession | None) -> dict[str, object]:
            if session is None:
                return {"error": "session_required"}

            return {
                "username": session.username,
                "resource": session.resource,
                "actionCount": session.action_count,
                "expiresAt": int(session.expires_at),
            }

        def _send_json(
            self,
            status: int,
            payload: dict[str, object],
            cookie: str | None = None,
            headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")

            if cookie:
                self.send_header("Set-Cookie", cookie)

            for name, value in (headers or {}).items():
                self.send_header(name, value)

            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, pattern: str, *args: object) -> None:
            print(f"{self.client_address[0]} - {pattern % args}")

    return DemoHandler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--test-user", default="demo-test")
    parser.add_argument("--admin-user", default="demo-admin")
    parser.add_argument("--session-ttl-seconds", type=int, default=300)
    parser.add_argument(
        "--credential-state-file",
        type=pathlib.Path,
        default=None,
        help="File containing only salted password hashes for restart persistence",
    )
    args = parser.parse_args()

    if args.session_ttl_seconds < 60 or args.session_ttl_seconds > 3600:
        raise SystemExit("Session TTL must be between 60 and 3600 seconds")

    if args.credential_state_file and args.credential_state_file.exists():
        state = DemoApplicationState.load(
            args.credential_state_file,
            args.session_ttl_seconds,
        )
    else:
        test_password = getpass.getpass(
            "Пароль test-app (должен совпадать с Vault): "
        )
        admin_password = getpass.getpass(
            "Пароль admin-panel (должен совпадать с Vault): "
        )

        if not test_password or not admin_password:
            raise SystemExit("Пароли не могут быть пустыми")

        state = DemoApplicationState(
            {
                "test-app": (args.test_user, test_password),
                "admin-panel": (args.admin_user, admin_password),
            },
            args.session_ttl_seconds,
            args.credential_state_file,
        )
        test_password = ""
        admin_password = ""
    server = ThreadingHTTPServer((args.host, args.port), create_handler(state))
    print(f"Demo resource is listening on http://{args.host}:{args.port}")
    print("Only salted password hashes are persisted; plaintext passwords are not stored.")
    print("Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        state.close()


if __name__ == "__main__":
    main()
