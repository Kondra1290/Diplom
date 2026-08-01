#!/usr/bin/env python3
"""Small HTTP Basic protected target used to demonstrate brokered access."""

from __future__ import annotations

import argparse
import base64
import getpass
import hmac
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def parse_basic_authorization(value: str | None) -> tuple[str, str] | None:
    if not value or not value.startswith("Basic "):
        return None

    try:
        decoded = base64.b64decode(value[6:], validate=True).decode("utf-8")
        username, password = decoded.split(":", 1)
        return username, password
    except (ValueError, UnicodeDecodeError):
        return None


def page(title: str, audience: str) -> bytes:
    safe_title = html.escape(title)
    safe_audience = html.escape(audience)
    return f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{safe_title}</title>
  <style>
    body {{ margin: 0; font-family: system-ui, sans-serif; background: #f3f6fb; color: #11213b; }}
    main {{ max-width: 760px; margin: 64px auto; padding: 36px; background: white; border-radius: 18px; box-shadow: 0 18px 55px #17233a18; }}
    .status {{ display: inline-block; padding: 6px 10px; border-radius: 999px; background: #e8fff1; color: #17633a; font-weight: 700; }}
    h1 {{ margin: 20px 0 12px; }}
    p {{ line-height: 1.6; }}
    code {{ padding: 3px 6px; border-radius: 5px; background: #eef2f8; }}
  </style>
</head>
<body>
  <main>
    <span class="status">Доступ предоставлен</span>
    <h1>{safe_title}</h1>
    <p>Это защищённое демонстрационное ПО для роли: <strong>{safe_audience}</strong>.</p>
    <p>Backend менеджера секретов самостоятельно прошёл HTTP Basic Authentication. Пароль целевого ресурса в браузер не передавался.</p>
    <p>Закройте эту вкладку и завершите сессию в интерфейсе Password Manager.</p>
  </main>
</body>
</html>""".encode("utf-8")


def create_handler(credentials: dict[str, tuple[str, str]]):
    class DemoHandler(BaseHTTPRequestHandler):
        server_version = "PasswordManagerDemo/1.0"

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                payload = json.dumps({"status": "ok"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            route = self.path.split("?", 1)[0]
            resource = (
                "test-app"
                if route in {"/test-app", "/test-app/"}
                else "admin-panel"
                if route in {"/admin-panel", "/admin-panel/"}
                else None
            )

            if resource is None:
                self.send_error(404)
                return

            supplied = parse_basic_authorization(self.headers.get("Authorization"))
            expected = credentials[resource]

            if supplied is None or not (
                hmac.compare_digest(supplied[0], expected[0])
                and hmac.compare_digest(supplied[1], expected[1])
            ):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Protected demo resource"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            content = page(
                "Тестовое приложение"
                if resource == "test-app"
                else "Панель администратора",
                "сотрудник" if resource == "test-app" else "администратор",
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, pattern: str, *args: object) -> None:
            print(f"{self.client_address[0]} - {pattern % args}")

    return DemoHandler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--test-user", default="demo-test")
    parser.add_argument("--admin-user", default="demo-admin")
    args = parser.parse_args()

    test_password = getpass.getpass("Пароль test-app (должен совпадать с Vault): ")
    admin_password = getpass.getpass(
        "Пароль admin-panel (должен совпадать с Vault): "
    )

    if not test_password or not admin_password:
        raise SystemExit("Пароли не могут быть пустыми")

    credentials = {
        "test-app": (args.test_user, test_password),
        "admin-panel": (args.admin_user, admin_password),
    }
    server = ThreadingHTTPServer(
        (args.host, args.port), create_handler(credentials)
    )
    print(f"Demo resource is listening on http://{args.host}:{args.port}")
    print("Passwords are kept only in process memory. Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
