"""TOTP code service.

A tiny HTTP API that turns stored TOTP seeds into current codes.
Seeds live in a JSON file on a mounted volume and never leave the service:
callers only ever receive the current 6 digit code for an account.

Environment:
  API_TOKEN   Required. Bearer token every API call must present.
              The service refuses to start without one.
  DATA_FILE   Seed file path. Default /data/seeds.json
  PORT        Listen port. Default 8765

Endpoints (all except /health, the UI, and one narrow POST case
below require "Authorization: Bearer <API_TOKEN>"):
  GET    /  or /ui         -> browser UI (HTML; the page itself holds no
                               data and still needs the token for its calls)
  GET    /health           -> {"status": "ok"}
  GET    /accounts         -> {"accounts": ["name", ...]}
  POST   /accounts         -> {"name": "...", "seed": "...", "digits": 6,
                               "period": 30, "algorithm": "SHA1"}
                               The seed is optional: omit it to create a
                               placeholder entry and set the seed later
                               with another POST for the same name. Entries
                               without a seed report "code": null and
                               "seed_set": false from the /codes endpoints.
                               The seed may be a full otpauth:// URI
                               (Bitwarden's format); its parameters fill
                               any of digits, period, algorithm that the
                               request does not give.
                               One exception needs no token: a body with
                               only {"name": "..."} creates a placeholder
                               when the name is new and changes nothing
                               when it already exists. A name alone grants
                               nothing; setting a seed and reading codes
                               still need the token.
  DELETE /accounts/<name>  -> removes an account
  GET    /codes/<name>     -> {"account": name, "code": "123456",
                               "expires_in": seconds}
  GET    /codes            -> {"codes": {name: code, ...}}

Request logs record account names only, never seeds or codes.
"""

import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from .store import Store
from .totp import expand_seed_input, totp
from .ui import PAGE

TOKEN = os.environ.get("API_TOKEN", "")
DATA_FILE = os.environ.get("DATA_FILE", "/data/seeds.json")
PORT = int(os.environ.get("PORT", "8765"))

store: Store  # set in main()


def public_account(name: str, account: dict) -> dict:
    if not account.get("seed"):
        return {"account": name, "code": None, "expires_in": 0,
                "seed_set": False}
    code, remaining = totp(
        account["seed"],
        digits=account.get("digits", 6),
        period=account.get("period", 30),
        algorithm=account.get("algorithm", "SHA1"),
    )
    return {"account": name, "code": code, "expires_in": remaining,
            "seed_set": True}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep logs free of query strings
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        expected = "Bearer " + TOKEN
        return hmac.compare_digest(header, expected)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self._send(200, {"status": "ok"})
        if path in ("/", "/ui"):
            return self._send_html(PAGE)
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        if path == "/accounts":
            return self._send(200, {"accounts": store.names()})
        if path == "/codes":
            codes = {}
            for name in store.names():
                codes[name] = public_account(name, store.get(name))["code"]
            return self._send(200, {"codes": codes})
        if path.startswith("/codes/"):
            name = unquote(path[len("/codes/"):])
            account = store.get(name)
            if account is None:
                return self._send(404, {"error": "unknown account"})
            return self._send(200, public_account(name, account))
        return self._send(404, {"error": "not found"})

    def _create_placeholder(self, body) -> None:
        # The one unauthenticated write: a body holding only a name.
        # It creates a seedless placeholder when the name is new and
        # changes nothing when the name already exists, so it can never
        # wipe or replace a stored seed. Anything beyond a bare name
        # (a seed, digits, period, algorithm, extra keys) needs the token.
        if not isinstance(body, dict) or set(body) != {"name"}:
            return self._send(401, {"error": "unauthorized"})
        raw_name = body["name"]
        if not isinstance(raw_name, str):
            return self._send(401, {"error": "unauthorized"})
        name = raw_name.strip()
        if not name or "/" in name:
            return self._send(400, {"error": "name must be non-empty and contain no '/'"})
        existing = store.get(name)
        if existing is not None:
            public = {k: v for k, v in existing.items() if k != "seed"}
            public["seed_set"] = bool(existing.get("seed"))
            return self._send(200, {"account": name, "created": False, **public})
        saved = store.put(name, None)
        return self._send(201, {"account": name, "created": True, **saved})

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/accounts":
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            return self._send(404, {"error": "not found"})
        try:
            body = self._read_json()
        except ValueError:
            if not self._authorized():
                return self._send(401, {"error": "unauthorized"})
            return self._send(400, {"error": "request body must be valid JSON"})
        if not self._authorized():
            return self._create_placeholder(body)
        try:
            name = str(body["name"]).strip()
            if not name or "/" in name:
                raise ValueError("name must be non-empty and contain no '/'")
            seed_in = body.get("seed")
            seed, digits, period, algorithm = expand_seed_input(
                str(seed_in) if seed_in is not None else None,
                digits=int(body["digits"]) if "digits" in body else None,
                period=int(body["period"]) if "period" in body else None,
                algorithm=str(body["algorithm"]) if "algorithm" in body else None,
            )
            saved = store.put(
                name,
                seed,
                digits=digits,
                period=period,
                algorithm=algorithm,
            )
        except (KeyError, ValueError, TypeError) as exc:
            return self._send(400, {"error": str(exc)})
        return self._send(201, {"account": name, **saved})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if not self._authorized():
            return self._send(401, {"error": "unauthorized"})
        if path.startswith("/accounts/"):
            name = unquote(path[len("/accounts/"):])
            if store.delete(name):
                return self._send(200, {"deleted": name})
            return self._send(404, {"error": "unknown account"})
        return self._send(404, {"error": "not found"})


def main() -> None:
    global store
    if not TOKEN:
        sys.exit("API_TOKEN is not set; refusing to start")
    store = Store(DATA_FILE)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"totp-service listening on port {PORT}, data file {DATA_FILE}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
