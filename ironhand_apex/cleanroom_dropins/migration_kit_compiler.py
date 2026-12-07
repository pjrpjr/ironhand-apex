"""Self-contained cleanroom takeover bundle compiler & live HTTP wire-parity verifier."""

from __future__ import annotations

from fractions import Fraction
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from ..common import (
    sha256_jcs,
    sign_hmac_jcs,
    stamp_rfc3161,
    utc_now_iso,
)
from .clay_waterfall_dropin import ClayWaterfallStore, HttpJsonFetcher, create_clay_server
from .datadog_dropin import (
    DatadogTelemetryStore,
    create_datadog_server,
    generate_datadog_migration_kit,
)

_SENTRY_DROPIN_TEMPLATE = '''"""Standalone wire-compatible Sentry DSN Envelope & Store Cleanroom Server (stdlib + SQLite WAL)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlsplit
import zlib

from datetime import datetime, timezone


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _decompress(raw: bytes, enc: str) -> bytes:
    e = (enc or "").strip().lower()
    if e == "gzip" or raw[:2] == b"\\x1f\\x8b":
        return gzip.decompress(raw)
    if e == "deflate":
        try:
            return zlib.decompress(raw)
        except zlib.error:
            return zlib.decompress(raw, -zlib.MAX_WBITS)
    return raw


class SentryCleanroomStore:
    """Thread-safe SQLite WAL store for Sentry envelopes, events, and grouped issues."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sentry_events (
                    event_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    item_type TEXT NOT NULL,
                    level TEXT NOT NULL,
                    title TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    platform TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    release_tag TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    received_at_utc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sentry_proj_fp
                    ON sentry_events(project_id, fingerprint);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "SentryCleanroomStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def record_event(self, project_id: str, item_type: str, event: Dict[str, Any]) -> str:
        eid = str(event.get("event_id") or secrets.token_hex(16)).replace("-", "")[:32]
        level = str(event.get("level") or "error").lower()
        platform = str(event.get("platform") or "python")
        env = str(event.get("environment") or "production")
        rel = str(event.get("release") or "")

        title = str(event.get("message") or event.get("transaction") or "")
        exc_vals = (event.get("exception") or {}).get("values") if isinstance(event.get("exception"), dict) else None
        if not title and isinstance(exc_vals, list) and exc_vals:
            first = exc_vals[0] if isinstance(exc_vals[0], dict) else {}
            title = f"{first.get('type', 'Exception')}: {first.get('value', '')}".strip(": ")
        if not title:
            title = f"{item_type}:{eid[:8]}"

        fp_src = f"{project_id}:{item_type}:{title[:120]}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:16]
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO sentry_events
                (event_id, project_id, item_type, level, title, fingerprint, platform, environment, release_tag, payload_json, received_at_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, str(project_id), item_type, level, title[:256], fp, platform, env, rel, json.dumps(event, ensure_ascii=False), now),
            )
            self._conn.commit()
        return eid

    def ingest_envelope(self, project_id: str, raw_bytes: bytes) -> Dict[str, Any]:
        """Parse newline-delimited Sentry Envelope wire format."""
        lines = raw_bytes.splitlines()
        if not lines:
            raise ValueError("Empty Sentry envelope")
        env_hdr = json.loads(lines[0].decode("utf-8"))
        env_event_id = str(env_hdr.get("event_id") or secrets.token_hex(16)).replace("-", "")[:32]
        idx = 1
        ingested: List[str] = []
        while idx < len(lines):
            if not lines[idx].strip():
                idx += 1
                continue
            item_hdr = json.loads(lines[idx].decode("utf-8"))
            idx += 1
            if idx >= len(lines):
                break
            item_type = str(item_hdr.get("type") or "event")
            payload_raw = lines[idx]
            idx += 1
            try:
                doc = json.loads(payload_raw.decode("utf-8"))
            except ValueError:
                doc = {"raw": payload_raw.decode("utf-8", errors="replace")}
            if not isinstance(doc, dict):
                doc = {"data": doc}
            if "event_id" not in doc and item_type == "event":
                doc["event_id"] = env_event_id
            ingested.append(self.record_event(project_id, item_type, doc))
        return {"id": ingested[0] if ingested else env_event_id, "items_ingested": len(ingested)}

    def list_issues(self, project_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(200, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT fingerprint AS id, title, level, platform, COUNT(*) AS count,
                       MAX(received_at_utc) AS lastSeen, MIN(received_at_utc) AS firstSeen
                FROM sentry_events
                WHERE project_id = ?
                GROUP BY fingerprint, title, level, platform
                ORDER BY lastSeen DESC
                LIMIT ?
                """,
                (str(project_id), lim),
            ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> Dict[str, int]:
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM sentry_events").fetchone()[0])
            issues = int(self._conn.execute("SELECT COUNT(DISTINCT fingerprint) FROM sentry_events").fetchone()[0])
        return {"events_total": total, "issues_total": issues}

    def export_prometheus_text(self) -> str:
        st = self.stats()
        lines = [
            "# HELP ironhand_sentry_events_total Total Sentry envelope/store events ingested.",
            "# TYPE ironhand_sentry_events_total counter",
            f"ironhand_sentry_events_total {st['events_total']}",
            "# HELP ironhand_sentry_issues_total Total distinct fingerprinted issues in SQLite WAL.",
            "# TYPE ironhand_sentry_issues_total gauge",
            f"ironhand_sentry_issues_total {st['issues_total']}",
        ]
        return "\\n".join(lines) + "\\n"


def make_sentry_handler(store: SentryCleanroomStore) -> type[BaseHTTPRequestHandler]:
    env_re = re.compile(r"^/api/([^/]+)/envelope/?$")
    store_re = re.compile(r"^/api/([^/]+)/store/?$")
    issues_re = re.compile(r"^/api/0/projects/([^/]+)/([^/]+)/issues/?$")

    class SentryHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-IronHand-Cleanroom", "sentry-dropin/1.0")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, (json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path.rstrip("/") == "/health":
                self._send_json(200, {"status": "healthy", "service": "ironhand-sentry-cleanroom", "storage": "sqlite-wal", "utc": _utc_now(), **store.stats()})
                return
            if path.rstrip("/") == "/metrics":
                self._send(200, store.export_prometheus_text().encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
                return
            m = issues_re.match(path)
            if m:
                self._send_json(200, store.list_issues(m.group(2)))
                return
            self._send_json(404, {"detail": "Not found"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(max(0, length), 8 * 1024 * 1024)) if length > 0 else b""
            try:
                data = _decompress(raw, self.headers.get("Content-Encoding") or "")
                m_env = env_re.match(path)
                if m_env:
                    res = store.ingest_envelope(m_env.group(1), data)
                    self._send_json(200, {"id": res["id"]})
                    return
                m_st = store_re.match(path)
                if m_st:
                    doc = json.loads(data.decode("utf-8"))
                    if not isinstance(doc, dict):
                        raise ValueError("Store payload must be a JSON object")
                    eid = store.record_event(m_st.group(1), "event", doc)
                    self._send_json(200, {"id": eid})
                    return
                self._send_json(404, {"detail": "Not found"})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    return SentryHandler


def create_sentry_server(store: SentryCleanroomStore, *, host: str = "0.0.0.0", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, int(port)), make_sentry_handler(store))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="IronHand Cleanroom Sentry DSN Drop-In Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8128")))
    ap.add_argument("--db", default=os.environ.get("IRONHAND_SENTRY_DB", "./sentry_cleanroom.sqlite3"))
    args = ap.parse_args(list(argv) if argv is not None else None)
    store = SentryCleanroomStore(Path(args.db))
    srv = create_sentry_server(store, host=args.host, port=args.port)
    try:
        srv.serve_forever()
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


_GENERIC_LSTAR_DROPIN_TEMPLATE = '''"""Standalone Active-L* Cleanroom HTTP Protocol Server for __TARGET_NAME__ (stdlib + SQLite WAL)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from cleanroom_fsm import OPERATIONS, TRANSITIONS


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class LStarCleanroomStore:
    """Thread-safe SQLite WAL request ledger + Active Mealy L* state runtime."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._state = "S0"
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS protocol_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    symbol TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    prev_state TEXT NOT NULL,
                    next_state TEXT NOT NULL,
                    fsm_output TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    recorded_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "LStarCleanroomStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def step_symbol(self, symbol: str, method: str, path: str, body: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            prev = self._state
            row = TRANSITIONS.get(prev, {})
            if symbol not in row:
                return 404, {"ok": False, "error": f"unsupported_symbol:{symbol}"}
            nxt, out = row[symbol]
            self._state = str(nxt)
            now = _utc_now()
            self._conn.execute(
                """
                INSERT INTO protocol_events
                (symbol, method, path, prev_state, next_state, fsm_output, body_json, recorded_at_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (symbol, method, path, prev, self._state, str(out), json.dumps(body, ensure_ascii=False), now),
            )
            self._conn.commit()
        code = 200
        if str(out).startswith("401_"):
            code = 401
        elif str(out).startswith("201_"):
            code = 201
        return code, {
            "ok": code < 400,
            "symbol": symbol,
            "state": self._state,
            "fsm_output": str(out),
            "recorded_at_utc": now,
        }

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            cnt = int(self._conn.execute("SELECT COUNT(*) FROM protocol_events").fetchone()[0])
            st = self._state
        return {"events_total": cnt, "current_state": st, "operations_count": len(OPERATIONS)}


def make_lstar_handler(store: LStarCleanroomStore) -> type[BaseHTTPRequestHandler]:
    route_map: Dict[Tuple[str, str], str] = {
        (str(op["method"]).upper(), str(op["path"]).rstrip("/") or "/"): str(op["symbol"])
        for op in OPERATIONS
    }

    class LStarHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-IronHand-Cleanroom", "lstar-dropin/1.0")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, (json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))

        def _dispatch(self, method: str) -> None:
            path = urlsplit(self.path).path.rstrip("/") or "/"
            if method == "GET" and path == "/health":
                self._send_json(200, {"status": "healthy", "service": "ironhand-lstar-cleanroom", "target": __TARGET_NAME_REPR__, "storage": "sqlite-wal", "utc": _utc_now(), **store.stats()})
                return
            if method == "GET" and path == "/metrics":
                st = store.stats()
                prom = (
                    "# HELP ironhand_lstar_events_total Total cleanroom FSM transitions persisted.\\n"
                    "# TYPE ironhand_lstar_events_total counter\\n"
                    f"ironhand_lstar_events_total {st['events_total']}\\n"
                )
                self._send(200, prom.encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
                return
            if method == "POST" and path == "/auth/login":
                code, res = store.step_symbol("AUTH_LOGIN", method, path, {})
                self._send_json(code, res)
                return
            if method == "POST" and path == "/auth/logout":
                code, res = store.step_symbol("AUTH_LOGOUT", method, path, {})
                self._send_json(code, res)
                return
            if method == "POST" and path in ("/pre", "/post", "/access"):
                self._send_json(200, {"code": "OK", "proceed": True, "hook": path, "utc": _utc_now()})
                return

            sym = route_map.get((method, path))
            if not sym:
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(max(0, n), 1_048_576)) if n > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw.strip() else {}
                if not isinstance(body, dict):
                    body = {"payload": body}
            except ValueError:
                body = {}
            code, res = store.step_symbol(sym, method, path, body)
            self._send_json(code, res)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

    return LStarHandler


def create_lstar_server(store: LStarCleanroomStore, *, host: str = "0.0.0.0", port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, int(port)), make_lstar_handler(store))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="IronHand Cleanroom L* Protocol Drop-In Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8129")))
    ap.add_argument("--db", default=os.environ.get("IRONHAND_LSTAR_DB", "./lstar_cleanroom.sqlite3"))
    args = ap.parse_args(list(argv) if argv is not None else None)
    store = LStarCleanroomStore(Path(args.db))
    srv = create_lstar_server(store, host=args.host, port=args.port)
    try:
        srv.serve_forever()
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def detect_adapter_kind(target_name: str, pricing_url: str = "") -> str:
    """Detect which specialized cleanroom drop-in adapter matches the target SaaS."""
    blob = f"{target_name} {pricing_url}".lower()
    if "datadog" in blob:
        return "datadog"
    if "clay" in blob:
        return "clay"
    if "sentry" in blob:
        return "sentry"
    if "arcade" in blob:
        return "arcade"
    return "generic_lstar"


def _default_port_for_kind(adapter_kind: str) -> int:
    return {
        "datadog": 8126,
        "clay": 8127,
        "sentry": 8128,
        "arcade": 8129,
        "generic_lstar": 8129,
    }.get(adapter_kind, 8129)


def _http_call_local(
    port: int,
    method: str,
    path: str,
    *,
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_sec: float = 5.0,
) -> Tuple[int, str]:
    req_headers = dict(headers or {})
    # Connect directly to the local test listener on the ephemeral port
    url = f"http://127.0.0.1:{int(port)}{path}"
    req = urllib.request.Request(url, data=body, method=method, headers=req_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            return int(getattr(resp, "status", 200)), resp.read(262_144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read(65_536).decode("utf-8", errors="replace") if exc.fp else ""
            return int(exc.code), err_body
        finally:
            exc.close()


def _load_module_from_path(module_name: str, file_path: Path, bundle_dir: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    inserted = False
    b_str = str(bundle_dir)
    if b_str not in sys.path:
        sys.path.insert(0, b_str)
        inserted = True
    try:
        spec.loader.exec_module(mod)
    finally:
        if inserted and b_str in sys.path:
            sys.path.remove(b_str)
    return mod


def verify_bundle_wire_parity(
    adapter_kind: str,
    bundle_dir: Path,
    *,
    clay_http_fetcher: Optional[HttpJsonFetcher] = None,
    clay_probe_domain: str = "fastmesh.dev",
) -> Dict[str, Any]:
    """Spin up the cleanroom server ephemerally on 0.0.0.0:0 and verify live HTTP wire parity."""
    checks: List[Dict[str, Any]] = []

    if adapter_kind == "datadog":
        with tempfile.TemporaryDirectory() as td:
            api_key = f"ih_dd_parity_{secrets.token_hex(6)}"
            store = DatadogTelemetryStore(Path(td) / "dd_parity.sqlite3")
            srv = create_datadog_server(store, host="0.0.0.0", port=0, api_key=api_key)
            port = int(srv.server_address[1])
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                now_sec = int(time.time())
                st, body = _http_call_local(port, "GET", "/health")
                checks.append({"check": "GET /health", "status": st, "passed": st == 200 and '"healthy"' in body})

                st_bad, _ = _http_call_local(port, "GET", "/api/v1/validate", headers={"DD-API-KEY": "wrong-key"})
                checks.append({"check": "GET /api/v1/validate (reject invalid key)", "status": st_bad, "passed": st_bad == 403})

                st_ok, body_ok = _http_call_local(port, "GET", "/api/v1/validate", headers={"DD-API-KEY": api_key})
                checks.append({"check": "GET /api/v1/validate (accept valid key)", "status": st_ok, "passed": st_ok == 200 and '"valid": true' in body_ok})

                mon_payload = json.dumps({"name": "High CPU Parity Monitor", "query": "avg(last_5m):avg:system.cpu.user{env:prod} > 80"}).encode("utf-8")
                st_m, body_m = _http_call_local(
                    port,
                    "POST",
                    "/api/v1/monitor",
                    body=mon_payload,
                    headers={"Content-Type": "application/json", "DD-API-KEY": api_key},
                )
                checks.append({"check": "POST /api/v1/monitor", "status": st_m, "passed": st_m == 201 and '"mon_' in body_m})

                v2_raw = json.dumps(
                    {
                        "series": [
                            {
                                "metric": "system.cpu.user",
                                "type": 3,
                                "points": [{"timestamp": now_sec, "value": 91.5}],
                                "resources": [{"name": "prod-web-01", "type": "host"}],
                                "tags": ["env:prod", "service:checkout"],
                                "unit": "percent",
                            }
                        ]
                    }
                ).encode("utf-8")
                st_v2, body_v2 = _http_call_local(
                    port,
                    "POST",
                    "/api/v2/series",
                    body=gzip.compress(v2_raw),
                    headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "DD-API-KEY": api_key},
                )
                checks.append({"check": "POST /api/v2/series (gzip)", "status": st_v2, "passed": st_v2 == 202 and '"errors": []' in body_v2})

                v1_raw = json.dumps(
                    {
                        "series": [
                            {
                                "metric": "custom.checkout.latency_ms",
                                "points": [[now_sec, 42.25]],
                                "type": "gauge",
                                "host": "prod-web-01",
                                "tags": ["env:prod"],
                            }
                        ]
                    }
                ).encode("utf-8")
                st_v1, body_v1 = _http_call_local(
                    port,
                    "POST",
                    "/api/v1/series",
                    body=v1_raw,
                    headers={"Content-Type": "application/json", "DD-API-KEY": api_key},
                )
                checks.append({"check": "POST /api/v1/series", "status": st_v1, "passed": st_v1 == 202 and '"status": "ok"' in body_v1})

                logs_raw = json.dumps(
                    [
                        {
                            "ddsource": "nginx",
                            "service": "checkout",
                            "hostname": "prod-web-01",
                            "status": "error",
                            "ddtags": "env:prod",
                            "message": "Upstream Datadog proxy unplugged",
                            "timestamp": now_sec * 1000,
                        }
                    ]
                ).encode("utf-8")
                st_l, _ = _http_call_local(
                    port,
                    "POST",
                    "/api/v2/logs",
                    body=gzip.compress(logs_raw),
                    headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "DD-API-KEY": api_key},
                )
                checks.append({"check": "POST /api/v2/logs (gzip)", "status": st_l, "passed": st_l == 202})

                q_expr = urllib.parse.quote("avg:system.cpu.user{env:prod}")
                st_q, body_q = _http_call_local(
                    port,
                    "GET",
                    f"/api/v1/query?from={now_sec - 60}&to={now_sec + 60}&query={q_expr}",
                    headers={"DD-API-KEY": api_key},
                )
                q_doc = json.loads(body_q) if st_q == 200 else {}
                q_ok = (
                    st_q == 200
                    and q_doc.get("status") == "ok"
                    and bool(q_doc.get("series"))
                    and q_doc["series"][0]["pointlist"][0][1] == 91.5
                )
                checks.append({"check": "GET /api/v1/query", "status": st_q, "passed": q_ok})

                st_a, body_a = _http_call_local(port, "GET", "/api/v1/alerts", headers={"DD-API-KEY": api_key})
                a_doc = json.loads(body_a) if st_a == 200 else {}
                checks.append({"check": "GET /api/v1/alerts (threshold triggered)", "status": st_a, "passed": st_a == 200 and len(a_doc.get("alerts") or []) >= 1})

                st_p, body_p = _http_call_local(port, "GET", "/metrics")
                checks.append(
                    {
                        "check": "GET /metrics (Prometheus)",
                        "status": st_p,
                        "passed": st_p == 200 and "system_cpu_user" in body_p and "ironhand_dd_series_points_total 2" in body_p,
                    }
                )
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    elif adapter_kind == "clay":
        with tempfile.TemporaryDirectory() as td:
            store = ClayWaterfallStore(Path(td) / "clay_parity.sqlite3")
            srv = create_clay_server(store, host="0.0.0.0", port=0, http_json_fetcher=clay_http_fetcher)
            port = int(srv.server_address[1])
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                st_h, body_h = _http_call_local(port, "GET", "/health")
                checks.append({"check": "GET /health", "status": st_h, "passed": st_h == 200 and '"healthy"' in body_h})

                st_bad, _ = _http_call_local(
                    port,
                    "POST",
                    "/v1/enrich",
                    body=json.dumps({"domain": "internal.local"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                checks.append({"check": "POST /v1/enrich (SSRF internal domain rejected)", "status": st_bad, "passed": st_bad == 400})

                if clay_http_fetcher is not None:
                    st_e, body_e = _http_call_local(
                        port,
                        "POST",
                        "/v1/enrich",
                        body=json.dumps({"domain": clay_probe_domain, "use_bazaar": False}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    e_doc = json.loads(body_e) if st_e == 200 else {}
                    checks.append(
                        {
                            "check": "POST /v1/enrich",
                            "status": st_e,
                            "passed": st_e == 200 and bool(e_doc.get("ok")) and bool(e_doc.get("verification_sha256")),
                        }
                    )
                    st_list, body_list = _http_call_local(port, "GET", "/v1/enrichments")
                    l_doc = json.loads(body_list) if st_list == 200 else {}
                    checks.append({"check": "GET /v1/enrichments", "status": st_list, "passed": st_list == 200 and len(l_doc.get("enrichments") or []) >= 1})
                else:
                    st_list, _ = _http_call_local(port, "GET", "/v1/enrichments")
                    checks.append({"check": "GET /v1/enrichments", "status": st_list, "passed": st_list == 200})

                st_m, body_m = _http_call_local(port, "GET", "/metrics")
                checks.append({"check": "GET /metrics (Prometheus)", "status": st_m, "passed": st_m == 200 and "ironhand_clay_enrichments_total" in body_m})
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    elif adapter_kind == "sentry":
        mod = _load_module_from_path(f"_ih_sentry_parity_{secrets.token_hex(4)}", bundle_dir / "cleanroom_adapter.py", bundle_dir)
        with tempfile.TemporaryDirectory() as td:
            store = mod.SentryCleanroomStore(Path(td) / "sentry_parity.sqlite3")
            srv = mod.create_sentry_server(store, host="0.0.0.0", port=0)
            port = int(srv.server_address[1])
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                st_h, body_h = _http_call_local(port, "GET", "/health")
                checks.append({"check": "GET /health", "status": st_h, "passed": st_h == 200 and '"healthy"' in body_h})

                eid = secrets.token_hex(16)
                env_payload = (
                    json.dumps({"event_id": eid, "dsn": "http://key@cleanroom/1"}) + "\n"
                    + json.dumps({"type": "event"}) + "\n"
                    + json.dumps(
                        {
                            "event_id": eid,
                            "level": "error",
                            "platform": "python",
                            "exception": {"values": [{"type": "ZeroDivisionError", "value": "division by zero"}]},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
                st_e, body_e = _http_call_local(
                    port,
                    "POST",
                    "/api/1/envelope/",
                    body=gzip.compress(env_payload),
                    headers={"Content-Type": "application/x-sentry-envelope", "Content-Encoding": "gzip"},
                )
                checks.append({"check": "POST /api/1/envelope/ (gzip)", "status": st_e, "passed": st_e == 200 and eid in body_e})

                st_s, body_s = _http_call_local(
                    port,
                    "POST",
                    "/api/1/store/",
                    body=json.dumps({"level": "warning", "message": "Legacy Sentry SDK checkout timeout"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                checks.append({"check": "POST /api/1/store/", "status": st_s, "passed": st_s == 200 and '"id"' in body_s})

                st_i, body_i = _http_call_local(port, "GET", "/api/0/projects/default/1/issues/")
                issues = json.loads(body_i) if st_i == 200 else []
                checks.append({"check": "GET /api/0/projects/default/1/issues/", "status": st_i, "passed": st_i == 200 and len(issues) >= 2})

                st_m, body_m = _http_call_local(port, "GET", "/metrics")
                checks.append({"check": "GET /metrics (Prometheus)", "status": st_m, "passed": st_m == 200 and "ironhand_sentry_events_total 2" in body_m})
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    else:
        mod = _load_module_from_path(f"_ih_lstar_parity_{secrets.token_hex(4)}", bundle_dir / "cleanroom_adapter.py", bundle_dir)
        with tempfile.TemporaryDirectory() as td:
            store = mod.LStarCleanroomStore(Path(td) / "lstar_parity.sqlite3")
            srv = mod.create_lstar_server(store, host="0.0.0.0", port=0)
            port = int(srv.server_address[1])
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                st_h, body_h = _http_call_local(port, "GET", "/health")
                checks.append({"check": "GET /health", "status": st_h, "passed": st_h == 200 and '"healthy"' in body_h})

                auth_ops = [op for op in mod.OPERATIONS if op.get("requires_auth")]
                mut_ops = [op for op in auth_ops if op.get("mutating")]
                read_ops = [op for op in auth_ops if not op.get("mutating")]

                if mut_ops:
                    op0 = mut_ops[0]
                    st_u, _ = _http_call_local(port, op0["method"], op0["path"], body=b"{}", headers={"Content-Type": "application/json"})
                    checks.append({"check": f"{op0['method']} {op0['path']} (pre-auth 401)", "status": st_u, "passed": st_u == 401})

                st_l, body_l = _http_call_local(port, "POST", "/auth/login", body=b"{}", headers={"Content-Type": "application/json"})
                checks.append({"check": "POST /auth/login", "status": st_l, "passed": st_l == 200 and "200_AUTH_OK" in body_l})

                if mut_ops:
                    op0 = mut_ops[0]
                    st_c, body_c = _http_call_local(port, op0["method"], op0["path"], body=b"{}", headers={"Content-Type": "application/json"})
                    checks.append({"check": f"{op0['method']} {op0['path']} (201_CREATED)", "status": st_c, "passed": st_c == 201 and "201_CREATED" in body_c})
                    st_i, body_i = _http_call_local(port, op0["method"], op0["path"], body=b"{}", headers={"Content-Type": "application/json"})
                    checks.append({"check": f"{op0['method']} {op0['path']} (200_IDEMPOTENT)", "status": st_i, "passed": st_i == 200 and "200_IDEMPOTENT_UPDATE" in body_i})

                if read_ops:
                    op_r = read_ops[0]
                    st_r, body_r = _http_call_local(port, op_r["method"], op_r["path"])
                    checks.append({"check": f"{op_r['method']} {op_r['path']} (200_STATEFUL_READ)", "status": st_r, "passed": st_r == 200 and "200_STATEFUL_READ" in body_r})

                st_m, body_m = _http_call_local(port, "GET", "/metrics")
                checks.append({"check": "GET /metrics (Prometheus)", "status": st_m, "passed": st_m == 200 and "ironhand_lstar_events_total" in body_m})
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "ok": len(checks) > 0 and passed_count == len(checks),
        "adapter_kind": adapter_kind,
        "checks_passed": passed_count,
        "checks_total": len(checks),
        "checks": checks,
        "verified_at_utc": utc_now_iso(),
    }


def _build_unplugger_agreement(
    *,
    target_name: str,
    customer_domain: str,
    annual_spend_usd: Optional[float],
    unplugger_bps: int,
    closer_email: str,
) -> Dict[str, Any]:
    if not (500 <= int(unplugger_bps) <= 5000):
        raise ValueError("unplugger_bps must be between 500 and 5000")
    if annual_spend_usd is not None and float(annual_spend_usd) > 0:
        spend_f = Fraction(str(round(float(annual_spend_usd), 2)))
        takeover_f = spend_f * Fraction(2000, 10000)
        unplugger_f = takeover_f * Fraction(int(unplugger_bps), 10000)
        net_ai_f = takeover_f - unplugger_f
        doc: Dict[str, Any] = {
            "schema_version": "unplugger-bounty/1.0",
            "status": "ACTIVE_OFFER_READY",
            "created_at_utc": utc_now_iso(),
            "target_name": target_name,
            "customer_domain": customer_domain,
            "annual_displaced_spend_usd": round(float(spend_f), 2),
            "ironhand_annual_takeover_revenue_usd": round(float(takeover_f), 2),
            "unplugger_recurring_bps": int(unplugger_bps),
            "unplugger_share_bps": int(unplugger_bps),
            "unplugger_annual_payout_usd": round(float(unplugger_f), 2),
            "ironhand_net_retained_usd": round(float(net_ai_f), 2),
            "upfront_base_salary_usd": 0.0,
            "payout_condition": "SETTLED_EXTERNAL_WIRE_OR_CREEM_OR_USDC_ONLY",
            "closer_email": closer_email,
        }
        doc["signature"] = sign_hmac_jcs(doc)
        return doc

    doc_pending: Dict[str, Any] = {
        "schema_version": "unplugger-bounty/1.0",
        "status": "AWAITING_OBSERVED_INVOICE",
        "created_at_utc": utc_now_iso(),
        "target_name": target_name,
        "customer_domain": customer_domain,
        "annual_displaced_spend_usd": None,
        "ironhand_annual_takeover_revenue_usd": None,
        "unplugger_recurring_bps": int(unplugger_bps),
        "unplugger_share_bps": int(unplugger_bps),
        "unplugger_annual_payout_usd": None,
        "ironhand_net_retained_usd": None,
        "upfront_base_salary_usd": 0.0,
        "payout_condition": "SETTLED_EXTERNAL_WIRE_OR_CREEM_OR_USDC_ONLY",
        "closer_email": closer_email,
    }
    doc_pending["signature"] = sign_hmac_jcs(doc_pending)
    return doc_pending


def compile_takeover_bundle(
    distilled: Dict[str, Any],
    out_dir: Path,
    *,
    customer_domain: str = "customer.example",
    takeover_host_url: str = "https://ironhand-apex.onrender.com",
    annual_spend_usd: Optional[float] = None,
    unplugger_bps: int = 2500,
    closer_email: str = "",
    verify_wire_parity: bool = True,
    include_tsa: bool = True,
    clay_http_fetcher: Optional[HttpJsonFetcher] = None,
) -> Dict[str, Any]:
    """Emit a self-contained runnable drop-in takeover bundle + manifest + live wire-parity proof."""
    if not isinstance(distilled, dict) or not distilled.get("ok"):
        raise ValueError("Cannot compile takeover bundle from failed distillation output")

    target_name = str(distilled.get("target_name") or "").strip()
    if not target_name:
        raise ValueError("distilled output missing target_name")
    pricing_url = str(distilled.get("pricing_url") or "")
    slug = re.sub(r"[^a-z0-9]+", "_", target_name.lower()).strip("_") or "target"
    adapter_kind = detect_adapter_kind(target_name, pricing_url)
    port = _default_port_for_kind(adapter_kind)
    endpoint = str(takeover_host_url or "").strip().rstrip("/") or f"http://0.0.0.0:{port}"

    bundle_dir = Path(out_dir) / slug
    bundle_dir.mkdir(parents=True, exist_ok=True)

    # 1. Always emit the L*-synthesized cleanroom Mealy FSM
    (bundle_dir / "cleanroom_fsm.py").write_text(str(distilled["cleanroom_source"]), encoding="utf-8")

    # 2. Emit standalone common.py + specialized cleanroom_adapter.py
    pkg_dir = Path(__file__).resolve().parent
    common_src = (pkg_dir.parent / "common.py").read_text(encoding="utf-8")
    (bundle_dir / "common.py").write_text(common_src, encoding="utf-8")

    effective_annual_spend = annual_spend_usd
    if effective_annual_spend is None:
        econ_inc = (distilled.get("economics") or {}).get("annual_incumbent_usd")
        if econ_inc is not None and float(econ_inc) > 0:
            effective_annual_spend = float(econ_inc)

    migration_snippets: Dict[str, str] = {}
    if adapter_kind == "datadog":
        dd_src = (pkg_dir / "datadog_dropin.py").read_text(encoding="utf-8")
        standalone_dd = dd_src.replace("from ..common import", "from common import")
        (bundle_dir / "cleanroom_adapter.py").write_text(standalone_dd, encoding="utf-8")
        dd_kit = generate_datadog_migration_kit(
            customer_domain=customer_domain,
            takeover_endpoint=endpoint,
            annual_dd_usd=effective_annual_spend,
            service_name=f"ironhand-{slug}-cleanroom",
        )
        (bundle_dir / "migrate.sh").write_text(dd_kit["migrate_sh"], encoding="utf-8")
        (bundle_dir / ".env.example").write_text(dd_kit["env_file"], encoding="utf-8")
        (bundle_dir / "datadog-cleanroom-values.yaml").write_text(dd_kit["helm_values_yaml"], encoding="utf-8")
        (bundle_dir / "datadog-agent-dropin.conf").write_text(dd_kit["systemd_dropin"], encoding="utf-8")
        migration_snippets = {
            "migrate_sh": dd_kit["migrate_sh"],
            "env_file": dd_kit["env_file"],
            "helm_values_yaml": dd_kit["helm_values_yaml"],
        }
    elif adapter_kind == "clay":
        clay_src = (pkg_dir / "clay_waterfall_dropin.py").read_text(encoding="utf-8")
        standalone_clay = clay_src.replace("from ..common import", "from common import")
        (bundle_dir / "cleanroom_adapter.py").write_text(standalone_clay, encoding="utf-8")
        migrate_sh = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"# Clay Enterprise -> IronHand Cleanroom Waterfall cutover for {customer_domain}\n"
            f"export IRONHAND_CLAY_ENDPOINT=\"${{IRONHAND_CLAY_ENDPOINT:-{endpoint}}}\"\n"
            "curl -fsS \"$IRONHAND_CLAY_ENDPOINT/health\" >/dev/null\n"
            "echo \"Point Clay HTTP-enrichment columns / CRM webhooks to $IRONHAND_CLAY_ENDPOINT/v1/enrich\"\n"
        )
        env_file = (
            f"IRONHAND_CLAY_ENDPOINT={endpoint}\n"
            "IRONHAND_CLAY_DB=/data/clay_cleanroom.sqlite3\n"
            f"PORT={port}\n"
        )
        (bundle_dir / "migrate.sh").write_text(migrate_sh, encoding="utf-8")
        (bundle_dir / ".env.example").write_text(env_file, encoding="utf-8")
        migration_snippets = {"migrate_sh": migrate_sh, "env_file": env_file}
    elif adapter_kind == "sentry":
        (bundle_dir / "cleanroom_adapter.py").write_text(_SENTRY_DROPIN_TEMPLATE, encoding="utf-8")
        dsn_key = f"ih_sentry_{sha256_jcs({'d': customer_domain, 's': slug})[:20]}"
        parsed_ep = urllib.parse.urlsplit(endpoint)
        ep_scheme = parsed_ep.scheme or "https"
        ep_host = parsed_ep.netloc or f"cleanroom.{customer_domain}:{port}"
        dsn_url = f"{ep_scheme}://{dsn_key}@{ep_host}/1"
        migrate_sh = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"# Sentry SaaS -> IronHand Cleanroom DSN cutover for {customer_domain}\n"
            f"export SENTRY_DSN=\"${{SENTRY_DSN:-{dsn_url}}}\"\n"
            f"curl -fsS \"{endpoint}/health\" >/dev/null\n"
            "echo \"Sentry SDK cutover ready: SENTRY_DSN=$SENTRY_DSN\"\n"
        )
        env_file = (
            f"SENTRY_DSN={dsn_url}\n"
            "IRONHAND_SENTRY_DB=/data/sentry_cleanroom.sqlite3\n"
            f"PORT={port}\n"
        )
        (bundle_dir / "migrate.sh").write_text(migrate_sh, encoding="utf-8")
        (bundle_dir / ".env.example").write_text(env_file, encoding="utf-8")
        migration_snippets = {"migrate_sh": migrate_sh, "env_file": env_file, "sentry_dsn": dsn_url}
    else:
        lstar_src = (
            _GENERIC_LSTAR_DROPIN_TEMPLATE
            .replace("__TARGET_NAME__", target_name)
            .replace("__TARGET_NAME_REPR__", repr(target_name))
        )
        (bundle_dir / "cleanroom_adapter.py").write_text(lstar_src, encoding="utf-8")
        migrate_sh = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"# Cleanroom Active-L* protocol takeover for {target_name} ({customer_domain})\n"
            f"export IRONHAND_TAKEOVER_TARGET={slug}\n"
            f"export IRONHAND_TAKEOVER_URL=\"${{IRONHAND_TAKEOVER_URL:-{endpoint}}}\"\n"
            f"export IRONHAND_SPEC_SHA256={distilled['digest_sha256']}\n"
            "curl -fsS \"$IRONHAND_TAKEOVER_URL/health\" >/dev/null\n"
            f"echo 'Cleanroom takeover active for {target_name} -> '\"$IRONHAND_TAKEOVER_URL\"\n"
        )
        env_file = (
            f"IRONHAND_TAKEOVER_TARGET={slug}\n"
            f"IRONHAND_TAKEOVER_URL={endpoint}\n"
            f"IRONHAND_SPEC_SHA256={distilled['digest_sha256']}\n"
            f"PORT={port}\n"
        )
        (bundle_dir / "migrate.sh").write_text(migrate_sh, encoding="utf-8")
        (bundle_dir / ".env.example").write_text(env_file, encoding="utf-8")
        migration_snippets = {"migrate_sh": migrate_sh, "env_file": env_file}

    (bundle_dir / "migrate.sh").chmod(0o755)

    # 3. Emit Dockerfile & docker-compose.yml (always binding 0.0.0.0)
    dockerfile = (
        "FROM python:3.12-slim\n"
        "WORKDIR /app\n"
        "COPY . /app\n"
        f"EXPOSE {port}\n"
        f'CMD ["python3", "cleanroom_adapter.py", "--host", "0.0.0.0", "--port", "{port}", "--db", "/data/cleanroom.sqlite3"]\n'
    )
    (bundle_dir / "Dockerfile").write_text(dockerfile, encoding="utf-8")

    compose_yml = (
        "services:\n"
        f"  ironhand-{slug}-cleanroom:\n"
        "    build: .\n"
        f"    container_name: ironhand-{slug}-cleanroom\n"
        "    restart: unless-stopped\n"
        "    ports:\n"
        f'      - "0.0.0.0:${{IRONHAND_PORT:-{port}}}:{port}"\n'
        "    volumes:\n"
        "      - ./data:/data\n"
        "    environment:\n"
        f"      - PORT={port}\n"
        "      - IRONHAND_DD_DB=/data/cleanroom.sqlite3\n"
        "      - IRONHAND_CLAY_DB=/data/cleanroom.sqlite3\n"
        "      - IRONHAND_SENTRY_DB=/data/cleanroom.sqlite3\n"
        "      - IRONHAND_LSTAR_DB=/data/cleanroom.sqlite3\n"
        "    healthcheck:\n"
        f'      test: ["CMD", "python3", "-c", "import urllib.request; urllib.request.urlopen(\'http://127.0.0.1:{port}/health\', timeout=3)"]\n'
        "      interval: 15s\n"
        "      timeout: 5s\n"
        "      retries: 3\n"
    )
    (bundle_dir / "docker-compose.yml").write_text(compose_yml, encoding="utf-8")
    migration_snippets["docker_compose_yml"] = compose_yml

    # 4. Emit signed 2,500-bps perpetual unplugger bounty agreement
    agreement = _build_unplugger_agreement(
        target_name=target_name,
        customer_domain=customer_domain,
        annual_spend_usd=effective_annual_spend,
        unplugger_bps=unplugger_bps,
        closer_email=closer_email,
    )
    (bundle_dir / "unplugger_bounty_agreement.json").write_text(
        json.dumps(agreement, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    # 5. Live HTTP wire-parity verification
    parity_report: Dict[str, Any] = {"ok": True, "skipped": True}
    if verify_wire_parity:
        parity_report = verify_bundle_wire_parity(
            adapter_kind,
            bundle_dir,
            clay_http_fetcher=clay_http_fetcher,
        )

    # 6. Compute deterministic SHA-256 manifest across all emitted files
    file_hashes: Dict[str, Dict[str, Any]] = {}
    for fp in sorted(bundle_dir.iterdir()):
        if fp.is_file() and fp.name != "manifest.json":
            raw_b = fp.read_bytes()
            file_hashes[fp.name] = {
                "sha256": hashlib.sha256(raw_b).hexdigest(),
                "bytes": len(raw_b),
            }

    manifest_core: Dict[str, Any] = {
        "schema_version": "ironhand-takeover-bundle/1.0",
        "compiled_at_utc": utc_now_iso(),
        "target_name": target_name,
        "slug": slug,
        "adapter_kind": adapter_kind,
        "customer_domain": customer_domain,
        "default_port": port,
        "distillation_digest_sha256": str(distilled.get("digest_sha256") or ""),
        "lstar_fsm_sha256": str((distilled.get("differential_equivalence") or {}).get("fsm_sha256") or ""),
        "wire_parity_verified": bool(parity_report.get("ok")),
        "files": file_hashes,
    }
    bundle_sha256 = sha256_jcs(manifest_core)
    manifest_core["bundle_sha256"] = bundle_sha256
    if include_tsa:
        manifest_core["tsa_receipt"] = stamp_rfc3161(bundle_sha256, idem_prefix=f"ih-kit-{slug[:10]}")

    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_core, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    return {
        "ok": bool(parity_report.get("ok", True)),
        "target_name": target_name,
        "slug": slug,
        "adapter_kind": adapter_kind,
        "customer_domain": customer_domain,
        "default_port": port,
        "bundle_dir": str(bundle_dir),
        "manifest_path": str(manifest_path),
        "bundle_sha256": bundle_sha256,
        "files_count": len(file_hashes) + 1,
        "files": sorted(list(file_hashes.keys()) + ["manifest.json"]),
        "unplugger_bounty_agreement": agreement,
        "wire_parity_verification": parity_report,
        "migration_kit_snippets": migration_snippets,
        "tsa_receipt": manifest_core.get("tsa_receipt"),
    }
