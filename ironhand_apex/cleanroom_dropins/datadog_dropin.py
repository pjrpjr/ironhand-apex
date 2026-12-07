"""Wire-compatible Datadog Agent cleanroom intake, query, alerting, and migration kit server."""

from __future__ import annotations

import argparse
from collections import defaultdict
from fractions import Fraction
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, urlsplit
import urllib.request
import zlib

from ..common import sha256_jcs, utc_now_iso, validate_public_url

_DD_TYPE_MAP: Dict[Any, str] = {
    0: "unspecified",
    1: "count",
    2: "rate",
    3: "gauge",
    "0": "unspecified",
    "1": "count",
    "2": "rate",
    "3": "gauge",
    "count": "count",
    "rate": "rate",
    "gauge": "gauge",
    "distribution": "distribution",
}
_VALID_COMPARATORS = frozenset({">", ">=", "<", "<=", "=="})
_DD_QUERY_RE = re.compile(
    r"^(?:(?P<aggr>avg|sum|min|max|count)\s*:\s*)?(?P<metric>[A-Za-z0-9_.\-/]+)(?:\{(?P<scope>[^}]*)\})?",
    re.IGNORECASE,
)
_DD_MONITOR_QUERY_RE = re.compile(
    r"(?:(?:avg|sum|min|max|count)\([^)]*\)\s*:\s*)?"
    r"(?:(?P<aggr>avg|sum|min|max|count)\s*:\s*)?"
    r"(?P<metric>[A-Za-z0-9_.\-/]+)"
    r"(?:\{(?P<scope>[^}]*)\})?"
    r"\s*(?P<op>>=|<=|==|>|<)\s*"
    r"(?P<threshold>-?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_PROM_NAME_RE = re.compile(r"[^a-zA-Z0-9_:]")
_DOMAIN_CLEAN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


def _normalize_timestamp_sec(raw_ts: Any) -> float:
    if raw_ts is None:
        return time.time()
    try:
        val = float(raw_ts)
    except (TypeError, ValueError):
        return time.time()
    if val > 1e14:  # nanoseconds
        return val / 1e9
    if val > 1e11:  # milliseconds
        return val / 1e3
    return val


def _normalize_timestamp_ms(raw_ts: Any) -> int:
    return int(round(_normalize_timestamp_sec(raw_ts) * 1000.0))


def _decompress_payload(raw_bytes: bytes, content_encoding: str) -> bytes:
    enc = (content_encoding or "").strip().lower()
    if enc == "gzip" or raw_bytes[:2] == b"\x1f\x8b":
        return gzip.decompress(raw_bytes)
    if enc == "deflate":
        try:
            return zlib.decompress(raw_bytes)
        except zlib.error:
            return zlib.decompress(raw_bytes, -zlib.MAX_WBITS)
    return raw_bytes


def _prom_metric_name(metric: str) -> str:
    cleaned = _PROM_NAME_RE.sub("_", str(metric or "unknown_metric"))
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"dd_{cleaned}"
    return cleaned


def _prom_escape_label(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _parse_tag_filters(scope: str) -> List[str]:
    clean = (scope or "").strip()
    if not clean or clean == "*":
        return []
    return [tok.strip() for tok in clean.split(",") if tok.strip() and tok.strip() != "*"]


def _tags_match(point_tags: Sequence[str], required_tags: Sequence[str], host: str = "") -> bool:
    if not required_tags:
        return True
    tag_set = {str(t).strip().lower() for t in point_tags if str(t).strip()}
    if host:
        tag_set.add(f"host:{host.strip().lower()}")
    for req in required_tags:
        if req.lower() not in tag_set:
            return False
    return True


def _compare_threshold(observed: float, comparator: str, threshold: float) -> bool:
    if comparator == ">":
        return observed > threshold
    if comparator == ">=":
        return observed >= threshold
    if comparator == "<":
        return observed < threshold
    if comparator == "<=":
        return observed <= threshold
    if comparator == "==":
        return observed == threshold
    return False


def parse_datadog_query(query: str) -> Dict[str, Any]:
    """Parse Datadog query string like 'avg:system.cpu.user{env:prod,host:web-01}'."""
    raw = str(query or "").strip()
    m = _DD_QUERY_RE.match(raw)
    if not m:
        raise ValueError(f"Invalid Datadog query syntax: {raw!r}")
    aggr = (m.group("aggr") or "avg").lower()
    metric = m.group("metric")
    scope = (m.group("scope") or "*").strip()
    return {
        "aggr": aggr,
        "metric": metric,
        "scope": scope or "*",
        "required_tags": _parse_tag_filters(scope),
    }


def _dispatch_alert_webhook(webhook_url: str, event: Dict[str, Any], timeout_sec: float = 5.0) -> str:
    try:
        clean_url = validate_public_url(webhook_url, resolve_dns=True)
    except ValueError as exc:
        return f"blocked:{exc}"
    body = json.dumps(event, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        clean_url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "IronHandDatadogCleanroom/1.0",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            return f"http_{int(getattr(resp, 'status', 200))}"
    except Exception as exc:
        return f"error:{type(exc).__name__}"


class DatadogTelemetryStore:
    """Thread-safe SQLite WAL persistence for Datadog series, logs, and threshold alerts."""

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
                CREATE TABLE IF NOT EXISTS dd_series_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric TEXT NOT NULL,
                    metric_type TEXT NOT NULL,
                    host TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    ts_sec REAL NOT NULL,
                    val REAL NOT NULL,
                    ingested_at_utc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dd_series_metric_ts
                    ON dd_series_points(metric, ts_sec);

                CREATE TABLE IF NOT EXISTS dd_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ddsource TEXT NOT NULL,
                    service TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    status TEXT NOT NULL,
                    ddtags TEXT NOT NULL,
                    message TEXT NOT NULL,
                    ts_ms INTEGER NOT NULL,
                    raw_json TEXT NOT NULL,
                    ingested_at_utc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dd_logs_service_ts
                    ON dd_logs(service, ts_ms);

                CREATE TABLE IF NOT EXISTS dd_alert_rules (
                    rule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    comparator TEXT NOT NULL,
                    threshold REAL NOT NULL,
                    tag_filter TEXT NOT NULL,
                    webhook_url TEXT NOT NULL,
                    state TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    last_evaluated_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS dd_alert_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    observed_value REAL NOT NULL,
                    threshold REAL NOT NULL,
                    comparator TEXT NOT NULL,
                    host TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    triggered_at_utc TEXT NOT NULL,
                    webhook_status TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "DatadogTelemetryStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def create_alert_rule(
        self,
        *,
        name: str,
        metric: str = "",
        comparator: str = ">",
        threshold: Optional[float] = None,
        tag_filter: str = "*",
        query: str = "",
        webhook_url: str = "",
    ) -> Dict[str, Any]:
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Monitor name is required")

        eff_metric = str(metric or "").strip()
        eff_comp = str(comparator or ">").strip()
        eff_thresh = threshold
        eff_tags = str(tag_filter or "*").strip()

        if query and (not eff_metric or eff_thresh is None):
            m = _DD_MONITOR_QUERY_RE.search(str(query).strip())
            if not m:
                raise ValueError(f"Could not parse Datadog monitor query: {query!r}")
            eff_metric = m.group("metric")
            eff_comp = m.group("op")
            eff_thresh = float(m.group("threshold"))
            eff_tags = (m.group("scope") or "*").strip()

        if not eff_metric:
            raise ValueError("Monitor metric is required")
        if eff_comp not in _VALID_COMPARATORS:
            raise ValueError(f"Unsupported comparator {eff_comp!r}")
        if eff_thresh is None:
            raise ValueError("Monitor threshold is required")
        clean_webhook = str(webhook_url or "").strip()
        if clean_webhook:
            validate_public_url(clean_webhook, resolve_dns=False)

        now = utc_now_iso()
        rule_id = f"mon_{secrets.token_hex(6)}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO dd_alert_rules
                (rule_id, name, metric, comparator, threshold, tag_filter, webhook_url, state, created_at_utc, last_evaluated_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'OK', ?, ?)
                """,
                (rule_id, clean_name, eff_metric, eff_comp, float(eff_thresh), eff_tags or "*", clean_webhook, now, now),
            )
            self._conn.commit()
        return {
            "id": rule_id,
            "rule_id": rule_id,
            "name": clean_name,
            "metric": eff_metric,
            "comparator": eff_comp,
            "threshold": float(eff_thresh),
            "tag_filter": eff_tags or "*",
            "webhook_url": clean_webhook,
            "overall_state": "OK",
            "created_at_utc": now,
        }

    def list_alert_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT rule_id, name, metric, comparator, threshold, tag_filter, webhook_url, state, created_at_utc, last_evaluated_utc "
                "FROM dd_alert_rules ORDER BY created_at_utc DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_alert_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, rule_id, rule_name, metric, observed_value, threshold, comparator, host, tags_json, triggered_at_utc, webhook_status "
                "FROM dd_alert_events ORDER BY id DESC LIMIT ?",
                (lim,),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["tags"] = json.loads(item.pop("tags_json"))
            out.append(item)
        return out

    def _evaluate_alerts_for_points(self, points: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not points:
            return []
        metrics = sorted({p["metric"] for p in points})
        placeholders = ",".join("?" for _ in metrics)
        with self._lock:
            rules = self._conn.execute(
                f"SELECT rule_id, name, metric, comparator, threshold, tag_filter, webhook_url, state "
                f"FROM dd_alert_rules WHERE metric IN ({placeholders})",
                tuple(metrics),
            ).fetchall()
        if not rules:
            return []

        rules_by_metric: Dict[str, List[sqlite3.Row]] = defaultdict(list)
        for r in rules:
            rules_by_metric[r["metric"]].append(r)

        triggered: List[Dict[str, Any]] = []
        now = utc_now_iso()
        pending_webhooks: List[Tuple[int, str, Dict[str, Any]]] = []

        with self._lock:
            for pt in points:
                for rule in rules_by_metric.get(pt["metric"], ()):
                    req_tags = _parse_tag_filters(rule["tag_filter"])
                    if not _tags_match(pt["tags"], req_tags, host=pt["host"]):
                        continue
                    is_firing = _compare_threshold(float(pt["val"]), str(rule["comparator"]), float(rule["threshold"]))
                    new_state = "Alert" if is_firing else "OK"
                    self._conn.execute(
                        "UPDATE dd_alert_rules SET state = ?, last_evaluated_utc = ? WHERE rule_id = ?",
                        (new_state, now, rule["rule_id"]),
                    )
                    if is_firing:
                        cur = self._conn.execute(
                            """
                            INSERT INTO dd_alert_events
                            (rule_id, rule_name, metric, observed_value, threshold, comparator, host, tags_json, triggered_at_utc, webhook_status)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'not_configured')
                            """,
                            (
                                rule["rule_id"],
                                rule["name"],
                                pt["metric"],
                                float(pt["val"]),
                                float(rule["threshold"]),
                                rule["comparator"],
                                pt["host"],
                                json.dumps(pt["tags"], ensure_ascii=False),
                                now,
                            ),
                        )
                        ev_id = int(cur.lastrowid or 0)
                        ev = {
                            "event_id": ev_id,
                            "rule_id": rule["rule_id"],
                            "rule_name": rule["name"],
                            "metric": pt["metric"],
                            "observed_value": float(pt["val"]),
                            "threshold": float(rule["threshold"]),
                            "comparator": rule["comparator"],
                            "host": pt["host"],
                            "tags": list(pt["tags"]),
                            "triggered_at_utc": now,
                        }
                        triggered.append(ev)
                        if rule["webhook_url"]:
                            pending_webhooks.append((ev_id, str(rule["webhook_url"]), ev))
            self._conn.commit()

        for ev_id, wurl, ev in pending_webhooks:
            w_status = _dispatch_alert_webhook(wurl, ev)
            ev["webhook_status"] = w_status
            with self._lock:
                self._conn.execute(
                    "UPDATE dd_alert_events SET webhook_status = ? WHERE id = ?",
                    (w_status, ev_id),
                )
                self._conn.commit()
        return triggered

    def ingest_series_v2(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Ingest Datadog Agent /api/v2/series payload into SQLite WAL."""
        series_list = payload.get("series")
        if not isinstance(series_list, list):
            raise ValueError("Payload must include a 'series' list")
        now = utc_now_iso()
        rows: List[Tuple[str, str, str, str, str, float, float, str]] = []
        eval_points: List[Dict[str, Any]] = []

        for item in series_list:
            if not isinstance(item, dict):
                continue
            metric = str(item.get("metric") or "").strip()
            if not metric:
                continue
            mtype = _DD_TYPE_MAP.get(item.get("type"), "gauge")
            unit = str(item.get("unit") or "")
            tags = [str(t) for t in (item.get("tags") or []) if str(t).strip()]
            host = ""
            for res in item.get("resources") or []:
                if isinstance(res, dict) and str(res.get("type") or "").lower() == "host":
                    host = str(res.get("name") or "")
                    break
            if not host:
                host = str(item.get("host") or "")
            for pt in item.get("points") or []:
                if isinstance(pt, dict):
                    ts_sec = _normalize_timestamp_sec(pt.get("timestamp"))
                    val = float(pt.get("value"))
                elif isinstance(pt, (list, tuple)) and len(pt) >= 2:
                    ts_sec = _normalize_timestamp_sec(pt[0])
                    val = float(pt[1])
                else:
                    continue
                rows.append((metric, mtype, host, json.dumps(tags, ensure_ascii=False), unit, ts_sec, val, now))
                eval_points.append({"metric": metric, "host": host, "tags": tags, "ts_sec": ts_sec, "val": val})

        with self._lock:
            if rows:
                self._conn.executemany(
                    """
                    INSERT INTO dd_series_points
                    (metric, metric_type, host, tags_json, unit, ts_sec, val, ingested_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                self._conn.commit()
        alerts = self._evaluate_alerts_for_points(eval_points)
        return {"ingested_points": len(rows), "alerts_triggered": alerts}

    def ingest_series_v1(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Ingest Datadog Agent /api/v1/series payload into SQLite WAL."""
        series_list = payload.get("series")
        if not isinstance(series_list, list):
            raise ValueError("Payload must include a 'series' list")
        normalized_v2 = []
        for item in series_list:
            if not isinstance(item, dict):
                continue
            pts = []
            for p in item.get("points") or []:
                if isinstance(p, (list, tuple)) and len(p) >= 2:
                    pts.append({"timestamp": p[0], "value": p[1]})
                elif isinstance(p, dict):
                    pts.append(p)
            normalized_v2.append(
                {
                    "metric": item.get("metric"),
                    "type": item.get("type") or "gauge",
                    "host": item.get("host") or "",
                    "tags": item.get("tags") or [],
                    "unit": item.get("unit") or "",
                    "points": pts,
                }
            )
        return self.ingest_series_v2({"series": normalized_v2})

    def ingest_logs_v2(self, payload: Any) -> Dict[str, Any]:
        """Ingest Datadog Agent /api/v2/logs payload (list or single dict) into SQLite WAL."""
        if isinstance(payload, dict):
            entries = [payload]
        elif isinstance(payload, list):
            entries = [e for e in payload if isinstance(e, dict)]
        else:
            raise ValueError("Logs payload must be a JSON list or object")

        now = utc_now_iso()
        rows: List[Tuple[str, str, str, str, str, str, int, str, str]] = []
        for entry in entries:
            ddsource = str(entry.get("ddsource") or entry.get("source") or "custom")
            service = str(entry.get("service") or "default")
            hostname = str(entry.get("hostname") or entry.get("host") or "")
            status = str(entry.get("status") or entry.get("level") or "info").lower()
            raw_tags = entry.get("ddtags") or entry.get("tags") or ""
            ddtags = ",".join(str(t) for t in raw_tags) if isinstance(raw_tags, list) else str(raw_tags)
            msg = entry.get("message")
            message = msg if isinstance(msg, str) else json.dumps(msg if msg is not None else entry, ensure_ascii=False)
            ts_ms = _normalize_timestamp_ms(entry.get("timestamp"))
            rows.append(
                (ddsource, service, hostname, status, ddtags, message, ts_ms, json.dumps(entry, ensure_ascii=False), now)
            )
        with self._lock:
            if rows:
                self._conn.executemany(
                    """
                    INSERT INTO dd_logs
                    (ddsource, service, hostname, status, ddtags, message, ts_ms, raw_json, ingested_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                self._conn.commit()
        return {"ingested_logs": len(rows)}

    def query_logs(self, *, service: str = "", status: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        clauses: List[str] = []
        params: List[Any] = []
        if service:
            clauses.append("service = ?")
            params.append(service)
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(lim)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT id, ddsource, service, hostname, status, ddtags, message, ts_ms, ingested_at_utc "
                f"FROM dd_logs {where} ORDER BY ts_ms DESC, id DESC LIMIT ?",
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def query_series_v1(self, *, query: str, from_ts: float, to_ts: float) -> Dict[str, Any]:
        """Execute Datadog /api/v1/query against persisted SQLite WAL time-series."""
        parsed = parse_datadog_query(query)
        f_sec = _normalize_timestamp_sec(from_ts)
        t_sec = _normalize_timestamp_sec(to_ts)
        if t_sec < f_sec:
            f_sec, t_sec = t_sec, f_sec

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT metric, host, tags_json, unit, ts_sec, val
                FROM dd_series_points
                WHERE metric = ? AND ts_sec >= ? AND ts_sec <= ?
                ORDER BY ts_sec ASC
                """,
                (parsed["metric"], f_sec, t_sec),
            ).fetchall()

        buckets: Dict[int, List[float]] = defaultdict(list)
        unit = ""
        for r in rows:
            pt_tags = json.loads(r["tags_json"])
            if not _tags_match(pt_tags, parsed["required_tags"], host=r["host"]):
                continue
            if not unit and r["unit"]:
                unit = str(r["unit"])
            ts_ms = int(round(float(r["ts_sec"]) * 1000.0))
            buckets[ts_ms].append(float(r["val"]))

        aggr = parsed["aggr"]
        pointlist: List[List[float]] = []
        for ts_ms in sorted(buckets.keys()):
            vals = buckets[ts_ms]
            if aggr == "sum":
                agg_v = sum(vals)
            elif aggr == "min":
                agg_v = min(vals)
            elif aggr == "max":
                agg_v = max(vals)
            elif aggr == "count":
                agg_v = float(len(vals))
            else:
                agg_v = sum(vals) / len(vals)
            pointlist.append([float(ts_ms), round(agg_v, 6)])

        series_out: List[Dict[str, Any]] = []
        if pointlist:
            series_out.append(
                {
                    "metric": parsed["metric"],
                    "display_name": parsed["metric"],
                    "scope": parsed["scope"],
                    "aggr": aggr,
                    "unit": unit,
                    "pointlist": pointlist,
                    "length": len(pointlist),
                    "start": int(pointlist[0][0]),
                    "end": int(pointlist[-1][0]),
                }
            )

        return {
            "status": "ok",
            "res_type": "time_series",
            "from_date": int(round(f_sec * 1000.0)),
            "to_date": int(round(t_sec * 1000.0)),
            "query": query,
            "series": series_out,
        }

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            pts = int(self._conn.execute("SELECT COUNT(*) FROM dd_series_points").fetchone()[0])
            logs = int(self._conn.execute("SELECT COUNT(*) FROM dd_logs").fetchone()[0])
            rules = int(self._conn.execute("SELECT COUNT(*) FROM dd_alert_rules").fetchone()[0])
            firing = int(self._conn.execute("SELECT COUNT(*) FROM dd_alert_rules WHERE state = 'Alert'").fetchone()[0])
            events = int(self._conn.execute("SELECT COUNT(*) FROM dd_alert_events").fetchone()[0])
        return {
            "series_points": pts,
            "logs": logs,
            "alert_rules": rules,
            "firing_alerts": firing,
            "alert_events": events,
        }

    def export_prometheus_text(self) -> str:
        """Render Prometheus exposition format (0.0.4) of operational counters & latest series."""
        st = self.stats()
        lines: List[str] = [
            "# HELP ironhand_dd_series_points_total Total Datadog series points ingested into cleanroom SQLite WAL.",
            "# TYPE ironhand_dd_series_points_total counter",
            f"ironhand_dd_series_points_total {st['series_points']}",
            "# HELP ironhand_dd_logs_total Total Datadog v2 log records ingested into cleanroom SQLite WAL.",
            "# TYPE ironhand_dd_logs_total counter",
            f"ironhand_dd_logs_total {st['logs']}",
            "# HELP ironhand_dd_alert_rules_total Configured cleanroom threshold monitor rules.",
            "# TYPE ironhand_dd_alert_rules_total gauge",
            f"ironhand_dd_alert_rules_total {st['alert_rules']}",
            "# HELP ironhand_dd_alerts_firing_total Active firing cleanroom threshold monitors.",
            "# TYPE ironhand_dd_alerts_firing_total gauge",
            f"ironhand_dd_alerts_firing_total {st['firing_alerts']}",
        ]
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.metric, p.metric_type, p.host, p.tags_json, p.val, p.ts_sec
                FROM dd_series_points p
                INNER JOIN (
                    SELECT metric, host, tags_json, MAX(id) AS max_id
                    FROM dd_series_points
                    GROUP BY metric, host, tags_json
                ) latest ON p.id = latest.max_id
                ORDER BY p.metric ASC, p.host ASC
                """
            ).fetchall()

        emitted_headers = set()
        for r in rows:
            pname = _prom_metric_name(r["metric"])
            if pname not in emitted_headers:
                ptype = "counter" if r["metric_type"] == "count" else "gauge"
                lines.append(f"# HELP {pname} Cleanroom Datadog drop-in series metric ({r['metric']}).")
                lines.append(f"# TYPE {pname} {ptype}")
                emitted_headers.add(pname)
            labels: List[str] = []
            if r["host"]:
                labels.append(f'host="{_prom_escape_label(r["host"])}"')
            for tag in json.loads(r["tags_json"]):
                t_str = str(tag)
                if ":" in t_str:
                    k, v = t_str.split(":", 1)
                    lk = re.sub(r"[^a-zA-Z0-9_]", "_", k.strip())
                    if lk and not lk[0].isdigit() and lk != "host":
                        labels.append(f'{lk}="{_prom_escape_label(v.strip())}"')
            lbl_str = "{" + ",".join(labels) + "}" if labels else ""
            lines.append(f"{pname}{lbl_str} {float(r['val'])}")
        return "\n".join(lines) + "\n"


def make_datadog_handler(
    store: DatadogTelemetryStore,
    *,
    api_key: str = "",
) -> type[BaseHTTPRequestHandler]:
    expected_key = str(api_key or "").strip()

    class DatadogDropInHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-IronHand-Cleanroom", "datadog-dropin/1.0")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))

        def _check_api_key(self, query_params: Dict[str, List[str]]) -> bool:
            if not expected_key:
                return True
            hdr = (self.headers.get("DD-API-KEY") or self.headers.get("dd-api-key") or "").strip()
            qkey = (query_params.get("api_key") or [""])[0].strip()
            candidate = hdr or qkey
            return secrets.compare_digest(candidate, expected_key)

        def _read_body_json(self) -> Any:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(max(0, length), 8 * 1024 * 1024)) if length > 0 else b"{}"
            decompressed = _decompress_payload(raw, self.headers.get("Content-Encoding") or "")
            text = decompressed.decode("utf-8")
            try:
                return json.loads(text)
            except ValueError:
                # Support newline-delimited JSON logs as sent by some Datadog log shippers
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                if len(lines) > 1:
                    return [json.loads(ln) for ln in lines]
                raise

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path == "/health":
                st = store.stats()
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "service": "ironhand-datadog-cleanroom",
                        "storage": "sqlite-wal",
                        "utc": utc_now_iso(),
                        **st,
                    },
                )
                return

            if path == "/metrics":
                prom = store.export_prometheus_text().encode("utf-8")
                self._send(200, prom, "text/plain; version=0.0.4; charset=utf-8")
                return

            if path == "/api/v1/validate":
                if not self._check_api_key(qs):
                    self._send_json(403, {"errors": ["Invalid API key"]})
                    return
                self._send_json(200, {"valid": True})
                return

            if not self._check_api_key(qs):
                self._send_json(403, {"errors": ["Invalid API key"]})
                return

            if path == "/api/v1/query":
                query_expr = (qs.get("query") or [""])[0]
                now_sec = time.time()
                try:
                    from_ts = float((qs.get("from") or [now_sec - 3600])[0])
                    to_ts = float((qs.get("to") or [now_sec])[0])
                    res = store.query_series_v1(query=query_expr, from_ts=from_ts, to_ts=to_ts)
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(400, {"status": "error", "error": str(exc)})
                return

            if path == "/api/v1/logs":
                service = (qs.get("service") or [""])[0]
                status = (qs.get("status") or [""])[0]
                limit = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"status": "ok", "logs": store.query_logs(service=service, status=status, limit=limit)})
                return

            if path == "/api/v1/monitor":
                self._send_json(200, store.list_alert_rules())
                return

            if path == "/api/v1/alerts":
                limit = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"status": "ok", "alerts": store.list_alert_events(limit=limit)})
                return

            self._send_json(404, {"errors": ["Not found"]})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if not self._check_api_key(qs):
                self._send_json(403, {"errors": ["Invalid API key"]})
                return

            try:
                payload = self._read_body_json()
            except Exception as exc:
                self._send_json(400, {"errors": [f"invalid_payload:{exc}"]})
                return

            try:
                if path == "/api/v2/series":
                    if not isinstance(payload, dict):
                        raise ValueError("v2 series payload must be a JSON object")
                    store.ingest_series_v2(payload)
                    self._send_json(202, {"errors": []})
                    return

                if path == "/api/v1/series":
                    if not isinstance(payload, dict):
                        raise ValueError("v1 series payload must be a JSON object")
                    store.ingest_series_v1(payload)
                    self._send_json(202, {"status": "ok"})
                    return

                if path == "/api/v2/logs":
                    store.ingest_logs_v2(payload)
                    self._send_json(202, {})
                    return

                if path == "/api/v1/monitor":
                    if not isinstance(payload, dict):
                        raise ValueError("Monitor payload must be a JSON object")
                    rule = store.create_alert_rule(
                        name=str(payload.get("name") or ""),
                        metric=str(payload.get("metric") or ""),
                        comparator=str(payload.get("comparator") or ">"),
                        threshold=payload.get("threshold"),
                        tag_filter=str(payload.get("tag_filter") or "*"),
                        query=str(payload.get("query") or ""),
                        webhook_url=str(payload.get("webhook_url") or ""),
                    )
                    self._send_json(201, rule)
                    return

                self._send_json(404, {"errors": ["Not found"]})
            except ValueError as exc:
                self._send_json(400, {"errors": [str(exc)]})

    return DatadogDropInHandler


def create_datadog_server(
    store: DatadogTelemetryStore,
    *,
    host: str = "0.0.0.0",
    port: int = 0,
    api_key: str = "",
) -> ThreadingHTTPServer:
    """Create a live ThreadingHTTPServer serving Datadog wire endpoints."""
    return ThreadingHTTPServer((host, int(port)), make_datadog_handler(store, api_key=api_key))


def generate_datadog_migration_kit(
    *,
    customer_domain: str,
    takeover_endpoint: str,
    api_key: str = "",
    annual_dd_usd: Optional[float] = None,
    service_name: str = "ironhand-datadog-cleanroom",
) -> Dict[str, Any]:
    """Generate ready-to-run shell, .env, systemd, and Helm DD_DD_URL cutover artifacts."""
    clean_domain = str(customer_domain or "").strip().lower()
    if not clean_domain or not _DOMAIN_CLEAN_RE.match(clean_domain):
        raise ValueError(f"Invalid customer domain: {customer_domain!r}")
    endpoint = str(takeover_endpoint or "").strip().rstrip("/")
    if not endpoint.startswith(("http://", "https://")):
        raise ValueError("takeover_endpoint must start with http:// or https://")

    clean_key = str(api_key or "").strip() or f"ih_dd_{sha256_jcs({'domain': clean_domain, 'svc': service_name})[:24]}"
    slug = re.sub(r"[^a-z0-9-]+", "-", clean_domain).strip("-") or "customer"

    env_file = (
        f"# IronHand Cleanroom Datadog Agent Cutover for {clean_domain}\n"
        f"DD_DD_URL={endpoint}\n"
        f"DD_LOGS_ENABLED=true\n"
        f"DD_LOGS_CONFIG_LOGS_DD_URL={endpoint}\n"
        f"DD_LOGS_CONFIG_USE_HTTP=true\n"
        f"DD_API_KEY={clean_key}\n"
        f"DD_TAGS=env:prod,migrated_from:datadog,customer:{slug}\n"
    )

    migrate_sh = f"""#!/usr/bin/env sh
set -eu
# Zero-downtime Datadog Agent -> IronHand Cleanroom cutover for {clean_domain}
CLEANROOM_URL="${{IRONHAND_DD_URL:-{endpoint}}}"
CLEANROOM_KEY="${{DD_API_KEY:-{clean_key}}}"

echo "[1/3] Validating cleanroom intake endpoint: $CLEANROOM_URL/api/v1/validate"
curl -fsS -H "DD-API-KEY: $CLEANROOM_KEY" "$CLEANROOM_URL/api/v1/validate" >/dev/null

echo "[2/3] Applying DD_DD_URL cutover"
if [ -f /etc/datadog-agent/datadog.yaml ]; then
  cp /etc/datadog-agent/datadog.yaml "/etc/datadog-agent/datadog.yaml.pre-ironhand.$(date +%s).bak"
  grep -v '^dd_url:' /etc/datadog-agent/datadog.yaml > /tmp/datadog.yaml.next
  printf '\\ndd_url: %s\\nlogs_enabled: true\\nlogs_config:\\n  use_http: true\\n  logs_dd_url: %s\\n' "$CLEANROOM_URL" "$CLEANROOM_URL" >> /tmp/datadog.yaml.next
  mv /tmp/datadog.yaml.next /etc/datadog-agent/datadog.yaml
fi

echo "[3/3] Exporting environment & restarting datadog-agent if systemd is present"
export DD_DD_URL="$CLEANROOM_URL"
export DD_LOGS_CONFIG_LOGS_DD_URL="$CLEANROOM_URL"
export DD_LOGS_CONFIG_USE_HTTP=true
export DD_API_KEY="$CLEANROOM_KEY"
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q datadog-agent; then
  systemctl restart datadog-agent
fi
echo "Cutover complete for {clean_domain} -> $CLEANROOM_URL (Prometheus scrape: $CLEANROOM_URL/metrics)"
"""

    helm_values_yaml = f"""# Helm values override: helm upgrade datadog datadog/datadog -f datadog-cleanroom-values.yaml
datadog:
  apiKey: "{clean_key}"
  dd_url: "{endpoint}"
  logs:
    enabled: true
    containerCollectAll: true
  tags:
    - "migrated_from:datadog"
    - "customer:{slug}"
agents:
  containers:
    agent:
      env:
        - name: DD_DD_URL
          value: "{endpoint}"
        - name: DD_LOGS_CONFIG_LOGS_DD_URL
          value: "{endpoint}"
        - name: DD_LOGS_CONFIG_USE_HTTP
          value: "true"
"""

    systemd_dropin = (
        "[Service]\n"
        f"Environment=DD_DD_URL={endpoint}\n"
        f"Environment=DD_LOGS_CONFIG_LOGS_DD_URL={endpoint}\n"
        "Environment=DD_LOGS_CONFIG_USE_HTTP=true\n"
        f"Environment=DD_API_KEY={clean_key}\n"
    )

    economics: Dict[str, Optional[float]]
    if annual_dd_usd is not None and float(annual_dd_usd) > 0:
        inc_f = Fraction(str(round(float(annual_dd_usd), 2)))
        infra_f = Fraction(72, 1)
        saved_f = max(Fraction(0), inc_f - infra_f)
        economics = {
            "annual_incumbent_usd": round(float(inc_f), 2),
            "cleanroom_infra_cost_usd": round(float(infra_f), 2),
            "annual_gross_savings_usd": round(float(saved_f), 2),
            "tco_collapse_pct": round(float(saved_f / inc_f * 100), 2),
        }
    else:
        economics = {
            "annual_incumbent_usd": None,
            "cleanroom_infra_cost_usd": None,
            "annual_gross_savings_usd": None,
            "tco_collapse_pct": None,
        }

    return {
        "ok": True,
        "customer_domain": clean_domain,
        "takeover_endpoint": endpoint,
        "service_name": service_name,
        "dd_api_key_token": clean_key,
        "env_file": env_file,
        "migrate_sh": migrate_sh,
        "helm_values_yaml": helm_values_yaml,
        "systemd_dropin": systemd_dropin,
        "economics": economics,
        "generated_at_utc": utc_now_iso(),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="IronHand Cleanroom Datadog Drop-In Intake & Query Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8126")))
    ap.add_argument("--db", default=os.environ.get("IRONHAND_DD_DB", "./datadog_cleanroom.sqlite3"))
    ap.add_argument("--api-key", default=os.environ.get("DD_API_KEY", ""))
    args = ap.parse_args(list(argv) if argv is not None else None)

    store = DatadogTelemetryStore(Path(args.db))
    srv = create_datadog_server(store, host=args.host, port=args.port, api_key=args.api_key)
    try:
        srv.serve_forever()
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
