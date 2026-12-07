"""Pipeline 3: Modular A2H Human Unplugger, PoPE Submission & Live Arbitrage Portal + Reverse-VCG Bid Store.

Pure Python stdlib router, SQLite WAL Reverse-VCG auction store (`a2h_bids.sqlite3`),
and TG-008 HTML renderers (`#FBFBF8` warm ivory bg, `#118453` emerald accent, zero external CDNs,
zero emojis, strictly <50KB) ready for direct mounting in `ironhand_server.py`.
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import html as html_lib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qs

from .common import TG008_CSS, sha256_jcs, sign_hmac_jcs, utc_now_iso
from .human_compiler_pope import has_suspicious_homoglyphs, select_reverse_vcg_contractor
from .live_arb_scanner import scan_and_compile_live_arbitrage

GENESIS_BID_CHAIN_HASH = hashlib.sha256(b"IRONHAND_APEX_A2H_VCG_BIDS_V1").hexdigest()
_VALID_ROLES = frozenset({
    "whale_unplugger",
    "pope_field_operator",
    "physical_arb_gate",
    "contingency_closer",
})
_PLACEHOLDER_IDS = frozenset({"todo", "tbd", "placeholder", "dummy", "fake", "none", "n/a", "test_fake"})
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9._-]+")
_ARB_CACHE_TTL_SEC = 300.0

_PORTAL_EXTRA_CSS = (
    ".nav-links{display:flex;flex-wrap:wrap;gap:14px;align-items:center;font-size:14px}"
    ".nav-links a.active{font-weight:700;border-bottom:2px solid var(--accent);padding-bottom:2px}"
    ".kpi-row{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:18px 0}"
    ".kpi{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:14px}"
    ".kpi .lbl{font-size:12px;text-transform:uppercase;color:var(--muted);letter-spacing:0.03em}"
    ".kpi .val{font-size:22px;font-weight:700;margin-top:4px;color:var(--ink)}"
    ".form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:14px 0}"
    ".field{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted)}"
    ".field input,.field select,.field textarea{background:#fff;color:var(--ink);width:100%}"
    ".actions{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0;align-items:center}"
    "button.secondary{background:var(--surface);color:var(--ink);border-color:var(--border)}"
    ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}"
    ".badge{display:inline-block;padding:3px 8px;border-radius:4px;font:600 11px/1.2 ui-monospace,monospace;"
    "background:var(--accent-soft);color:var(--accent)}"
    ".badge.warn{background:#F6EFE4;color:#8A4B08}"
    ".table-wrap{overflow-x:auto}"
    "@media(max-width:640px){.wrap{padding:0 14px}.hero{padding:28px 0 20px}h1{font-size:26px}}"
)


def _clean_slug(raw: str, default: str = "general_whale_unplugger") -> str:
    txt = _SLUG_CLEAN_RE.sub("_", str(raw or "").strip().lower()).strip("._-")
    return (txt or default)[:64]


def _escape(val: Any) -> str:
    return html_lib.escape(str(val if val is not None else ""), quote=True)


def _fmt_usd(val: Any) -> str:
    if val is None or isinstance(val, bool):
        return "Unobserved (Live Scan)"
    try:
        return f"${float(val):,.2f}"
    except (TypeError, ValueError):
        return "Unobserved"


def select_vcg_winner(
    bids: Sequence[Mapping[str, Any]],
    *,
    reserve_max_bps: int = 2500,
    call_bazaar: bool = False,
) -> Dict[str, Any]:
    """Run Exact-Fraction Reverse-VCG second-price clearing across eligible contractor bids.

    Lowest ask wins; clearing payout equals the second-lowest eligible ask (or winner's own ask
    capped by reserve when only one bid is present), making truthful bidding weakly dominant (DSIC).
    """
    cap = int(reserve_max_bps)
    if not (1 <= cap <= 9999):
        return {"ok": False, "error": "reserve_max_bps_out_of_range"}

    eligible: List[Dict[str, Any]] = []
    rejected_count = 0
    for row in bids:
        if not isinstance(row, Mapping):
            rejected_count += 1
            continue
        cid = str(row.get("contractor_id") or "").strip()
        try:
            ask_bps = int(row.get("ask_bps") or 0)
        except (TypeError, ValueError):
            rejected_count += 1
            continue
        try:
            q_score = float(row.get("quality_score") if row.get("quality_score") is not None else 1.0)
        except (TypeError, ValueError):
            q_score = 1.0
        if not cid or ask_bps <= 0 or ask_bps > cap:
            rejected_count += 1
            continue
        eligible.append(
            {
                "bid_id": str(row.get("bid_id") or ""),
                "contractor_id": cid,
                "ask_bps": ask_bps,
                "quality_score": round(max(0.01, min(10.0, q_score)), 4),
                "target_slug": str(row.get("target_slug") or ""),
                "role": str(row.get("role") or "whale_unplugger"),
            }
        )

    if not eligible:
        return {
            "ok": False,
            "error": "no_eligible_bids_within_reserve",
            "reserve_max_bps": cap,
            "bids_evaluated": 0,
            "bids_rejected": rejected_count,
        }

    ranked = sorted(eligible, key=lambda b: (b["ask_bps"], -b["quality_score"], b["contractor_id"]))
    winner = ranked[0]
    if len(ranked) > 1:
        clearing_bps = min(cap, ranked[1]["ask_bps"])
        second_bidder = ranked[1]["contractor_id"]
    else:
        clearing_bps = min(cap, winner["ask_bps"])
        second_bidder = None

    clearing_frac = Fraction(clearing_bps, 10_000)
    ai_bps = 10_000 - clearing_bps
    out: Dict[str, Any] = {
        "ok": True,
        "clearing_mechanism": "reverse_vcg_second_price",
        "winner_bid_id": winner["bid_id"],
        "winner_contractor_id": winner["contractor_id"],
        "winner_ask_bps": winner["ask_bps"],
        "second_price_bidder": second_bidder,
        "vcg_clearing_bps": clearing_bps,
        "vcg_clearing_pct": round(float(clearing_frac * 100), 2),
        "vcg_clearing_fraction": str(clearing_frac),
        "ai_retained_bps": ai_bps,
        "reserve_max_bps": cap,
        "savings_vs_reserve_bps": cap - clearing_bps,
        "bids_evaluated": len(ranked),
        "bids_rejected": rejected_count,
        "upfront_base_salary_usd": 0.0,
    }

    if call_bazaar:
        bz = select_reverse_vcg_contractor(ranked, reserve_max_bps=cap)
        out["bazaar_vcg_witness_ok"] = bool(bz.get("bazaar_vcg_witness_ok"))
        out["bazaar_run_id"] = str(bz.get("bazaar_run_id") or "")

    out["witness"] = sign_hmac_jcs(out)
    return out


class A2HBidStore:
    """Thread-safe SQLite WAL hash-chained Reverse-VCG bid book (`a2h_bids.sqlite3`)."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS a2h_bids (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                bid_id TEXT UNIQUE NOT NULL,
                target_slug TEXT NOT NULL,
                contractor_id TEXT NOT NULL,
                role TEXT NOT NULL,
                ask_bps INTEGER NOT NULL,
                reserve_max_bps INTEGER NOT NULL,
                quality_score REAL NOT NULL,
                contact_handle TEXT NOT NULL,
                notes TEXT NOT NULL,
                chain_hash TEXT NOT NULL,
                signature_json TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_a2h_bids_target ON a2h_bids(target_slug, ask_bps);"
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "A2HBidStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def record_bid(
        self,
        *,
        contractor_id: str,
        ask_bps: int,
        target_slug: str = "general_whale_unplugger",
        role: str = "whale_unplugger",
        reserve_max_bps: int = 2500,
        quality_score: float = 1.0,
        contact_handle: str = "",
        notes: str = "",
    ) -> Dict[str, Any]:
        bid_id = f"bid_{secrets.token_hex(6)}"
        now = utc_now_iso()
        clean_target = _clean_slug(target_slug)
        clean_role = role if role in _VALID_ROLES else "whale_unplugger"
        q_val = round(max(0.01, min(10.0, float(quality_score))), 4)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                prev_row = self._conn.execute(
                    "SELECT chain_hash FROM a2h_bids ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(prev_row[0]) if prev_row else GENESIS_BID_CHAIN_HASH
                core_doc = {
                    "bid_id": bid_id,
                    "target_slug": clean_target,
                    "contractor_id": contractor_id,
                    "role": clean_role,
                    "ask_bps": int(ask_bps),
                    "reserve_max_bps": int(reserve_max_bps),
                    "quality_score": q_val,
                    "upfront_base_salary_usd": 0.0,
                    "created_at_utc": now,
                }
                chash = sha256_jcs({"prev": prev_hash, "bid": core_doc})
                sig = sign_hmac_jcs({"chain_hash": chash, "bid": core_doc})
                self._conn.execute(
                    """
                    INSERT INTO a2h_bids
                    (bid_id, target_slug, contractor_id, role, ask_bps, reserve_max_bps,
                     quality_score, contact_handle, notes, chain_hash, signature_json, created_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        bid_id,
                        clean_target,
                        contractor_id,
                        clean_role,
                        int(ask_bps),
                        int(reserve_max_bps),
                        q_val,
                        contact_handle[:160],
                        notes[:500],
                        chash,
                        json.dumps(sig, ensure_ascii=False),
                        now,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return {
            **core_doc,
            "contact_handle": contact_handle[:160],
            "notes": notes[:500],
            "chain_hash": chash,
            "signature": sig,
        }

    def fetch_bids(self, *, target_slug: str = "", limit: int = 100) -> List[Dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            if target_slug:
                rows = self._conn.execute(
                    """
                    SELECT bid_id, target_slug, contractor_id, role, ask_bps, reserve_max_bps,
                           quality_score, contact_handle, notes, chain_hash, signature_json, created_at_utc
                    FROM a2h_bids
                    WHERE target_slug = ?
                    ORDER BY ask_bps ASC, quality_score DESC, seq ASC
                    LIMIT ?
                    """,
                    (_clean_slug(target_slug), lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT bid_id, target_slug, contractor_id, role, ask_bps, reserve_max_bps,
                           quality_score, contact_handle, notes, chain_hash, signature_json, created_at_utc
                    FROM a2h_bids
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()

        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "bid_id": r[0],
                    "target_slug": r[1],
                    "contractor_id": r[2],
                    "role": r[3],
                    "ask_bps": int(r[4]),
                    "reserve_max_bps": int(r[5]),
                    "quality_score": float(r[6]),
                    "contact_handle": r[7],
                    "notes": r[8],
                    "chain_hash": r[9],
                    "signature": json.loads(r[10]),
                    "created_at_utc": r[11],
                }
            )
        return out


def _bids_db_path(core: Any) -> Path:
    return Path(core.state_dir) / "a2h_bids.sqlite3"


def handle_bid_submission(
    core: Any,
    body: Mapping[str, Any],
    *,
    call_bazaar_vcg: bool = False,
) -> Dict[str, Any]:
    """Validate, persist in SQLite WAL (`a2h_bids.sqlite3`), and clear a Reverse-VCG contractor bid."""
    if not isinstance(body, Mapping):
        return {"ok": False, "error": "body_must_be_json_object"}

    contractor_id = str(body.get("contractor_id") or "").strip()
    if not contractor_id or len(contractor_id) < 2 or len(contractor_id) > 80:
        return {"ok": False, "error": "contractor_id_required_2_to_80_chars"}
    if has_suspicious_homoglyphs(contractor_id) or contractor_id.lower() in _PLACEHOLDER_IDS:
        return {"ok": False, "error": "homoglyph_or_placeholder_contractor_id"}

    try:
        reserve_max_bps = int(body.get("reserve_max_bps") or 2500)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid_reserve_max_bps"}
    if not (100 <= reserve_max_bps <= 3000):
        return {"ok": False, "error": "reserve_max_bps_must_be_100_to_3000"}

    try:
        ask_bps = int(body.get("ask_bps") or 0)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid_ask_bps"}
    if ask_bps <= 0 or ask_bps > reserve_max_bps:
        return {
            "ok": False,
            "error": f"ask_bps_must_be_within_1_to_{reserve_max_bps}",
            "reserve_max_bps": reserve_max_bps,
        }

    role = str(body.get("role") or "whale_unplugger").strip().lower()
    if role not in _VALID_ROLES:
        return {"ok": False, "error": f"unsupported_role:{role}", "valid_roles": sorted(_VALID_ROLES)}

    target_slug = _clean_slug(str(body.get("target_slug") or "general_whale_unplugger"))
    contact_handle = str(body.get("contact_handle") or "").strip()
    notes = str(body.get("notes") or "").strip()
    if notes and has_suspicious_homoglyphs(notes):
        return {"ok": False, "error": "homoglyph_detected_in_notes"}

    try:
        quality_score = float(body.get("quality_score") if body.get("quality_score") is not None else 1.0)
    except (TypeError, ValueError):
        return {"ok": False, "error": "invalid_quality_score"}

    with A2HBidStore(_bids_db_path(core)) as store:
        bid_rec = store.record_bid(
            contractor_id=contractor_id,
            ask_bps=ask_bps,
            target_slug=target_slug,
            role=role,
            reserve_max_bps=reserve_max_bps,
            quality_score=quality_score,
            contact_handle=contact_handle,
            notes=notes,
        )
        target_bids = store.fetch_bids(target_slug=target_slug, limit=250)

    clearing = select_vcg_winner(
        target_bids,
        reserve_max_bps=reserve_max_bps,
        call_bazaar=call_bazaar_vcg,
    )
    return {
        "ok": True,
        "bid": bid_rec,
        "vcg_clearing": clearing,
        "active_bids_for_target": len(target_bids),
    }


def list_bids(
    core: Any,
    *,
    target_slug: str = "",
    limit: int = 100,
) -> Dict[str, Any]:
    """List persisted Reverse-VCG contractor bids and live second-price winners per target."""
    with A2HBidStore(_bids_db_path(core)) as store:
        rows = store.fetch_bids(target_slug=target_slug, limit=limit)

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(row["target_slug"], []).append(row)

    clearings: Dict[str, Any] = {}
    for slug, group in sorted(grouped.items()):
        cap = max(int(item.get("reserve_max_bps") or 2500) for item in group)
        clearings[slug] = select_vcg_winner(group, reserve_max_bps=cap, call_bazaar=False)

    return {
        "ok": True,
        "fetched_at_utc": utc_now_iso(),
        "target_filter": target_slug or None,
        "count": len(rows),
        "bids": rows,
        "vcg_clearings_by_target": clearings,
    }


def list_recent_a2h_tasks(core: Any, *, limit: int = 25) -> List[Dict[str, Any]]:
    """Read recent A2H PoPE tasks safely from `core.state_dir / 'a2h_tasks.sqlite3'`."""
    db_path = Path(core.state_dir) / "a2h_tasks.sqlite3"
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(str(db_path), timeout=3.0)
    try:
        rows = conn.execute(
            """
            SELECT task_id, state, challenge_nonce, objective, human_share_bps,
                   outcome_pool_usd, updated_at_utc
            FROM a2h_tasks
            ORDER BY updated_at_utc DESC
            LIMIT ?
            """,
            (max(1, min(100, int(limit))),),
        ).fetchall()
        return [
            {
                "task_id": r[0],
                "state": r[1],
                "challenge_nonce": r[2],
                "objective": r[3],
                "human_share_bps": int(r[4]),
                "outcome_pool_usd": float(r[5]) if r[5] is not None else None,
                "updated_at_utc": r[6],
            }
            for r in rows
        ]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def _load_active_whale_bounties(core: Any) -> List[Dict[str, Any]]:
    """Load real observed whale distillation probes from state/evidence directories (zero synthetic rows)."""
    candidate_dirs = [
        Path(core.state_dir) / "evidence",
        Path(__file__).resolve().parents[1] / "evidence",
    ]
    seen_targets: set[str] = set()
    bounties: List[Dict[str, Any]] = []
    for ev_dir in candidate_dirs:
        if not ev_dir.is_dir():
            continue
        for fp in sorted(ev_dir.glob("live_probe_*.json")):
            try:
                doc = json.loads(fp.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(doc, Mapping) or not doc.get("ok"):
                continue
            target = str(doc.get("target_name") or "").strip()
            if not target or target.lower() in seen_targets:
                continue
            seen_targets.add(target.lower())
            econ = doc.get("economics") if isinstance(doc.get("economics"), Mapping) else {}
            bounties.append(
                {
                    "target_name": target,
                    "target_slug": _clean_slug(f"whale_{target}"),
                    "pricing_url": str(doc.get("final_pricing_url") or doc.get("pricing_url") or ""),
                    "annual_incumbent_usd": econ.get("annual_incumbent_usd"),
                    "ironhand_takeover_fee_usd": econ.get("ironhand_takeover_fee_usd"),
                    "unplugger_annual_25pct_usd": econ.get("human_unplugger_perpetual_25pct_usd"),
                    "tco_collapse_pct": econ.get("tco_collapse_pct"),
                    "source_file": fp.name,
                }
            )
    return bounties


def handle_arb_live(
    core: Any,
    *,
    force_refresh: bool = False,
    hours_per_block: int = 720,
    human_budget_bps_cap: int = 2400,
    scanner: Callable[..., Dict[str, Any]] = scan_and_compile_live_arbitrage,
) -> Dict[str, Any]:
    """Execute or return short-TTL cached multi-venue live arbitrage scan (`GET /v1/arb/live`)."""
    cache_path = Path(core.state_dir) / "live_arb_cache.json"
    if not force_refresh and cache_path.is_file():
        try:
            age_sec = time.time() - cache_path.stat().st_mtime
            if 0.0 <= age_sec <= _ARB_CACHE_TTL_SEC:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and cached.get("ok"):
                    cached["cache_hit"] = True
                    cached["cache_age_sec"] = round(age_sec, 1)
                    return cached
        except (OSError, ValueError):
            pass

    fresh = scanner(
        hours_per_block=int(hours_per_block),
        human_budget_bps_cap=int(human_budget_bps_cap),
    )
    fresh["cache_hit"] = False
    fresh["cache_age_sec"] = 0.0
    if fresh.get("ok"):
        try:
            tmp = cache_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(fresh, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, cache_path)
        except OSError:
            pass
    return fresh


def _render_nav(active_path: str) -> str:
    links = [
        ("/", "Overview"),
        ("/unpluggers", "Unpluggers (25%)"),
        ("/pope", "PoPE Portal"),
        ("/arb", "Arb Board (>=70%)"),
        ("/llms.txt", "llms.txt"),
        ("/openapi.json", "OpenAPI"),
    ]
    items: List[str] = []
    for href, label in links:
        cls = ' class="active"' if href == active_path else ""
        items.append(f'<a href="{href}"{cls}>{_escape(label)}</a>')
    return (
        '<nav><div class="wrap">'
        '<a class="brand" href="/">IronHand Apex</a>'
        f'<div class="nav-links">{"".join(items)}</div>'
        "</div></nav>"
    )


def _wrap_tg008_page(*, title: str, active_path: str, body_html: str, script_js: str = "") -> str:
    js_tag = f"<script>{script_js}</script>" if script_js else ""
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>{_escape(title)}</title>\n"
        f"<style>{TG008_CSS}{_PORTAL_EXTRA_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        f"{_render_nav(active_path)}\n"
        f'<main class="wrap">{body_html}</main>\n'
        '<footer class="wrap">IronHand Apex &middot; 0-Base-Salary PoPE &amp; Reverse-VCG Settlement &middot; '
        "Zero external CDNs &middot; Dual-rail Base USDC x402 + Creem</footer>\n"
        f"{js_tag}\n"
        "</body></html>"
    )


def render_unpluggers_page(core: Any) -> str:
    """Render TG-008 Human Unplugger 25% Perpetual Bounty onboarding + Reverse-VCG bid portal (`GET /unpluggers`)."""
    bounties = _load_active_whale_bounties(core)
    bid_book = list_bids(core, limit=50)
    bids = bid_book.get("bids") or []
    clearings = bid_book.get("vcg_clearings_by_target") or {}

    bounty_rows: List[str] = []
    for b in bounties:
        slug = b["target_slug"]
        clr = clearings.get(slug) if isinstance(clearings, Mapping) else None
        vcg_txt = f"{clr['vcg_clearing_bps']} bps ({clr['winner_contractor_id']})" if isinstance(clr, Mapping) and clr.get("ok") else "Open (2,500 bps cap)"
        bounty_rows.append(
            "<tr>"
            f"<td><strong>{_escape(b['target_name'])}</strong><div class=\"mono\">{_escape(slug)}</div></td>"
            f"<td>{_escape(_fmt_usd(b.get('annual_incumbent_usd')))}</td>"
            f"<td>{_escape(_fmt_usd(b.get('ironhand_takeover_fee_usd')))}</td>"
            f"<td><strong>{_escape(_fmt_usd(b.get('unplugger_annual_25pct_usd')))}</strong></td>"
            f"<td class=\"mono\">{_escape(vcg_txt)}</td>"
            f"<td><button type=\"button\" class=\"secondary\" onclick=\"prefillTarget('{_escape(slug)}')\">Bid</button></td>"
            "</tr>"
        )
    if not bounty_rows:
        bounty_rows.append(
            '<tr><td colspan="6">No local whale probes cached yet. Run POST /v1/distill or bid on any target slug below (e.g. whale_datadog, whale_clay, whale_sentry).</td></tr>'
        )

    bid_rows: List[str] = []
    for row in bids[:20]:
        clr = clearings.get(row["target_slug"]) or {}
        is_winner = clr.get("winner_bid_id") == row["bid_id"]
        status_badge = '<span class="badge">VCG WINNER</span>' if is_winner else '<span class="badge warn">STANDBY</span>'
        bid_rows.append(
            "<tr>"
            f"<td class=\"mono\">{_escape(row['target_slug'])}</td>"
            f"<td>{_escape(row['contractor_id'])}</td>"
            f"<td class=\"mono\">{_escape(row['role'])}</td>"
            f"<td class=\"mono\">{int(row['ask_bps'])} bps</td>"
            f"<td class=\"mono\">{int(clr.get('vcg_clearing_bps') or row['ask_bps'])} bps</td>"
            f"<td>{status_badge}</td>"
            "</tr>"
        )
    if not bid_rows:
        bid_rows.append('<tr><td colspan="6">No Reverse-VCG bids submitted yet. Submit the first truthful bid below.</td></tr>')

    body = f"""
  <section class="hero">
    <span class="pill">ZERO BASE SALARY &middot; 25% PERPETUAL RECURRING BOUNTY &middot; REVERSE-VCG</span>
    <h1>Human Unplugger Network &amp; Reverse-VCG Bid Desk</h1>
    <p class="lead">Replace $20k-$500k/yr SaaS contracts with verified cleanroom drop-ins. Zero upfront retainer; earn up to 2,500 bps perpetual recurring payout on every PoPE-verified customer cutover. Second-price Reverse-VCG clearing makes truthful low-bps bidding strictly optimal.</p>
    <div class="kpi-row">
      <div class="kpi"><div class="lbl">Upfront Base Salary</div><div class="val">$0.00</div></div>
      <div class="kpi"><div class="lbl">Reserve Bounty Cap</div><div class="val">2,500 bps (25%)</div></div>
      <div class="kpi"><div class="lbl">Active Whale Probes</div><div class="val">{len(bounties)}</div></div>
      <div class="kpi"><div class="lbl">Live VCG Bids Recorded</div><div class="val">{len(bids)}</div></div>
    </div>
  </section>

  <section>
    <h2>Active Whale Bounty Board (Observed Live Probes)</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Target Whale</th><th>Observed Spend/Yr</th><th>Takeover Fee/Yr</th><th>25% Unplugger/Yr</th><th>Current VCG Leader</th><th>Action</th></tr></thead>
        <tbody>{"".join(bounty_rows)}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Submit Reverse-VCG Unplugger Bid (POST /v1/a2h/bids)</h2>
    <form id="bidForm">
      <div class="form-grid">
        <label class="field">Contractor ID<input name="contractor_id" placeholder="closer_jane_nyc" required></label>
        <label class="field">Target Whale / Gate Slug<input id="targetSlugInput" name="target_slug" value="whale_datadog" required></label>
        <label class="field">Role<select name="role">
          <option value="whale_unplugger">whale_unplugger (25% recurring)</option>
          <option value="pope_field_operator">pope_field_operator (PoPE execution)</option>
          <option value="physical_arb_gate">physical_arb_gate (blind custody)</option>
          <option value="contingency_closer">contingency_closer (recovery split)</option>
        </select></label>
        <label class="field">Ask Share (bps, 1-2500)<input name="ask_bps" type="number" min="1" max="2500" value="1800" required></label>
        <label class="field">Contact Handle / Email<input name="contact_handle" placeholder="ops@example.com"></label>
        <label class="field">Execution Notes<input name="notes" placeholder="Direct CFO intro + cutover plan"></label>
      </div>
      <div class="actions">
        <button type="submit">Submit Sealed VCG Bid</button>
        <button type="button" class="secondary" id="refreshBidsBtn">Refresh Bid Book</button>
      </div>
    </form>
    <pre id="bidOut">Ready. Submitting a bid writes to SQLite WAL (a2h_bids.sqlite3) and immediately clears Reverse-VCG second-price winner.</pre>
  </section>

  <section>
    <h2>Live Reverse-VCG Bid Book</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Target Slug</th><th>Contractor</th><th>Role</th><th>Ask</th><th>VCG Clearing</th><th>Status</th></tr></thead>
        <tbody id="bidsTbody">{"".join(bid_rows)}</tbody>
      </table>
    </div>
  </section>
"""

    script = """
function prefillTarget(slug){
  const el = document.getElementById('targetSlugInput');
  if(el){ el.value = slug; el.focus(); }
}
function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function reloadBids(){
  const r = await fetch('/v1/a2h/bids');
  const d = await r.json();
  const tb = document.getElementById('bidsTbody');
  if(!tb || !d.ok) return;
  if(!d.bids.length){
    tb.innerHTML = '<tr><td colspan="6">No Reverse-VCG bids submitted yet.</td></tr>';
    return;
  }
  tb.innerHTML = d.bids.slice(0,25).map(b => {
    const clr = (d.vcg_clearings_by_target || {})[b.target_slug] || {};
    const win = clr.winner_bid_id === b.bid_id;
    const badge = win ? '<span class="badge">VCG WINNER</span>' : '<span class="badge warn">STANDBY</span>';
    return '<tr><td class="mono">'+esc(b.target_slug)+'</td><td>'+esc(b.contractor_id)+'</td><td class="mono">'+esc(b.role)+'</td><td class="mono">'+b.ask_bps+' bps</td><td class="mono">'+(clr.vcg_clearing_bps || b.ask_bps)+' bps</td><td>'+badge+'</td></tr>';
  }).join('');
}
document.getElementById('refreshBidsBtn').onclick = reloadBids;
document.getElementById('bidForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const payload = {
    contractor_id: f.contractor_id.value.trim(),
    target_slug: f.target_slug.value.trim(),
    role: f.role.value,
    ask_bps: Number(f.ask_bps.value),
    contact_handle: f.contact_handle.value.trim(),
    notes: f.notes.value.trim()
  };
  const r = await fetch('/v1/a2h/bids', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  const res = await r.json();
  document.getElementById('bidOut').textContent = JSON.stringify(res, null, 2);
  if(res.ok){ reloadBids(); }
};
"""
    return _wrap_tg008_page(
        title="IronHand Apex — Human Unplugger & Reverse-VCG Desk",
        active_path="/unpluggers",
        body_html=body,
        script_js=script,
    )


def render_pope_portal_page(core: Any) -> str:
    """Render mobile-friendly Proof-of-Physical-Execution (PoPE) submission UI (`GET /pope`)."""
    tasks = list_recent_a2h_tasks(core, limit=15)
    task_rows: List[str] = []
    for t in tasks:
        st_cls = "badge" if t["state"] == "POPE_VERIFIED_RELEASED" else "badge warn"
        task_rows.append(
            "<tr>"
            f"<td class=\"mono\">{_escape(t['task_id'])}</td>"
            f"<td class=\"mono\">{_escape(t['challenge_nonce'])}</td>"
            f"<td>{_escape(t['objective'][:80])}</td>"
            f"<td class=\"mono\">{int(t['human_share_bps'])} bps</td>"
            f"<td><span class=\"{st_cls}\">{_escape(t['state'])}</span></td>"
            f"<td><button type=\"button\" class=\"secondary\" onclick=\"loadTask('{_escape(t['task_id'])}','{_escape(t['challenge_nonce'])}')\">Fill</button></td>"
            "</tr>"
        )
    if not task_rows:
        task_rows.append('<tr><td colspan="6">No A2H tasks in ledger yet. Create one below or trigger /pre to mint a PoPE challenge.</td></tr>')

    body = f"""
  <section class="hero">
    <span class="pill">PROOF-OF-PHYSICAL-EXECUTION &middot; WGS84 &middot; GS1-13 &middot; DECIMAL RECEIPT</span>
    <h1>PoPE Physical Verification &amp; Escrow Release Portal</h1>
    <p class="lead">Submit cryptographically verifiable physical-world evidence for zero-base-salary A2H contracts. Validated in real time against challenge nonce, WGS84 geofence, anti-teleportation kinematics, GS1-13 check digit, Decimal receipt arithmetic, and homoglyph guards.</p>
  </section>

  <section>
    <h2>Submit PoPE Proof (POST /v1/a2h/tasks/{{id}}/submit)</h2>
    <form id="popeForm">
      <div class="form-grid">
        <label class="field">A2H Task ID<input id="popeTaskId" name="task_id" placeholder="a2h_xxxxxxxxxxxx" required></label>
        <label class="field">Challenge Nonce<input id="popeNonce" name="challenge_nonce" placeholder="POPE-XXXXXXXX" required></label>
        <label class="field">WGS84 Latitude<input id="popeLat" name="lat" type="number" step="any" placeholder="37.7749"></label>
        <label class="field">WGS84 Longitude<input id="popeLon" name="lon" type="number" step="any" placeholder="-122.4194"></label>
        <label class="field">GS1-13 / GTIN Barcode<input name="gs1_code" placeholder="4006381333931"></label>
        <label class="field">Proof Memo<input name="memo" placeholder="Verified cabinet serial and signed manifest"></label>
      </div>
      <h3>Physical Receipt Decimal Triangulation (Optional unless required)</h3>
      <div class="form-grid">
        <label class="field">Merchant Name<input name="merchant_name" placeholder="Bay Hardware Supply"></label>
        <label class="field">Subtotal (USD)<input name="subtotal_usd" placeholder="100.00"></label>
        <label class="field">Tax (USD)<input name="tax_usd" placeholder="8.25"></label>
        <label class="field">Tip (USD)<input name="tip_usd" placeholder="0.00"></label>
        <label class="field">Total (USD)<input name="total_usd" placeholder="108.25"></label>
        <label class="field">RFC-3161 Timestamp<select name="stamp_tsa">
          <option value="false">Fast Verification (no TSA wait)</option>
          <option value="true">Seal with Live DigiCert/FreeTSA DER</option>
        </select></label>
      </div>
      <div class="actions">
        <button type="submit">Verify PoPE &amp; Release Escrow</button>
        <button type="button" class="secondary" id="gpsBtn">Capture Device GPS</button>
      </div>
    </form>
    <pre id="popeOut">Ready. Fill task_id and challenge_nonce above to submit live PoPE verification.</pre>
  </section>

  <section>
    <h2>Active &amp; Recent A2H Tasks</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Task ID</th><th>Challenge Nonce</th><th>Objective</th><th>Share</th><th>State</th><th>Action</th></tr></thead>
        <tbody id="tasksTbody">{"".join(task_rows)}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Dispatch New A2H Outcome Contract (POST /v1/a2h/tasks)</h2>
    <form id="newTaskForm">
      <div class="form-grid">
        <label class="field">Objective<input name="objective" placeholder="Verify colocation rack power-up and GS1 seal" required></label>
        <label class="field">Human Share (bps)<input name="human_share_bps" type="number" min="100" max="3000" value="2500" required></label>
        <label class="field">Outcome Pool (USD)<input name="outcome_pool_usd" type="number" step="0.01" placeholder="2500"></label>
      </div>
      <div class="actions"><button type="submit" class="secondary">Mint Challenge Nonce</button></div>
    </form>
  </section>
"""

    script = """
function loadTask(id, nonce){
  document.getElementById('popeTaskId').value = id;
  document.getElementById('popeNonce').value = nonce;
  document.getElementById('popeTaskId').scrollIntoView({behavior:'smooth'});
}
document.getElementById('gpsBtn').onclick = () => {
  if(!navigator.geolocation){
    document.getElementById('popeOut').textContent = 'Geolocation API unavailable in this browser.';
    return;
  }
  navigator.geolocation.getCurrentPosition(
    pos => {
      document.getElementById('popeLat').value = pos.coords.latitude.toFixed(6);
      document.getElementById('popeLon').value = pos.coords.longitude.toFixed(6);
    },
    err => { document.getElementById('popeOut').textContent = 'GPS error: ' + err.message; },
    {enableHighAccuracy: true, timeout: 8000}
  );
};
document.getElementById('popeForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const tid = f.task_id.value.trim();
  const payload = {
    challenge_nonce: f.challenge_nonce.value.trim(),
    memo: f.memo.value.trim(),
    stamp_tsa: f.stamp_tsa.value === 'true'
  };
  if(f.lat.value !== '' && f.lon.value !== ''){
    payload.coords = {lat: Number(f.lat.value), lon: Number(f.lon.value)};
  }
  if(f.gs1_code.value.trim() !== ''){
    payload.gs1_code = f.gs1_code.value.trim();
  }
  if(f.subtotal_usd.value.trim() !== '' && f.total_usd.value.trim() !== ''){
    payload.physical_receipt = {
      merchant_name: f.merchant_name.value.trim(),
      subtotal_usd: f.subtotal_usd.value.trim(),
      tax_usd: f.tax_usd.value.trim() || '0.00',
      tip_usd: f.tip_usd.value.trim() || '0.00',
      total_usd: f.total_usd.value.trim()
    };
  }
  const r = await fetch('/v1/a2h/tasks/' + encodeURIComponent(tid) + '/submit', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  document.getElementById('popeOut').textContent = JSON.stringify(await r.json(), null, 2);
};
document.getElementById('newTaskForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = {
    objective: f.objective.value.trim(),
    human_share_bps: Number(f.human_share_bps.value)
  };
  if(f.outcome_pool_usd.value !== ''){ body.outcome_pool_usd = Number(f.outcome_pool_usd.value); }
  const r = await fetch('/v1/a2h/tasks', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)
  });
  const d = await r.json();
  document.getElementById('popeOut').textContent = JSON.stringify(d, null, 2);
  if(d.ok && d.task){ loadTask(d.task.task_id, d.task.challenge_nonce); }
};
"""
    return _wrap_tg008_page(
        title="IronHand Apex — PoPE Physical Verification Portal",
        active_path="/pope",
        body_html=body,
        script_js=script,
    )


def render_arb_board_page(core: Any) -> str:
    """Render TG-008 Live Partitioned Physical-Gate Arbitrage DAG Board (`GET /arb`)."""
    cache_path = Path(core.state_dir) / "live_arb_cache.json"
    snap: Dict[str, Any] = {}
    if cache_path.is_file():
        try:
            loaded = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                snap = loaded
        except (OSError, ValueError):
            snap = {}

    dags = snap.get("compiled_dags") if isinstance(snap.get("compiled_dags"), list) else []
    min_ai_bps = snap.get("min_ai_retained_bps")
    total_ai = snap.get("total_ai_net_profit_usd")
    total_hum = snap.get("total_human_gate_bounty_usd")
    z3_stat = (snap.get("z3_portfolio_allocation") or {}).get("sat_status") if isinstance(snap.get("z3_portfolio_allocation"), Mapping) else None

    rows: List[str] = []
    for dag in dags[:12]:
        legs = dag.get("isolated_legs") or []
        gates_txt = ", ".join(f"{lg.get('isolated_role')} ({lg.get('payout_on_verified_settlement_bps')} bps)" for lg in legs)
        rows.append(
            "<tr>"
            f"<td><strong>{_escape(dag.get('asset_name'))}</strong><div class=\"mono\">{_escape(dag.get('live_source'))}</div></td>"
            f"<td class=\"mono\">{_escape(dag.get('buy_venue'))} -&gt; {_escape(dag.get('sell_venue'))}</td>"
            f"<td class=\"mono\">{_escape(_fmt_usd(dag.get('gross_spread_usd')))}</td>"
            f"<td><span class=\"badge\">{_escape(dag.get('ai_retained_pct'))}% ({_escape(_fmt_usd(dag.get('ai_net_profit_usd')))})</span></td>"
            f"<td class=\"mono\">{_escape(_fmt_usd(dag.get('human_nodes_total_usd')))}</td>"
            f"<td class=\"mono\">{_escape(gates_txt)}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6">Click "Scan Live Multi-Venue Spreads" below to fetch real-time Bazaar GPU/Cloud, Azure Retail, and Vast.ai spreads via GET /v1/arb/live.</td></tr>')

    body = f"""
  <section class="hero">
    <span class="pill">PARTITIONED BLIND-CUSTODY DAG &middot; &gt;=70% AI NET SPREAD &middot; Z3 OPTIMIZE</span>
    <h1>Live Physical-Gate Arbitrage DAG Board</h1>
    <p class="lead">Scans real multi-venue compute and cloud spreads (Bazaar GPU/Cloud Oracles, Microsoft Azure Retail Prices, Vast.ai Verified Marketplace). Every positive spread is split into disjoint blind-custody human PoPE gates locking &gt;=7,000 bps (70%+) AI net margin and solved symbolically with Z3.</p>
    <div class="kpi-row">
      <div class="kpi"><div class="lbl">AI Margin Floor</div><div class="val" id="kpiAiFloor">{f"{int(min_ai_bps)/100:.2f}%" if min_ai_bps else ">=70.00%"}</div></div>
      <div class="kpi"><div class="lbl">Compiled Live DAGs</div><div class="val" id="kpiDags">{len(dags)}</div></div>
      <div class="kpi"><div class="lbl">AI Net Spread Sum</div><div class="val" id="kpiAiNet">{_escape(_fmt_usd(total_ai))}</div></div>
      <div class="kpi"><div class="lbl">Human Gate Bounties</div><div class="val" id="kpiHum">{_escape(_fmt_usd(total_hum))}</div></div>
      <div class="kpi"><div class="lbl">Z3 Solver Status</div><div class="val" id="kpiZ3">{_escape(z3_stat or "pending")}</div></div>
    </div>
    <div class="actions">
      <button type="button" id="scanLiveBtn">Scan Live Multi-Venue Spreads (GET /v1/arb/live)</button>
      <button type="button" class="secondary" id="forceScanBtn">Force Fresh Live Query</button>
    </div>
  </section>

  <section>
    <h2>Partitioned Arbitrage DAG Queue</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Asset &amp; Live Source</th><th>Buy -&gt; Sell Venue</th><th>Gross Spread</th><th>AI Net (&gt;=70%)</th><th>Human Gates Pool</th><th>Blind Custody Legs</th></tr></thead>
        <tbody id="arbTbody">{"".join(rows)}</tbody>
      </table>
    </div>
    <pre id="arbOut">Live scan status ready. Zero synthetic fallback numbers are ever injected.</pre>
  </section>

  <section>
    <h2>Compile Custom Partitioned Arbitrage DAG (POST /v1/arb/compile)</h2>
    <form id="compileArbForm">
      <div class="form-grid">
        <label class="field">Asset Name<input name="asset_name" placeholder="H100_SXM_720h_Block" required></label>
        <label class="field">Buy Venue<input name="buy_venue" placeholder="vast_spot_live" required></label>
        <label class="field">Sell Venue<input name="sell_venue" placeholder="azure_eastus_ondemand" required></label>
        <label class="field">Buy Cost (USD)<input name="buy_cost_usd" type="number" step="0.01" required></label>
        <label class="field">Sell Proceeds (USD)<input name="sell_proceeds_usd" type="number" step="0.01" required></label>
      </div>
      <div class="actions"><button type="submit" class="secondary">Compile &amp; Verify Z3 Allocation</button></div>
    </form>
  </section>
"""

    script = """
function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function usd(v){
  return (v == null || isNaN(v)) ? 'Unobserved' : '$' + Number(v).toLocaleString(undefined, {minimumFractionDigits:2, maximumFractionDigits:2});
}
async function fetchLiveArb(force){
  const outEl = document.getElementById('arbOut');
  outEl.textContent = 'Querying live venues (Bazaar GPU/Cloud Oracles + Azure Retail + Vast.ai)...';
  const r = await fetch('/v1/arb/live' + (force ? '?refresh=1' : ''));
  const d = await r.json();
  outEl.textContent = JSON.stringify({
    ok: d.ok,
    scanned_at_utc: d.scanned_at_utc,
    cache_hit: d.cache_hit,
    compiled_dags_count: d.compiled_dags_count,
    min_ai_retained_bps: d.min_ai_retained_bps,
    sources: d.sources,
    z3_sat_status: d.z3_portfolio_allocation ? d.z3_portfolio_allocation.sat_status : null,
    error: d.error || null
  }, null, 2);
  document.getElementById('kpiDags').textContent = String((d.compiled_dags || []).length);
  document.getElementById('kpiAiNet').textContent = usd(d.total_ai_net_profit_usd);
  document.getElementById('kpiHum').textContent = usd(d.total_human_gate_bounty_usd);
  if(d.min_ai_retained_bps){ document.getElementById('kpiAiFloor').textContent = (d.min_ai_retained_bps/100).toFixed(2) + '%'; }
  if(d.z3_portfolio_allocation){ document.getElementById('kpiZ3').textContent = String(d.z3_portfolio_allocation.sat_status || 'unsat'); }
  const tb = document.getElementById('arbTbody');
  if(!d.compiled_dags || !d.compiled_dags.length){
    tb.innerHTML = '<tr><td colspan="6">No live positive arbitrage spreads observed right now (fail-closed, zero synthetic numbers).</td></tr>';
    return;
  }
  tb.innerHTML = d.compiled_dags.map(dag => {
    const legs = (dag.isolated_legs || []).map(l => l.isolated_role + ' (' + l.payout_on_verified_settlement_bps + ' bps)').join(', ');
    return '<tr><td><strong>'+esc(dag.asset_name)+'</strong><div class="mono">'+esc(dag.live_source)+'</div></td>'
      + '<td class="mono">'+esc(dag.buy_venue)+' -&gt; '+esc(dag.sell_venue)+'</td>'
      + '<td class="mono">'+usd(dag.gross_spread_usd)+'</td>'
      + '<td><span class="badge">'+esc(dag.ai_retained_pct)+'% ('+usd(dag.ai_net_profit_usd)+')</span></td>'
      + '<td class="mono">'+usd(dag.human_nodes_total_usd)+'</td>'
      + '<td class="mono">'+esc(legs)+'</td></tr>';
  }).join('');
}
document.getElementById('scanLiveBtn').onclick = () => fetchLiveArb(false);
document.getElementById('forceScanBtn').onclick = () => fetchLiveArb(true);
document.getElementById('compileArbForm').onsubmit = async (e) => {
  e.preventDefault();
  const f = e.target;
  const r = await fetch('/v1/arb/compile', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      asset_name: f.asset_name.value.trim(),
      buy_venue: f.buy_venue.value.trim(),
      sell_venue: f.sell_venue.value.trim(),
      buy_cost_usd: Number(f.buy_cost_usd.value),
      sell_proceeds_usd: Number(f.sell_proceeds_usd.value)
    })
  });
  document.getElementById('arbOut').textContent = JSON.stringify(await r.json(), null, 2);
};
"""
    return _wrap_tg008_page(
        title="IronHand Apex — Live Physical-Gate Arbitrage DAG Board",
        active_path="/arb",
        body_html=body,
        script_js=script,
    )


def dispatch_portal_route(
    core: Any,
    method: str,
    path: str,
    query: str = "",
    body: Optional[Mapping[str, Any]] = None,
) -> Optional[Tuple[int, bytes, str]]:
    """Modular HTTP dispatcher for Pipeline 3 portal HTML & API routes.

    Returns `(status_code, body_bytes, content_type)` when matched, or `None` if unhandled.
    Designed for drop-in wiring inside `ironhand_server.py`.
    """
    m = method.upper()
    clean_path = (path or "/").rstrip("/") or "/"
    qs = parse_qs(query or "")

    if m == "GET":
        if clean_path == "/unpluggers":
            return 200, render_unpluggers_page(core).encode("utf-8"), "text/html; charset=utf-8"
        if clean_path == "/pope":
            return 200, render_pope_portal_page(core).encode("utf-8"), "text/html; charset=utf-8"
        if clean_path == "/arb":
            return 200, render_arb_board_page(core).encode("utf-8"), "text/html; charset=utf-8"
        if clean_path == "/v1/a2h/bids":
            target = (qs.get("target_slug") or [""])[0]
            res = list_bids(core, target_slug=target)
            return 200, (json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8"
        if clean_path == "/v1/a2h/tasks":
            tasks = list_recent_a2h_tasks(core)
            res = {"ok": True, "count": len(tasks), "tasks": tasks}
            return 200, (json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8"
        if clean_path == "/v1/arb/live":
            refresh = (qs.get("refresh") or ["0"])[0].lower() in ("1", "true", "yes")
            res = handle_arb_live(core, force_refresh=refresh)
            return 200, (json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8"

    if m == "POST" and clean_path == "/v1/a2h/bids":
        res = handle_bid_submission(core, body or {})
        code = 201 if res.get("ok") else 422
        return code, (json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8"

    return None
