"""Pillar 3: Orchestrate-AnyHuman 0-Base-Salary Civilization Compiler & PoPE Physical Verifier."""

from __future__ import annotations

import base64
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fractions import Fraction
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse
import urllib.request

from .common import (
    DEFAULT_SIGNING_SECRET,
    invoke_bazaar_card,
    jcs_canonicalize,
    sha256_jcs,
    sign_hmac_jcs,
    stamp_rfc3161,
    utc_now_iso,
)

_PLACEHOLDER_TOKENS = frozenset({"todo", "tbd", "placeholder", "dummy", "fake", "n/a", "none", "test_fake"})
_CONFUSABLE_RANGES = ((0x0400, 0x04FF), (0x0370, 0x03FF))
GENESIS_CHAIN_HASH = hashlib.sha256(b"IRONHAND_APEX_A2H_ESCROW_V1").hexdigest()


def derive_pope_nonce(task_id: str, seed_token: str) -> str:
    digest = hashlib.sha256(
        jcs_canonicalize({"domain": "IRONHAND_A2H_POPE_V1", "task_id": task_id, "seed": seed_token}).encode("utf-8")
    ).digest()
    code = base64.b32encode(digest[16:21]).decode("ascii")[:8]
    return f"POPE-{code}"


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6_371_000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def verify_gs1_check_digit(code: str) -> bool:
    digits = re.sub(r"[\s-]+", "", str(code or ""))
    if not digits.isdigit() or len(digits) not in (8, 12, 13, 14, 17, 18):
        return False
    body = digits[:-1]
    check = int(digits[-1])
    total = 0
    for idx, ch in enumerate(reversed(body)):
        total += int(ch) * (3 if idx % 2 == 0 else 1)
    expected = (10 - (total % 10)) % 10
    return check == expected


def has_suspicious_homoglyphs(text: str) -> bool:
    has_ascii = any(("A" <= c <= "Z") or ("a" <= c <= "z") for c in text)
    if not has_ascii:
        return False
    for c in text:
        cp = ord(c)
        for lo, hi in _CONFUSABLE_RANGES:
            if lo <= cp <= hi:
                return True
    return False


def _to_cents(val: Any) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        dec = Decimal(str(val))
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    return int((dec * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def triangulate_physical_receipt(receipt: Mapping[str, Any]) -> Dict[str, Any]:
    subtotal_c = _to_cents(receipt.get("subtotal_usd", receipt.get("subtotal")))
    tax_c = _to_cents(receipt.get("tax_usd", receipt.get("tax", 0)))
    tip_c = _to_cents(receipt.get("tip_usd", receipt.get("tip", 0)))
    total_c = _to_cents(receipt.get("total_usd", receipt.get("total")))
    reasons: List[str] = []
    if subtotal_c is None or total_c is None or tax_c is None or tip_c is None:
        return {"passed": False, "reason": "missing_numeric_subtotal_or_total"}
    if subtotal_c < 0 or tax_c < 0 or tip_c < 0 or total_c <= 0:
        reasons.append("negative_or_non_positive_amount")
    expected_total_c = subtotal_c + tax_c + tip_c
    diff_c = abs(expected_total_c - total_c)
    if diff_c > 1:
        reasons.append(f"arithmetic_mismatch:{expected_total_c}!={total_c}")

    items = receipt.get("line_items")
    if isinstance(items, list) and items:
        item_sum_c = 0
        for row in items:
            if not isinstance(row, Mapping):
                reasons.append("malformed_line_item")
                break
            c = _to_cents(row.get("amount_usd", row.get("price_usd", 0)))
            if c is None or c < 0:
                reasons.append("invalid_line_item_amount")
                break
            item_sum_c += c
        if abs(item_sum_c - subtotal_c) > 1:
            reasons.append(f"line_items_sum_mismatch:{item_sum_c}!={subtotal_c}")

    merchant = str(receipt.get("merchant_name") or receipt.get("vendor") or "").strip()
    if merchant and (has_suspicious_homoglyphs(merchant) or merchant.lower() in _PLACEHOLDER_TOKENS):
        reasons.append("homoglyph_or_placeholder_merchant")

    return {
        "passed": len(reasons) == 0,
        "subtotal_usd": round(subtotal_c / 100.0, 2),
        "tax_usd": round(tax_c / 100.0, 2),
        "tip_usd": round(tip_c / 100.0, 2),
        "total_usd": round(total_c / 100.0, 2),
        "discrepancy_cents": diff_c,
        "reason": "verified" if not reasons else ";".join(reasons),
    }


def check_kinematic_track(waypoints: Sequence[Mapping[str, Any]], max_speed_mps: float = 45.0) -> Dict[str, Any]:
    if not waypoints:
        return {"passed": True, "legs_checked": 0, "reason": "no_track"}
    legs: List[Dict[str, Any]] = []
    for i in range(1, len(waypoints)):
        a, b = waypoints[i - 1], waypoints[i]
        lat1, lon1, ts1 = float(a["lat"]), float(a["lon"]), float(a["ts"])
        lat2, lon2, ts2 = float(b["lat"]), float(b["lon"]), float(b["ts"])
        dist = haversine_meters(lat1, lon1, lat2, lon2)
        dt = ts2 - ts1
        if dt < 0:
            return {"passed": False, "legs_checked": i, "reason": "NON_MONOTONIC_TIMESTAMPS", "dist_m": round(dist, 2)}
        if dt == 0:
            if dist > 10.0:
                return {"passed": False, "legs_checked": i, "reason": "TELEPORTATION_DETECTED", "dist_m": round(dist, 2)}
            spd = dist
        else:
            spd = dist / dt
            if spd > max_speed_mps:
                return {"passed": False, "legs_checked": i, "reason": "KINEMATIC_SPEED_EXCEEDED", "speed_mps": round(spd, 2)}
        legs.append({"leg": i, "dist_m": round(dist, 2), "dt_s": round(dt, 2), "speed_mps": round(spd, 2)})
    return {"passed": True, "legs_checked": len(legs), "legs": legs, "reason": "kinematics_plausible"}


def verify_pope_physical_proof(task_doc: Mapping[str, Any], submission: Mapping[str, Any]) -> Dict[str, Any]:
    """Cryptographically & physically verify a human contractor's Proof-of-Physical-Execution."""
    failures: List[str] = []
    checks: Dict[str, Any] = {}

    expected_nonce = str(task_doc.get("challenge_nonce") or "").strip()
    given_nonce = str(submission.get("challenge_nonce") or "").strip()
    if not expected_nonce or given_nonce != expected_nonce:
        failures.append("challenge_nonce_mismatch")
    checks["nonce_ok"] = bool(expected_nonce and given_nonce == expected_nonce)

    # Homoglyph & placeholder screening on submitted memo/actor name
    memo = str(submission.get("memo") or submission.get("proof_note") or "").strip()
    if memo and (has_suspicious_homoglyphs(memo) or memo.lower() in _PLACEHOLDER_TOKENS):
        failures.append("homoglyph_or_placeholder_memo")

    # Optional WGS84 geofence check
    gf = task_doc.get("geofence")
    if isinstance(gf, Mapping):
        coords = submission.get("coords")
        if not isinstance(coords, Mapping) or "lat" not in coords or "lon" not in coords:
            failures.append("missing_geofence_coords")
        else:
            dist_m = haversine_meters(float(gf["lat"]), float(gf["lon"]), float(coords["lat"]), float(coords["lon"]))
            max_r = float(gf.get("radius_m") or 250.0)
            checks["geofence_distance_m"] = round(dist_m, 2)
            checks["geofence_ok"] = dist_m <= max_r
            if dist_m > max_r:
                failures.append(f"geofence_exceeded:{round(dist_m, 1)}m>{max_r}m")

    # Optional kinematic track check
    if isinstance(submission.get("track"), list) and submission["track"]:
        kin = check_kinematic_track(submission["track"], max_speed_mps=float(task_doc.get("max_speed_mps") or 45.0))
        checks["kinematics"] = kin
        if not kin.get("passed"):
            failures.append(str(kin.get("reason") or "kinematics_failed"))

    # Optional GS1 barcode check
    if task_doc.get("require_gs1") or submission.get("gs1_code"):
        gs1_ok = verify_gs1_check_digit(str(submission.get("gs1_code") or ""))
        checks["gs1_ok"] = gs1_ok
        if not gs1_ok:
            failures.append("invalid_gs1_check_digit")

    # Optional physical receipt arithmetic triangulation
    if task_doc.get("require_receipt") or isinstance(submission.get("physical_receipt"), Mapping):
        rec_chk = triangulate_physical_receipt(submission.get("physical_receipt") or {})
        checks["receipt"] = rec_chk
        if not rec_chk.get("passed"):
            failures.append(f"receipt_failed:{rec_chk.get('reason')}")

    # Optional external approval sig (HMAC magic link)
    if submission.get("magic_sig"):
        sig_ok = hmac.compare_digest(
            hmac.new(
                DEFAULT_SIGNING_SECRET.encode("utf-8"),
                f"{task_doc.get('task_id')}:{expected_nonce}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest(),
            str(submission["magic_sig"]).strip().lower(),
        )
        checks["magic_sig_ok"] = sig_ok
        if not sig_ok:
            failures.append("invalid_magic_link_signature")

    passed = len(failures) == 0
    proof_core = {
        "task_id": task_doc.get("task_id"),
        "challenge_nonce": expected_nonce,
        "passed": passed,
        "failures": failures,
        "checks": checks,
        "verified_at_utc": utc_now_iso(),
    }
    proof_sha = sha256_jcs(proof_core)
    return {
        "ok": passed,
        "passed": passed,
        "failures": failures,
        "checks": checks,
        "pope_sha256": proof_sha,
        "signature": sign_hmac_jcs(proof_core),
    }


def select_reverse_vcg_contractor(
    bids: Sequence[Mapping[str, Any]],
    *,
    reserve_max_bps: int = 2500,
) -> Dict[str, Any]:
    """Run Exact-Fraction Reverse-VCG contractor auction via Bazaar or local DSIC fallback."""
    clean_bids: List[Dict[str, Any]] = []
    for b in bids:
        if not isinstance(b, Mapping):
            continue
        cid = str(b.get("contractor_id") or "").strip()
        ask_bps = int(b.get("ask_bps") or 0)
        if cid and 0 < ask_bps <= int(reserve_max_bps):
            clean_bids.append({"contractor_id": cid, "ask_bps": ask_bps, "quality_score": float(b.get("quality_score") or 1.0)})

    if not clean_bids:
        return {"ok": False, "error": "no_eligible_bids_within_reserve"}

    bz = invoke_bazaar_card(
        "vcg_outcome_escrow_clearing_live",
        {
            "mode": "outcome_escrow",
            "bids": [{"bidder": b["contractor_id"], "ask": str(b["ask_bps"])} for b in clean_bids],
            "reserve_price": str(reserve_max_bps),
            "include_tsa": False,
        },
        idem_key=f"ih-vcg-{sha256_jcs(clean_bids)[:14]}",
        max_price_micros=55_000,
    )
    bz_out = bz.get("output") if isinstance(bz.get("output"), dict) else {}

    ranked = sorted(clean_bids, key=lambda x: (x["ask_bps"], -x["quality_score"], x["contractor_id"]))
    winner = ranked[0]
    vcg_clearing_bps = ranked[1]["ask_bps"] if len(ranked) > 1 else min(int(reserve_max_bps), winner["ask_bps"])
    return {
        "ok": True,
        "winner_contractor_id": winner["contractor_id"],
        "winner_bid_bps": winner["ask_bps"],
        "vcg_clearing_bps": vcg_clearing_bps,
        "reserve_max_bps": int(reserve_max_bps),
        "bids_evaluated": len(ranked),
        "bazaar_vcg_witness_ok": bool(bz_out.get("ok")),
        "bazaar_run_id": bz.get("run_id", ""),
    }


def dispatch_human_challenge_external(
    task_doc: Mapping[str, Any],
    *,
    recipient_email: str = "",
    public_callback_base: str = "",
    cash_mouth_url: str = "",
) -> Dict[str, Any]:
    """Dispatch real external A2H challenge email via AgentMail + register escrow in cash-mouth."""
    task_id = str(task_doc.get("task_id") or "")
    nonce = str(task_doc.get("challenge_nonce") or "")
    magic_sig = hmac.new(
        DEFAULT_SIGNING_SECRET.encode("utf-8"),
        f"{task_id}:{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    base = public_callback_base.rstrip("/") or os.environ.get("IRONHAND_PUBLIC_URL", "https://ironhand.fastmesh.dev").rstrip("/")
    approve_url = f"{base}/v1/a2h/tasks/{urllib.parse.quote(task_id)}/approve?nonce={urllib.parse.quote(nonce)}&sig={magic_sig}"
    submit_url = f"{base}/v1/a2h/tasks/{urllib.parse.quote(task_id)}/submit"

    dispatched: Dict[str, Any] = {
        "ok": True,
        "task_id": task_id,
        "challenge_nonce": nonce,
        "approve_url": approve_url,
        "submit_url": submit_url,
        "email_dispatch": None,
        "cash_mouth_escrow": None,
    }

    if recipient_email and "@" in recipient_email:
        mail_res = invoke_bazaar_card(
            "agentmail_mailbox_io",
            {
                "action": "send",
                "to": recipient_email,
                "subject": f"[IronHand A2H] Action Challenge {nonce} ({task_id})",
                "text": (
                    f"Objective: {task_doc.get('objective')}\n"
                    f"Payout Rule: 0 base salary | {task_doc.get('human_share_bps')} bps on verified settlement\n"
                    f"Challenge Nonce: {nonce}\n"
                    f"Approve Link: {approve_url}\n"
                    f"Proof POST Endpoint: {submit_url}\n"
                ),
            },
            idem_key=f"ih-a2h-mail-{sha256_jcs({'t': task_id, 'to': recipient_email})[:14]}",
            max_price_micros=25_000,
        )
        dispatched["email_dispatch"] = mail_res

    cm_base = (cash_mouth_url or os.environ.get("CASH_MOUTH_URL", "")).strip().rstrip("/")
    if cm_base and task_doc.get("outcome_pool_usd"):
        pool_micros = int(Fraction(str(task_doc["outcome_pool_usd"])) * 1_000_000)
        h_bps = int(task_doc.get("human_share_bps") or 2500)
        escrow_payload = {
            "buyer_id": f"ironhand:{task_id}",
            "target_slug": "ironhand-a2h-outcome",
            "gross_micros": pool_micros,
            "recipients": [
                {"recipient_id": "human_executor", "role": "executor_iron_hand", "bps": h_bps},
                {"recipient_id": "ironhand_ai", "role": "upstream_bazaar", "bps": 10000 - h_bps},
            ],
        }
        try:
            req = urllib.request.Request(
                f"{cm_base}/escrow/create",
                data=json.dumps(escrow_payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=6.0) as resp:
                dispatched["cash_mouth_escrow"] = json.loads(resp.read(65_536).decode("utf-8", "replace"))
        except Exception as exc:
            dispatched["cash_mouth_escrow"] = {"ok": False, "error": str(exc)}

    return dispatched


class A2HTaskLedger:
    """Thread-safe SQLite WAL hash-chained task & zero-base-salary escrow state machine."""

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
            CREATE TABLE IF NOT EXISTS a2h_tasks (
                task_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                challenge_nonce TEXT NOT NULL,
                objective TEXT NOT NULL,
                human_share_bps INTEGER NOT NULL,
                outcome_pool_usd REAL,
                doc_json TEXT NOT NULL,
                proof_json TEXT,
                chain_hash TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL
            )
            """
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "A2HTaskLedger":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def create_task(
        self,
        *,
        objective: str,
        human_share_bps: int = 2500,
        outcome_pool_usd: Optional[float] = None,
        geofence: Optional[Dict[str, Any]] = None,
        require_receipt: bool = False,
        require_gs1: bool = False,
        contractor_bids: Optional[Sequence[Mapping[str, Any]]] = None,
    ) -> Dict[str, Any]:
        task_id = f"a2h_{secrets.token_hex(6)}"
        nonce = derive_pope_nonce(task_id, secrets.token_hex(8))
        vcg_res = select_reverse_vcg_contractor(contractor_bids or [], reserve_max_bps=human_share_bps)
        eff_bps = int(vcg_res["vcg_clearing_bps"]) if vcg_res.get("ok") else int(human_share_bps)
        doc = {
            "task_id": task_id,
            "state": "AWAITING_HUMAN_PROOF",
            "challenge_nonce": nonce,
            "objective": objective,
            "upfront_base_salary_usd": 0.0,
            "human_share_bps": eff_bps,
            "outcome_pool_usd": outcome_pool_usd,
            "geofence": geofence,
            "require_receipt": bool(require_receipt),
            "require_gs1": bool(require_gs1),
            "vcg_clearing": vcg_res if vcg_res.get("ok") else None,
            "created_at_utc": utc_now_iso(),
        }
        chash = sha256_jcs({"prev": GENESIS_CHAIN_HASH, "task": doc})
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO a2h_tasks
                    (task_id, state, challenge_nonce, objective, human_share_bps, outcome_pool_usd, doc_json, proof_json, chain_hash, updated_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        task_id,
                        doc["state"],
                        nonce,
                        objective,
                        eff_bps,
                        outcome_pool_usd,
                        json.dumps(doc, ensure_ascii=False),
                        chash,
                        doc["created_at_utc"],
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        doc["chain_hash"] = chash
        return doc

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT doc_json, proof_json, chain_hash, state FROM a2h_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        if not row:
            return None
        doc = json.loads(row[0])
        doc["state"] = row[3]
        doc["chain_hash"] = row[2]
        if row[1]:
            doc["proof"] = json.loads(row[1])
        return doc

    def submit_and_verify(self, task_id: str, submission: Mapping[str, Any], *, stamp_tsa: bool = False) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT doc_json, chain_hash, state FROM a2h_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if not row:
                return {"ok": False, "error": "task_not_found"}
            task_doc = json.loads(row[0])
            prev_hash = str(row[1])
            verdict = verify_pope_physical_proof(task_doc, submission)
            new_state = "POPE_VERIFIED_RELEASED" if verdict["passed"] else "REJECTED_SLASHED"
            payout_usd: Optional[float] = None
            if verdict["passed"] and task_doc.get("outcome_pool_usd") is not None:
                pool_f = Fraction(str(task_doc["outcome_pool_usd"]))
                payout_usd = round(float(pool_f * Fraction(int(task_doc["human_share_bps"]), 10000)), 2)
            verdict["human_payout_usd"] = payout_usd
            if stamp_tsa and verdict["passed"]:
                verdict["tsa_receipt"] = stamp_rfc3161(verdict["pope_sha256"], idem_prefix="ih-pope-tsa")

            next_hash = sha256_jcs({"prev": prev_hash, "state": new_state, "pope_sha256": verdict["pope_sha256"]})
            now = utc_now_iso()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "UPDATE a2h_tasks SET state = ?, proof_json = ?, chain_hash = ?, updated_at_utc = ? WHERE task_id = ?",
                    (new_state, json.dumps(verdict, ensure_ascii=False), next_hash, now, task_id),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return {"ok": verdict["passed"], "task_id": task_id, "state": new_state, "chain_hash": next_hash, **verdict}
