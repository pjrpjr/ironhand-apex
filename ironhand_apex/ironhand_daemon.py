"""24x7 Non-Loopback Hunting Daemon for IronHand Apex (Protocol Parasite + Contingency + A2H)."""

from __future__ import annotations

import argparse
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional
import urllib.request

from .a2h_portal import handle_arb_live
from .common import sha256_jcs, stamp_rfc3161, utc_now_iso
from .contingency_hunter import build_sealed_contingency_dossier, scan_live_contingency_prey
from .ironhand_server import IronHandCore, make_handler
from .outreach_striker import sync_dossier_to_cash_mouth
from .whale_protocol_parasite import compile_live_takeover_kit, distill_live_target, synthesize_cleanroom_takeover


def _post_external_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None, timeout: float = 10.0) -> Dict[str, Any]:
    hdrs = {"Content-Type": "application/json", "User-Agent": "IronHandApexDaemon/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers=hdrs,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {"ok": True, "status": int(getattr(resp, "status", 200)), "body": resp.read(65_536).decode("utf-8", "replace")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def sync_escrow_to_cash_mouth(
    cash_mouth_url: str,
    *,
    buyer_id: str,
    target_slug: str,
    gross_usd: float,
    human_bps: int = 2500,
) -> Dict[str, Any]:
    """Push live conditional waterfall escrow contracts to sibling cash-mouth gateway."""
    if not cash_mouth_url or gross_usd <= 0:
        return {"ok": False, "skipped": True}
    gross_micros = int(round(gross_usd * 1_000_000))
    payload = {
        "buyer_id": buyer_id,
        "target_slug": target_slug,
        "gross_micros": gross_micros,
        "recipients": [
            {"recipient_id": "human_unplugger_closer", "role": "executor_iron_hand", "bps": int(human_bps)},
            {"recipient_id": "cash_mouth_gtm", "role": "cash_mouth_gtm", "bps": 1500},
            {"recipient_id": "ironhand_founder_treasury", "role": "founder_treasury", "bps": 8500 - int(human_bps)},
        ],
    }
    return _post_external_json(f"{cash_mouth_url.rstrip('/')}/escrow/create", payload)


def register_public_route(registry_url: str, *, service_name: str, public_url: str) -> Dict[str, Any]:
    """Register public non-loopback endpoint onto external FastMesh route registry if configured."""
    if not registry_url:
        return {"ok": False, "skipped": True}
    return _post_external_json(
        f"{registry_url.rstrip('/')}/routes/register",
        {"service": service_name, "public_url": public_url, "ts": utc_now_iso()},
    )


def publish_sanitized_migration_gist(
    core: IronHandCore,
    *,
    whale_result: Dict[str, Any],
    dossiers: List[Dict[str, Any]],
    arb_dag: Dict[str, Any],
) -> Dict[str, Any]:
    """Publish a sanitized public zero-secret migration & arbitrage brief to GitHub Gists (idempotent/day)."""
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if not token:
        return {"ok": False, "skipped": True, "reason": "no_github_token_in_env"}
    day_key = utc_now_iso()[:10]
    target = str(whale_result.get("target_name") or "whale")
    marker_path = core.state_dir / "published_gists.json"
    try:
        seen = json.loads(marker_path.read_text(encoding="utf-8")) if marker_path.exists() else {}
    except Exception:
        seen = {}
    cache_key = f"{day_key}:{target}"
    if isinstance(seen, dict) and cache_key in seen:
        return {"ok": True, "reused": True, "gist_url": seen[cache_key]}

    brief = {
        "service": "IronHand Apex",
        "generated_at_utc": utc_now_iso(),
        "public_endpoint": core.public_url,
        "whale_target": target,
        "lstar_states": (whale_result.get("lstar_stats") or {}).get("states_learned"),
        "differential_equivalence_verified": (whale_result.get("differential_equivalence") or {}).get("equivalence_verified"),
        "whale_economics": whale_result.get("economics"),
        "contingency_dossiers_count": len(dossiers),
        "contingency_ids": [d.get("target_id") for d in dossiers if d.get("ok")],
        "arbitrage_ai_retained_pct": arb_dag.get("ai_retained_pct"),
        "unplugger_bounty_bps": 2500,
    }
    res = _post_external_json(
        "https://api.github.com/gists",
        {
            "description": f"IronHand Apex Live Cleanroom & Arbitrage Capsule ({target} · {day_key})",
            "public": True,
            "files": {
                f"ironhand_capsule_{target.lower()}_{day_key}.json": {
                    "content": json.dumps(brief, indent=2, ensure_ascii=False) + "\n"
                }
            },
        },
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    if res.get("ok"):
        try:
            body = json.loads(res.get("body") or "{}")
            gist_url = str(body.get("html_url") or "")
            if gist_url:
                seen[cache_key] = gist_url
                marker_path.write_text(json.dumps(seen, indent=2) + "\n", encoding="utf-8")
                return {"ok": True, "gist_url": gist_url}
        except ValueError:
            pass
    return res


def run_hunt_cycle(
    core: IronHandCore,
    *,
    workspace_dir: Path,
    cash_mouth_url: str = "",
    route_registry_url: str = "",
) -> Dict[str, Any]:
    """Execute one live end-to-end hunt cycle across all 3 predator pipelines + external writes."""
    ev_dir = workspace_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    # 1. Pipeline 1: Live SaaS Whale Protocol Distillation + Runnable Drop-In Takeover Kit
    whale_kit = compile_live_takeover_kit(
        target_name="Datadog",
        pricing_url="https://www.datadoghq.com/pricing/",
        customer_domain="datadoghq.com",
        seat_count=100,
        takeover_host_url=core.public_url,
        out_dir=core.state_dir / "takeover_kits",
        verify_wire_parity=True,
        include_tsa=True,
    )
    whale = whale_kit if whale_kit.get("ok") else distill_live_target(
        target_name="Datadog",
        pricing_url="https://www.datadoghq.com/pricing/",
        seat_count=100,
        include_tsa=True,
    )
    whale_escrow: Dict[str, Any] = {"ok": False, "skipped": True}
    if whale.get("ok"):
        synthesize_cleanroom_takeover(whale, core.state_dir / "cleanroom_builds")
        whale_fee = (whale.get("economics") or {}).get("ironhand_takeover_fee_usd")
        if whale_fee and cash_mouth_url:
            whale_escrow = sync_escrow_to_cash_mouth(
                cash_mouth_url,
                buyer_id=f"whale:{whale.get('target_name')}",
                target_slug="ironhand-whale-unplugger",
                gross_usd=float(whale_fee),
                human_bps=2500,
            )

    # 2. Pipeline 2: Multi-Source Live USASpending + SEC EDGAR XBRL + HN + Sec232 Contingency Hunt
    prey_scan = scan_live_contingency_prey(
        keyword="observability",
        limit=4,
        include_sec_edgar=True,
        include_bazaar_oracles=True,
    )
    sealed_dossiers: List[Dict[str, Any]] = []
    cash_mouth_dossier_syncs = 0
    quantified_candidates: List[Dict[str, Any]] = []
    for item in (prey_scan.get("usaspending_awards") or [])[:2]:
        quantified_candidates.append(item)
    for item in (prey_scan.get("sec_edgar_disclosures") or [])[:1]:
        quantified_candidates.append(item)
    for item in quantified_candidates:
        dos = build_sealed_contingency_dossier(item, contingency_bps=3000, human_closer_bps=1500, evidence_dir=ev_dir)
        sealed_dossiers.append(dos)
        if dos.get("ok") and cash_mouth_url:
            cm_res = sync_dossier_to_cash_mouth(dos, cash_mouth_url)
            if cm_res.get("ok"):
                cash_mouth_dossier_syncs += 1

    # 3. Pipeline 3: Multi-Venue Live GPU/Cloud Arbitrage Scan -> Partitioned Physical-Gate DAGs (>=70% AI margin)
    arb_scan = handle_arb_live(
        core,
        force_refresh=True,
        hours_per_block=720,
        human_budget_bps_cap=2400,
    )
    compiled_dags = arb_scan.get("compiled_dags") if isinstance(arb_scan.get("compiled_dags"), list) else []
    arb_dag: Dict[str, Any] = compiled_dags[0] if compiled_dags and isinstance(compiled_dags[0], dict) else {"ok": False, "skipped": True}
    if arb_dag.get("ok") and cash_mouth_url:
        spread_usd = float(arb_dag.get("net_gross_spread_usd") or 0.0)
        if spread_usd > 0:
            sync_escrow_to_cash_mouth(
                cash_mouth_url,
                buyer_id=f"arb:{arb_dag.get('arb_id') or arb_dag.get('asset_name') or 'multi_venue'}",
                target_slug="ironhand-physical-arb",
                gross_usd=spread_usd,
                human_bps=int(arb_dag.get("human_share_bps") or 2000),
            )

    # 4. External route sync + public GitHub Gist brief when configured
    route_sync = register_public_route(route_registry_url, service_name="ironhand-apex", public_url=core.public_url)
    gist_sync = publish_sanitized_migration_gist(
        core,
        whale_result=whale,
        dossiers=sealed_dossiers,
        arb_dag=arb_dag,
    )

    capsule = {
        "ok": bool(whale.get("ok") or prey_scan.get("ok") or arb_scan.get("ok")),
        "cycled_at_utc": utc_now_iso(),
        "whale_target": whale.get("target_name"),
        "whale_lstar_states": (whale.get("lstar_stats") or {}).get("states_learned"),
        "whale_wire_parity_ok": bool((whale.get("wire_parity_verification") or {}).get("ok")),
        "whale_escrow_ok": bool(whale_escrow.get("ok")),
        "usaspending_awards_found": prey_scan.get("usaspending_awards_count", 0),
        "sec_edgar_disclosures_found": prey_scan.get("sec_edgar_disclosures_count", 0),
        "hn_leads_found": prey_scan.get("hn_leads_count", 0),
        "z3_sat_status": (prey_scan.get("z3_allocation") or {}).get("sat_status"),
        "sealed_dossiers_count": len(sealed_dossiers),
        "cash_mouth_dossier_syncs": cash_mouth_dossier_syncs,
        "arb_live_dags_count": len(compiled_dags),
        "arb_ai_retained_pct": arb_dag.get("ai_retained_pct"),
        "route_sync": route_sync,
        "gist_sync": gist_sync,
    }
    capsule["capsule_sha256"] = sha256_jcs(capsule)
    capsule["tsa_receipt"] = stamp_rfc3161(capsule["capsule_sha256"], idem_prefix="ih-cycle-tsa")

    cap_log = ev_dir / "ironhand_capsules.jsonl"
    with cap_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(capsule, ensure_ascii=False) + "\n")

    snap_path = core.state_dir / "daemon_snapshot.json"
    tmp = snap_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(capsule, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, snap_path)
    return capsule


def main() -> int:
    ap = argparse.ArgumentParser(description="IronHand Apex 24x7 Hunting Daemon")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "18906")))
    ap.add_argument("--interval-sec", type=int, default=1800)
    ap.add_argument("--state-dir", default=str(Path.home() / ".causal-store-v2" / "ironhand_apex_state"))
    ap.add_argument("--workspace-dir", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--public-url", default=os.environ.get("IRONHAND_PUBLIC_URL", "https://ironhand.fastmesh.dev"))
    ap.add_argument("--cash-mouth-url", default=os.environ.get("CASH_MOUTH_URL", ""))
    ap.add_argument("--route-registry-url", default=os.environ.get("FASTMESH_ROUTE_REGISTRY", ""))
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    core = IronHandCore(Path(args.state_dir), public_url=args.public_url)
    ws = Path(args.workspace_dir)
    if args.once:
        try:
            out = run_hunt_cycle(
                core,
                workspace_dir=ws,
                cash_mouth_url=args.cash_mouth_url,
                route_registry_url=args.route_registry_url,
            )
            print(json.dumps(out, ensure_ascii=False, indent=2))
            return 0
        finally:
            core.close()

    stop_ev = threading.Event()

    def _loop() -> None:
        while not stop_ev.is_set():
            try:
                run_hunt_cycle(
                    core,
                    workspace_dir=ws,
                    cash_mouth_url=args.cash_mouth_url,
                    route_registry_url=args.route_registry_url,
                )
            except Exception as exc:
                err_log = core.state_dir / "daemon_errors.log"
                with err_log.open("a", encoding="utf-8") as ef:
                    ef.write(f"[{utc_now_iso()}] {exc}\n")
            stop_ev.wait(max(60, int(args.interval_sec)))

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(core))
    try:
        srv.serve_forever()
    finally:
        stop_ev.set()
        srv.shutdown()
        srv.server_close()
        core.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
