"""Pipeline 3: Multi-Venue Live Compute & Cloud Arbitrage Scanner + Partitioned Z3 DAG Compiler.

Queries live spread venues (zero synthetic fallback dollar constants):
  1. Causal Bazaar `live_gpu_and_llm_compute_arb_oracle` (RunPod / Shadeform / Vast spot vs on-demand)
  2. Causal Bazaar `cloud_cost_arbitrage_oracle` (sovereign tier vs hyperscaler baseline)
  3. Direct Microsoft Azure Retail Prices API (GPU VM Spot vs Standard Consumption on identical SKUs)
  4. Direct Vast.ai Public Marketplace API (verified rentable spot GPU vs live cross-venue enterprise rate)

Feeds every observed positive spread into `compile_partitioned_arb_dag` + `solve_predator_allocation`
(`z3.Optimize`), strictly locking >=70% (>=7,000 bps) AI net spread and human physical-gate IC/IR bounds.
"""

from __future__ import annotations

from fractions import Fraction
import json
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

from .common import (
    detect_fake_200,
    fetch_public_text,
    invoke_bazaar_card,
    sha256_jcs,
    sign_hmac_jcs,
    utc_now_iso,
)
from .physical_arb_splitter import compile_partitioned_arb_dag
from .z3_predator_allocator import solve_predator_allocation

DEFAULT_PHYSICAL_GATES: Tuple[str, ...] = (
    "operator_kyc_gate",
    "physical_hardware_attestation",
    "settlement_escrow_relayer",
)

AZURE_GPU_PRICES_URL = (
    "https://prices.azure.com/api/retail/prices?"
    + urllib.parse.urlencode(
        {
            "$filter": (
                "serviceName eq 'Virtual Machines' and armRegionName eq 'eastus' "
                "and priceType eq 'Consumption' and "
                "(contains(armSkuName, 'ND96') or contains(armSkuName, 'NC24'))"
            )
        }
    )
)

VAST_PUBLIC_BUNDLES_URL = (
    "https://console.vast.ai/api/v0/bundles/?"
    + urllib.parse.urlencode(
        {
            "q": json.dumps(
                {
                    "verified": {"eq": True},
                    "rentable": {"eq": True},
                    "limit": 40,
                },
                separators=(",", ":"),
            )
        }
    )
)

_SKU_GPU_DIVISOR: Dict[str, Tuple[str, int]] = {
    "Standard_ND96isr_H100_v5": ("H100", 8),
    "Standard_ND96is_H100_v5": ("H100", 8),
    "Standard_ND96amsr_A100_v4": ("A100", 8),
    "Standard_ND96asr_v4": ("A100", 8),
    "Standard_NC24ads_A100_v4": ("A100", 1),
}


def _positive_float(val: Any) -> Optional[float]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num or num <= 0.0 or num == float("inf"):
        return None
    return num


def _normalize_gpu_family(raw_name: str) -> Optional[str]:
    upper = re.sub(r"[^A-Z0-9]+", " ", str(raw_name or "").upper()).strip()
    if "H200" in upper:
        return "H200"
    if "H100" in upper:
        return "H100"
    if "A100" in upper:
        return "A100"
    if "B200" in upper:
        return "B200"
    if "L40S" in upper:
        return "L40S"
    if "4090" in upper:
        return "RTX_4090"
    if "PRO 6000" in upper or "RTX 6000" in upper:
        return "RTX_6000"
    return None


def _build_spread_record(
    *,
    source: str,
    asset_name: str,
    buy_venue: str,
    sell_venue: str,
    buy_cost_usd: float,
    sell_proceeds_usd: float,
    unit_basis: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    if buy_cost_usd < 0.0 or sell_proceeds_usd <= buy_cost_usd:
        return None
    buy_f = Fraction(str(round(buy_cost_usd, 4)))
    sell_f = Fraction(str(round(sell_proceeds_usd, 4)))
    spread_f = sell_f - buy_f
    if spread_f <= 0:
        return None
    margin_pct = round(float(spread_f / sell_f * 100), 2) if sell_f > 0 else None
    return {
        "source": source,
        "asset_name": asset_name,
        "buy_venue": buy_venue,
        "sell_venue": sell_venue,
        "buy_cost_usd": round(float(buy_f), 2),
        "sell_proceeds_usd": round(float(sell_f), 2),
        "gross_spread_usd": round(float(spread_f), 2),
        "gross_margin_pct": margin_pct,
        "unit_basis": unit_basis,
        "metadata": metadata or {},
    }


def fetch_bazaar_gpu_arb_spreads(
    *,
    hours_per_block: int = 720,
    max_price_micros: int = 10_000,
    idem_key: Optional[str] = None,
    bazaar_caller: Callable[..., Dict[str, Any]] = invoke_bazaar_card,
) -> Dict[str, Any]:
    """Query live Bazaar `live_gpu_and_llm_compute_arb_oracle` and extract positive GPU spreads."""
    hrs = max(1, int(hours_per_block))
    key = idem_key or f"ih-live-gpu-arb-{utc_now_iso()[:13]}"
    resp = bazaar_caller(
        "live_gpu_and_llm_compute_arb_oracle",
        {"action": "gpu_pareto"},
        idem_key=key,
        max_price_micros=int(max_price_micros),
    )
    out = resp.get("output") if isinstance(resp.get("output"), dict) else {}
    if not out.get("ok"):
        return {
            "ok": False,
            "source": "bazaar:live_gpu_and_llm_compute_arb_oracle",
            "fetched_at_utc": utc_now_iso(),
            "error": str(resp.get("error") or out.get("error") or "oracle_unavailable"),
            "spreads": [],
        }

    flagships = out.get("flagship_gpu_arbitrage")
    spreads: List[Dict[str, Any]] = []
    if isinstance(flagships, Mapping):
        for fam, stats in sorted(flagships.items()):
            if not isinstance(stats, Mapping):
                continue
            low_hr = _positive_float(stats.get("cheapest_usd_per_gpu_hr"))
            high_hr = _positive_float(stats.get("max_usd_per_gpu_hr"))
            if low_hr is None or high_hr is None or high_hr <= low_hr:
                continue
            buy_prov = str(stats.get("cheapest_provider") or "spot_live")
            buy_tier = str(stats.get("cheapest_tier") or "spot")
            sell_prov = str(stats.get("max_provider") or "ondemand_enterprise")
            rec = _build_spread_record(
                source="bazaar:live_gpu_and_llm_compute_arb_oracle",
                asset_name=f"{fam} GPU Block ({hrs}h)",
                buy_venue=f"{buy_prov}:{buy_tier}",
                sell_venue=f"{sell_prov}:ondemand",
                buy_cost_usd=low_hr * hrs,
                sell_proceeds_usd=high_hr * hrs,
                unit_basis=f"{hrs}_gpu_hours",
                metadata={
                    "gpu_family": str(fam),
                    "cheapest_usd_per_gpu_hr": low_hr,
                    "max_usd_per_gpu_hr": high_hr,
                    "quote_count": stats.get("quote_count"),
                    "in_stock_count": stats.get("in_stock_count"),
                },
            )
            if rec is not None:
                spreads.append(rec)

    return {
        "ok": len(spreads) > 0,
        "source": "bazaar:live_gpu_and_llm_compute_arb_oracle",
        "fetched_at_utc": str(out.get("fetched_at_utc") or utc_now_iso()),
        "ok_sources": list(out.get("ok_sources") or []),
        "bazaar_run_id": str(resp.get("run_id") or ""),
        "spreads": spreads,
    }


def fetch_bazaar_cloud_cost_spreads(
    *,
    workload_profiles: Optional[Sequence[Mapping[str, Any]]] = None,
    monthly_invocations: int = 250_000,
    max_price_micros: int = 10_000,
    bazaar_caller: Callable[..., Dict[str, Any]] = invoke_bazaar_card,
) -> Dict[str, Any]:
    """Query live Bazaar `cloud_cost_arbitrage_oracle` across workload tiers."""
    profiles = list(workload_profiles) if workload_profiles else [
        {"label": "Stateless API Hand", "workload_type": "stateless_hand", "ram_mb": 128, "duration_sec": 30},
        {"label": "Airgap Sandbox Compute", "workload_type": "heavy_compile", "ram_mb": 2048, "duration_sec": 120, "needs_rust_z3_lean": True},
    ]
    count = max(1, int(monthly_invocations))
    spreads: List[Dict[str, Any]] = []
    errors: List[str] = []

    for idx, prof in enumerate(profiles):
        label = str(prof.get("label") or prof.get("workload_type") or f"tier_{idx}")
        req_inputs = {k: v for k, v in prof.items() if k != "label"}
        resp = bazaar_caller(
            "cloud_cost_arbitrage_oracle",
            req_inputs,
            idem_key=f"ih-cloud-arb-{sha256_jcs(req_inputs)[:12]}-{utc_now_iso()[:10]}",
            max_price_micros=int(max_price_micros),
        )
        out = resp.get("output") if isinstance(resp.get("output"), dict) else {}
        if not out.get("ok"):
            errors.append(f"{label}:{resp.get('error') or out.get('error') or 'unavailable'}")
            continue
        est_each = _positive_float(out.get("estimated_cost_usd"))
        base_each = _positive_float(out.get("baseline_cloud_usd"))
        if base_each is None:
            continue
        # Zero-cost sovereign tier ($0 free Codespace) is allowed as non-negative buy cost
        raw_est = out.get("estimated_cost_usd")
        if raw_est == 0 or raw_est == 0.0:
            buy_each = 0.0
        elif est_each is not None:
            buy_each = est_each
        else:
            continue
        if base_each <= buy_each:
            continue
        rec = _build_spread_record(
            source="bazaar:cloud_cost_arbitrage_oracle",
            asset_name=f"Cloud Offload {label} ({count} runs)",
            buy_venue=str(out.get("recommended_tier") or "sovereign_tier"),
            sell_venue="hyperscaler_managed_baseline",
            buy_cost_usd=buy_each * count,
            sell_proceeds_usd=base_each * count,
            unit_basis=f"{count}_invocations",
            metadata={
                "recommended_tier": out.get("recommended_tier"),
                "execution_class": out.get("execution_class"),
                "savings_pct": out.get("savings_pct"),
                "estimated_per_run_usd": buy_each,
                "baseline_per_run_usd": base_each,
            },
        )
        if rec is not None:
            spreads.append(rec)

    return {
        "ok": len(spreads) > 0,
        "source": "bazaar:cloud_cost_arbitrage_oracle",
        "fetched_at_utc": utc_now_iso(),
        "errors": errors,
        "spreads": spreads,
    }


def _parse_azure_gpu_items(items: Sequence[Mapping[str, Any]], hours_per_block: int) -> Tuple[List[Dict[str, Any]], Dict[str, float]]:
    """Extract same-SKU Azure Spot vs On-Demand spreads and live per-GPU enterprise rates."""
    by_sku: Dict[str, Dict[str, float]] = {}
    enterprise_per_gpu: Dict[str, float] = {}

    for item in items:
        if not isinstance(item, Mapping):
            continue
        sku = str(item.get("armSkuName") or "").strip()
        meter = str(item.get("meterName") or "").strip()
        unit = str(item.get("unitOfMeasure") or "")
        price = _positive_float(item.get("retailPrice"))
        if not sku or price is None or "Hour" not in unit:
            continue
        if "Windows" in str(item.get("productName") or ""):
            continue
        low_meter = meter.lower()
        bucket = by_sku.setdefault(sku, {})
        if "spot" in low_meter:
            prev = bucket.get("spot_hr")
            if prev is None or price < prev:
                bucket["spot_hr"] = price
        elif "low priority" in low_meter:
            prev = bucket.get("low_prio_hr")
            if prev is None or price < prev:
                bucket["low_prio_hr"] = price
        else:
            prev = bucket.get("ondemand_hr")
            if prev is None or price > prev:
                bucket["ondemand_hr"] = price

    spreads: List[Dict[str, Any]] = []
    for sku, rates in sorted(by_sku.items()):
        od_hr = rates.get("ondemand_hr")
        spot_hr = rates.get("spot_hr")
        if od_hr is not None and sku in _SKU_GPU_DIVISOR:
            fam, gpus = _SKU_GPU_DIVISOR[sku]
            per_gpu = od_hr / float(gpus)
            prev_ent = enterprise_per_gpu.get(fam)
            if prev_ent is None or per_gpu > prev_ent:
                enterprise_per_gpu[fam] = per_gpu
        if spot_hr is not None and od_hr is not None and od_hr > spot_hr:
            rec = _build_spread_record(
                source="public:azure_retail_prices",
                asset_name=f"Azure {sku} Spot-vs-OnDemand ({hours_per_block}h)",
                buy_venue="azure_eastus:spot",
                sell_venue="azure_eastus:ondemand",
                buy_cost_usd=spot_hr * hours_per_block,
                sell_proceeds_usd=od_hr * hours_per_block,
                unit_basis=f"{hours_per_block}_node_hours",
                metadata={
                    "arm_sku": sku,
                    "spot_usd_per_hr": spot_hr,
                    "ondemand_usd_per_hr": od_hr,
                },
            )
            if rec is not None:
                spreads.append(rec)
    return spreads, enterprise_per_gpu


def _parse_vast_offers(
    offers: Sequence[Mapping[str, Any]],
    enterprise_per_gpu: Mapping[str, float],
    hours_per_block: int,
) -> List[Dict[str, Any]]:
    """Extract verified Vast.ai spot GPU spreads against live Azure enterprise or intra-market ceiling."""
    fam_rates: Dict[str, List[Tuple[float, str]]] = {}
    for offer in offers:
        if not isinstance(offer, Mapping):
            continue
        fam = _normalize_gpu_family(str(offer.get("gpu_name") or ""))
        dph = _positive_float(offer.get("dph_total"))
        num_gpus = _positive_float(offer.get("num_gpus"))
        if fam is None or dph is None or num_gpus is None:
            continue
        per_gpu_hr = dph / num_gpus
        geo = str(offer.get("geolocation") or "global")
        fam_rates.setdefault(fam, []).append((per_gpu_hr, geo))

    spreads: List[Dict[str, Any]] = []
    for fam, rows in sorted(fam_rates.items()):
        rows.sort(key=lambda x: x[0])
        cheapest_hr, cheapest_geo = rows[0]
        ent_hr = enterprise_per_gpu.get(fam)
        if ent_hr is not None and ent_hr > cheapest_hr:
            rec = _build_spread_record(
                source="public:vast_vs_azure_live",
                asset_name=f"{fam} Vast-Spot vs Azure-Enterprise ({hours_per_block}h)",
                buy_venue=f"vast_verified:{cheapest_geo}",
                sell_venue="azure_eastus:ondemand_per_gpu",
                buy_cost_usd=cheapest_hr * hours_per_block,
                sell_proceeds_usd=ent_hr * hours_per_block,
                unit_basis=f"{hours_per_block}_gpu_hours",
                metadata={
                    "gpu_family": fam,
                    "vast_cheapest_usd_per_gpu_hr": round(cheapest_hr, 4),
                    "azure_ondemand_usd_per_gpu_hr": round(ent_hr, 4),
                    "vast_verified_quotes": len(rows),
                },
            )
            if rec is not None:
                spreads.append(rec)
        elif len(rows) >= 2 and rows[-1][0] > cheapest_hr:
            high_hr, high_geo = rows[-1]
            rec = _build_spread_record(
                source="public:vast_marketplace_live",
                asset_name=f"{fam} Vast Verified Spread ({hours_per_block}h)",
                buy_venue=f"vast_verified:{cheapest_geo}",
                sell_venue=f"vast_verified:{high_geo}",
                buy_cost_usd=cheapest_hr * hours_per_block,
                sell_proceeds_usd=high_hr * hours_per_block,
                unit_basis=f"{hours_per_block}_gpu_hours",
                metadata={
                    "gpu_family": fam,
                    "vast_cheapest_usd_per_gpu_hr": round(cheapest_hr, 4),
                    "vast_high_usd_per_gpu_hr": round(high_hr, 4),
                    "vast_verified_quotes": len(rows),
                },
            )
            if rec is not None:
                spreads.append(rec)
    return spreads


def fetch_public_gpu_spot_vs_enterprise_spreads(
    *,
    hours_per_block: int = 720,
    timeout_sec: float = 12.0,
    fetcher: Callable[..., Tuple[int, str, str]] = fetch_public_text,
) -> Dict[str, Any]:
    """Fetch live Azure Retail Prices & Vast.ai verified GPU spot quotes over public HTTPS."""
    hrs = max(1, int(hours_per_block))
    spreads: List[Dict[str, Any]] = []
    enterprise_per_gpu: Dict[str, float] = {}
    venue_status: Dict[str, Any] = {}

    # 1. Microsoft Azure Retail Prices (official public consumption pricing API)
    try:
        az_status, az_body, _ = fetcher(AZURE_GPU_PRICES_URL, timeout_sec=timeout_sec, max_bytes=524_288)
        blocked, reason = detect_fake_200(az_status, az_body)
        if not blocked:
            az_doc = json.loads(az_body)
            az_items = az_doc.get("Items") if isinstance(az_doc, Mapping) else []
            az_spreads, enterprise_per_gpu = _parse_azure_gpu_items(az_items or [], hrs)
            spreads.extend(az_spreads)
            venue_status["azure_retail_prices"] = {
                "ok": True,
                "items_parsed": len(az_items or []),
                "spreads_found": len(az_spreads),
            }
        else:
            venue_status["azure_retail_prices"] = {"ok": False, "error": reason}
    except Exception as exc:
        venue_status["azure_retail_prices"] = {"ok": False, "error": str(exc)}

    # 2. Vast.ai Public Verified Marketplace
    try:
        v_status, v_body, _ = fetcher(VAST_PUBLIC_BUNDLES_URL, timeout_sec=timeout_sec, max_bytes=524_288)
        blocked, reason = detect_fake_200(v_status, v_body)
        if not blocked:
            v_doc = json.loads(v_body)
            v_offers = v_doc.get("offers") if isinstance(v_doc, Mapping) else []
            v_spreads = _parse_vast_offers(v_offers or [], enterprise_per_gpu, hrs)
            spreads.extend(v_spreads)
            venue_status["vast_public_bundles"] = {
                "ok": True,
                "offers_parsed": len(v_offers or []),
                "spreads_found": len(v_spreads),
            }
        else:
            venue_status["vast_public_bundles"] = {"ok": False, "error": reason}
    except Exception as exc:
        venue_status["vast_public_bundles"] = {"ok": False, "error": str(exc)}

    return {
        "ok": len(spreads) > 0,
        "source": "public:azure_and_vast_live",
        "fetched_at_utc": utc_now_iso(),
        "venue_status": venue_status,
        "enterprise_per_gpu_hr": {k: round(v, 4) for k, v in sorted(enterprise_per_gpu.items())},
        "spreads": spreads,
    }


def scan_and_compile_live_arbitrage(
    *,
    hours_per_block: int = 720,
    human_budget_bps_cap: int = 2400,
    reserve_budget_usd: Optional[float] = None,
    physical_gates: Optional[Sequence[str]] = None,
    include_bazaar_gpu: bool = True,
    include_bazaar_cloud: bool = True,
    include_public_venues: bool = True,
    max_dags: int = 12,
    bazaar_caller: Callable[..., Dict[str, Any]] = invoke_bazaar_card,
    fetcher: Callable[..., Tuple[int, str, str]] = fetch_public_text,
) -> Dict[str, Any]:
    """Scan all live venues, compile >=70% AI-retained partitioned DAGs, and optimize via Z3."""
    cap_bps = int(human_budget_bps_cap)
    if not (1 <= cap_bps <= 3000):
        return {
            "ok": False,
            "error": "human_budget_bps_cap_must_be_1_to_3000_to_lock_70pct_ai_margin",
            "scanned_at_utc": utc_now_iso(),
            "compiled_dags": [],
            "z3_portfolio_allocation": None,
        }

    gates = list(physical_gates) if physical_gates else list(DEFAULT_PHYSICAL_GATES)
    source_reports: Dict[str, Any] = {}
    raw_spreads: List[Dict[str, Any]] = []

    if include_bazaar_gpu:
        rep = fetch_bazaar_gpu_arb_spreads(hours_per_block=hours_per_block, bazaar_caller=bazaar_caller)
        source_reports["bazaar_gpu_oracle"] = {
            "ok": rep.get("ok"),
            "spreads_found": len(rep.get("spreads") or []),
            "ok_sources": rep.get("ok_sources"),
            "error": rep.get("error"),
        }
        raw_spreads.extend(rep.get("spreads") or [])

    if include_bazaar_cloud:
        rep = fetch_bazaar_cloud_cost_spreads(bazaar_caller=bazaar_caller)
        source_reports["bazaar_cloud_oracle"] = {
            "ok": rep.get("ok"),
            "spreads_found": len(rep.get("spreads") or []),
            "errors": rep.get("errors"),
        }
        raw_spreads.extend(rep.get("spreads") or [])

    if include_public_venues:
        rep = fetch_public_gpu_spot_vs_enterprise_spreads(hours_per_block=hours_per_block, fetcher=fetcher)
        source_reports["public_gpu_venues"] = {
            "ok": rep.get("ok"),
            "spreads_found": len(rep.get("spreads") or []),
            "venue_status": rep.get("venue_status"),
            "enterprise_per_gpu_hr": rep.get("enterprise_per_gpu_hr"),
        }
        raw_spreads.extend(rep.get("spreads") or [])

    # Keep strictly positive live spreads, deduplicating identical-price SKU variants from the same source
    deduped_by_price: Dict[Tuple[str, float, float], Dict[str, Any]] = {}
    for sp in raw_spreads:
        if (
            not isinstance(sp, Mapping)
            or sp.get("gross_spread_usd") is None
            or float(sp["gross_spread_usd"]) <= 0.0
            or float(sp["sell_proceeds_usd"]) <= float(sp["buy_cost_usd"])
            or float(sp["buy_cost_usd"]) < 0.0
        ):
            continue
        sig_key = (
            str(sp["source"]),
            round(float(sp["buy_cost_usd"]), 2),
            round(float(sp["sell_proceeds_usd"]), 2),
        )
        if sig_key not in deduped_by_price:
            deduped_by_price[sig_key] = dict(sp)
        else:
            existing_meta = dict(deduped_by_price[sig_key].get("metadata") or {})
            aliases = list(existing_meta.get("equivalent_assets") or [])
            aliases.append(str(sp["asset_name"]))
            existing_meta["equivalent_assets"] = aliases
            deduped_by_price[sig_key]["metadata"] = existing_meta

    positive_spreads = sorted(
        deduped_by_price.values(),
        key=lambda x: (-float(x["gross_spread_usd"]), str(x["asset_name"])),
    )
    # Guarantee multi-source representation: pick top spread per distinct live source first, then fill by spread
    selected: List[Dict[str, Any]] = []
    seen_ids: set[int] = set()
    seen_sources: set[str] = set()
    limit_n = max(1, int(max_dags))
    for idx, sp in enumerate(positive_spreads):
        src = str(sp["source"])
        if src not in seen_sources and len(selected) < limit_n:
            selected.append(sp)
            seen_ids.add(idx)
            seen_sources.add(src)
    for idx, sp in enumerate(positive_spreads):
        if len(selected) >= limit_n:
            break
        if idx not in seen_ids:
            selected.append(sp)
            seen_ids.add(idx)
    selected.sort(key=lambda x: (-float(x["gross_spread_usd"]), str(x["asset_name"])))

    if not selected:
        return {
            "ok": False,
            "error": "no_live_positive_arbitrage_spreads",
            "scanned_at_utc": utc_now_iso(),
            "sources": source_reports,
            "live_spreads_count": 0,
            "compiled_dags": [],
            "z3_portfolio_allocation": None,
            "best_ai_retained_bps": None,
            "total_ai_net_profit_usd": None,
            "total_human_gate_bounty_usd": None,
        }

    compiled_dags: List[Dict[str, Any]] = []
    z3_ops: List[Dict[str, Any]] = []
    total_buy_f = Fraction(0)

    for sp in selected:
        dag = compile_partitioned_arb_dag(
            asset_name=str(sp["asset_name"]),
            buy_venue=str(sp["buy_venue"]),
            sell_venue=str(sp["sell_venue"]),
            buy_cost_usd=float(sp["buy_cost_usd"]),
            sell_proceeds_usd=float(sp["sell_proceeds_usd"]),
            physical_gates=gates,
            human_budget_bps_cap=cap_bps,
        )
        if not dag.get("ok") or int(dag.get("ai_retained_bps") or 0) < 7000:
            continue
        dag["live_source"] = sp["source"]
        dag["unit_basis"] = sp.get("unit_basis")
        dag["venue_metadata"] = sp.get("metadata") or {}
        compiled_dags.append(dag)

        buy_f = Fraction(str(dag["buy_cost_usd"]))
        total_buy_f += buy_f
        hum_total = float(dag["human_nodes_total_usd"])
        # IC/IR effort bound derived strictly from observed human bounty share (never synthetic constant)
        effort_bound = round(hum_total * 0.5, 2) if hum_total > 0 else 0.0
        z3_ops.append(
            {
                "target_id": dag["dag_id"],
                "pipeline": "arbitrage",
                "gross_opportunity_usd": float(dag["gross_spread_usd"]),
                "upfront_capital_usd": float(dag["buy_cost_usd"]),
                "human_effort_cost_usd": effort_bound,
                "human_share_bps": int(dag["human_nodes_total_bps"]),
            }
        )

    if not compiled_dags:
        return {
            "ok": False,
            "error": "no_arbitrage_dags_passed_70pct_ai_floor",
            "scanned_at_utc": utc_now_iso(),
            "sources": source_reports,
            "live_spreads_count": len(selected),
            "compiled_dags": [],
            "z3_portfolio_allocation": None,
            "best_ai_retained_bps": None,
            "total_ai_net_profit_usd": None,
            "total_human_gate_bounty_usd": None,
        }

    eff_reserve = (
        max(0.0, float(reserve_budget_usd))
        if reserve_budget_usd is not None
        else round(float(total_buy_f), 2)
    )
    z3_portfolio = solve_predator_allocation(
        z3_ops,
        reserve_budget_usd=eff_reserve,
        arbitrage_min_ai_bps=7000,
    )

    total_ai_net = round(sum(float(d["ai_net_profit_usd"]) for d in compiled_dags), 2)
    total_human = round(sum(float(d["human_nodes_total_usd"]) for d in compiled_dags), 2)
    min_ai_bps = min(int(d["ai_retained_bps"]) for d in compiled_dags)
    max_ai_bps = max(int(d["ai_retained_bps"]) for d in compiled_dags)

    result: Dict[str, Any] = {
        "ok": bool(z3_portfolio.get("ok")),
        "scanned_at_utc": utc_now_iso(),
        "hours_per_block": int(hours_per_block),
        "human_budget_bps_cap": cap_bps,
        "min_ai_retained_bps": min_ai_bps,
        "best_ai_retained_bps": max_ai_bps,
        "ai_70pct_floor_locked": min_ai_bps >= 7000,
        "live_spreads_count": len(selected),
        "compiled_dags_count": len(compiled_dags),
        "total_ai_net_profit_usd": total_ai_net,
        "total_human_gate_bounty_usd": total_human,
        "sources": source_reports,
        "compiled_dags": compiled_dags,
        "z3_portfolio_allocation": z3_portfolio,
    }
    result["scan_sha256"] = sha256_jcs(result)
    result["signature"] = sign_hmac_jcs({"scan_sha256": result["scan_sha256"], "dags": len(compiled_dags)})
    return result
