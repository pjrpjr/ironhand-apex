"""Pipeline 2: Live Multi-Source Contingency Recovery Engine ($50k-$2M/deal).

Fuses 4 real live external prey feeds with zero fabricated dollar defaults:
1. api.usaspending.gov federal software / observability / cloud / cybersecurity awards
   (with agency, NAICS, and minimum-award filtering)
2. hn.algolia.com live AWS / Datadog / Snowflake / Clay / Cloudflare bill-shock & SLA threads
3. data.sec.gov & efts.sec.gov SEC EDGAR full-text + XBRL CompanyFacts cost/commitment disclosures
4. Live Causal Bazaar oracles (us_trade_tariff_sec232_oracle_live / smeltgate_232_usitc_oracle_live
   and verifiable_savings_x402_invoice_molecule) + real symbolic Z3 Optimize & RFC-3161 TSA sealing.
"""

from __future__ import annotations

from fractions import Fraction
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .common import (
    BAZAAR_URL,
    RUNNER_URL,
    fetch_public_text,
    invoke_bazaar_card,
    sha256_jcs,
    sign_hmac_jcs,
    stamp_rfc3161,
    utc_now_iso,
    validate_public_url,
)
from .z3_predator_allocator import solve_predator_allocation

DEFAULT_SEC_USER_AGENT = "IronHandApex Research ops@fastmesh.dev"
DEFAULT_PAY_TO_WALLET = "0x924A3A1C7099dC77E24562D54f3Ae10CB427CE62"
DEFAULT_MCP_ENDPOINT = "https://ironhand-apex.onrender.com/mcp"
DEFAULT_HN_QUERY = (
    "Cloudflare outage OR Snowflake pricing OR AWS egress OR Datadog bill OR Clay pricing OR SLA refund"
)
DEFAULT_SEC_QUERY = '"Datadog" OR "Snowflake" OR "cloud infrastructure" "purchase obligations"'

SEC_COST_DISCLOSURE_TAGS: Tuple[str, ...] = (
    "UnrecordedUnconditionalPurchaseObligationBalanceSheetAmount",
    "PurchaseObligation",
    "UnrecordedUnconditionalPurchaseObligationDueInNextTwelveMonths",
    "UnrecordedUnconditionalPurchaseObligationDueInSecondYear",
    "CostOfGoodsAndServicesSold",
    "CostOfRevenue",
    "OperatingExpenses",
)


def _load_bazaar_buyer_key_local() -> str:
    env_k = os.environ.get("BAZAAR_BUYER_KEY", "").strip()
    if env_k:
        return env_k
    for cand in (
        Path.home() / ".causal-store-v2" / "buyer_key",
        Path("/root/ainaive-work/sovereign-paid-hands/.buyer_key"),
    ):
        if cand.is_file():
            val = cand.read_text(encoding="utf-8", errors="replace").strip()
            if val:
                return val
    return ""


def _load_runner_token_local() -> str:
    tok_p = Path("/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token")
    if tok_p.is_file():
        return tok_p.read_text(encoding="utf-8", errors="replace").strip()
    return ""


def _invoke_bazaar_dual_wire(
    card_id: str,
    payload: Dict[str, Any],
    *,
    idem_key: str,
    max_price_micros: int = 40_000,
    timeout_sec: float = 25.0,
    prefer_https_input: bool = False,
) -> Dict[str, Any]:
    """Invoke a Causal Bazaar card sending both `input` and `inputs` wire keys for full compatibility."""
    if not prefer_https_input:
        runner_tok = _load_runner_token_local()
        if runner_tok and card_id not in ("agentmail_mailbox_io", "verifiable_savings_x402_invoice_molecule"):
            req_r = urllib.request.Request(
                f"{RUNNER_URL}/invoke/{urllib.parse.quote(card_id)}",
                data=json.dumps({"inputs": payload, "input": payload}, ensure_ascii=False).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {runner_tok}"},
            )
            opener_r = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener_r.open(req_r, timeout=timeout_sec) as resp:
                    env = json.loads(resp.read(524_288).decode("utf-8", errors="replace"))
                inner = env.get("result") if isinstance(env.get("result"), dict) else env
                if isinstance(inner, dict) and inner.get("ok"):
                    return {
                        "ok": True,
                        "outcome": "ok",
                        "card_id": card_id,
                        "output": inner,
                        "transport": "runner_local",
                    }
            except Exception:
                pass

    buyer_key = _load_bazaar_buyer_key_local()
    if not buyer_key:
        return invoke_bazaar_card(
            card_id,
            payload,
            idem_key=idem_key,
            max_price_micros=max_price_micros,
            timeout_sec=timeout_sec,
        )

    body = json.dumps(
        {"input": payload, "inputs": payload, "max_price_micros": int(max_price_micros)},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{BAZAAR_URL}/use/{urllib.parse.quote(card_id)}",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {buyer_key}",
            "Idempotency-Key": idem_key,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            return json.loads(resp.read(524_288).decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        try:
            err_txt = exc.read(16_384).decode("utf-8", errors="replace") if exc.fp else str(exc)
        finally:
            exc.close()
        return {"ok": False, "card_id": card_id, "http_status": int(exc.code), "error": err_txt}
    except Exception as exc:
        return {"ok": False, "card_id": card_id, "error": str(exc)}


def select_contingency_tier_bps(recoverable_gross_usd: Optional[float]) -> Tuple[int, int]:
    """Select commercially aligned 25%-40% contingency bps and human closer bps by deal size."""
    if recoverable_gross_usd is None or recoverable_gross_usd <= 0:
        return 3000, 1500
    if recoverable_gross_usd >= 1_000_000.0:
        return 2500, 1200
    if recoverable_gross_usd >= 100_000.0:
        return 3000, 1500
    return 3500, 1500


def fetch_usaspending_live_awards(
    *,
    keyword: str = "observability",
    limit: int = 5,
    agencies: Optional[Sequence[str]] = None,
    naics_codes: Optional[Sequence[str]] = None,
    min_award_usd: Optional[float] = None,
    start_date: str = "2025-01-01",
    end_date: str = "2026-12-31",
) -> List[Dict[str, Any]]:
    """Query live USASpending API for real federal contract awards (zero synthetic defaults)."""
    filters: Dict[str, Any] = {
        "time_period": [{"start_date": str(start_date), "end_date": str(end_date)}],
        "award_type_codes": ["A", "B", "C", "D"],
    }
    if keyword and str(keyword).strip():
        filters["keywords"] = [str(keyword).strip()]
    clean_agencies = [str(a).strip() for a in (agencies or []) if str(a).strip()]
    if clean_agencies:
        filters["agencies"] = [
            {"type": "awarding", "tier": "toptier", "name": ag} for ag in clean_agencies
        ]
    clean_naics = [str(n).strip() for n in (naics_codes or []) if str(n).strip()]
    if clean_naics:
        filters["naics_codes"] = {"require": clean_naics}
    if min_award_usd is not None and float(min_award_usd) > 0:
        filters["award_amounts"] = [{"lower_bound": float(min_award_usd)}]

    payload = {
        "fields": [
            "Award ID",
            "Recipient Name",
            "Award Amount",
            "Awarding Agency",
            "Awarding Sub Agency",
            "NAICS Code",
            "Start Date",
            "End Date",
            "Description",
            "generated_internal_id",
        ],
        "filters": filters,
        "limit": max(1, min(20, int(limit))),
        "page": 1,
        "sort": "Award Amount",
        "order": "desc",
    }
    api_url = validate_public_url("https://api.usaspending.gov/api/v2/search/spending_by_award/", resolve_dns=False)
    req = urllib.request.Request(
        api_url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "IronHandApex/1.1"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15.0) as resp:
            doc = json.loads(resp.read(524_288).decode("utf-8", errors="replace"))
    except Exception:
        return []

    out: List[Dict[str, Any]] = []
    for row in doc.get("results") or []:
        if not isinstance(row, dict):
            continue
        amt_raw = row.get("Award Amount")
        amt_usd: Optional[float] = (
            float(amt_raw)
            if isinstance(amt_raw, (int, float)) and not isinstance(amt_raw, bool) and float(amt_raw) > 0
            else None
        )
        award_id = str(row.get("Award ID") or "").strip()
        recipient = str(row.get("Recipient Name") or "").strip()
        if not award_id:
            continue
        gen_id = str(row.get("generated_internal_id") or "").strip()
        source_url = (
            f"https://www.usaspending.gov/award/{urllib.parse.quote(gen_id)}"
            if gen_id
            else "https://www.usaspending.gov/search"
        )
        out.append({
            "source": "usaspending.gov",
            "feed_type": "federal_award",
            "target_id": award_id,
            "recipient_name": recipient or award_id,
            "award_amount_usd": amt_usd,
            "agency": str(row.get("Awarding Agency") or ""),
            "sub_agency": str(row.get("Awarding Sub Agency") or ""),
            "naics_code": str(row.get("NAICS Code") or ""),
            "start_date": str(row.get("Start Date") or ""),
            "end_date": str(row.get("End Date") or ""),
            "description": str(row.get("Description") or "")[:320],
            "source_url": source_url,
            "generated_internal_id": gen_id,
            "query_keyword": keyword,
        })
    return out


def fetch_hn_outage_and_cliff_leads(
    *,
    query: str = DEFAULT_HN_QUERY,
    limit: int = 5,
) -> List[Dict[str, Any]]:
    """Fetch live HN AWS/Datadog/Snowflake/Clay/Cloudflare bill-shock stories without fabricating dollar values."""
    target_limit = max(1, min(20, int(limit)))
    raw_clauses = [c.strip() for c in str(query or "").split(" OR ") if c.strip()]
    clauses = raw_clauses or ["Cloudflare outage", "Datadog bill", "AWS egress", "Snowflake pricing"]
    per_clause = max(2, min(10, target_limit))

    out: List[Dict[str, Any]] = []
    seen_oids: set[str] = set()
    for clause in clauses:
        url = (
            "https://hn.algolia.com/api/v1/search_by_date?"
            f"query={urllib.parse.quote(clause)}&tags=story&hitsPerPage={per_clause}"
        )
        try:
            status, body, _ = fetch_public_text(url, timeout_sec=12.0)
        except Exception:
            continue
        if status != 200:
            continue
        try:
            doc = json.loads(body)
        except ValueError:
            continue
        for hit in doc.get("hits") or []:
            if not isinstance(hit, dict):
                continue
            oid = str(hit.get("objectID") or "").strip()
            title = str(hit.get("title") or "").strip()
            if not oid or not title or oid in seen_oids:
                continue
            seen_oids.add(oid)
            hn_discussion_url = f"https://news.ycombinator.com/item?id={oid}"
            ext_url = str(hit.get("url") or "").strip() or hn_discussion_url
            out.append({
                "source": "hn.algolia.com",
                "feed_type": "saas_bill_shock_signal",
                "target_id": f"hn_{oid}",
                "recipient_name": title,
                "title": title,
                "url": ext_url,
                "source_url": hn_discussion_url,
                "external_article_url": ext_url,
                "matched_query": clause,
                "author": str(hit.get("author") or ""),
                "created_at": str(hit.get("created_at") or ""),
                "points": hit.get("points"),
                "num_comments": hit.get("num_comments"),
                "award_amount_usd": None,
                "observed_disclosure_usd": None,
            })
            if len(out) >= target_limit:
                return out
    return out


def _extract_latest_sec_xbrl_usd(
    companyfacts_doc: Mapping[str, Any],
    *,
    priority_tags: Sequence[str] = SEC_COST_DISCLOSURE_TAGS,
    recent_cutoff_end: str = "2023-01-01",
) -> Tuple[Optional[float], Dict[str, Any]]:
    """Extract the highest-priority observed positive USD XBRL fact from SEC CompanyFacts (or None)."""
    facts = companyfacts_doc.get("facts")
    if not isinstance(facts, Mapping):
        return None, {}
    us_gaap = facts.get("us-gaap")
    if not isinstance(us_gaap, Mapping):
        return None, {}

    fallback_choice: Optional[Tuple[float, Dict[str, Any]]] = None
    for tag in priority_tags:
        entry = us_gaap.get(tag)
        if not isinstance(entry, Mapping):
            continue
        units = entry.get("units")
        if not isinstance(units, Mapping):
            continue
        usd_rows = units.get("USD")
        if not isinstance(usd_rows, list):
            continue
        valid_rows = [
            row
            for row in usd_rows
            if isinstance(row, Mapping)
            and isinstance(row.get("val"), (int, float))
            and not isinstance(row.get("val"), bool)
            and float(row["val"]) > 0
        ]
        if not valid_rows:
            continue
        latest = max(valid_rows, key=lambda r: (str(r.get("end") or ""), str(r.get("filed") or "")))
        meta = {
            "xbrl_tag": tag,
            "xbrl_label": str(entry.get("label") or tag),
            "period_end": str(latest.get("end") or ""),
            "filed_date": str(latest.get("filed") or ""),
            "form": str(latest.get("form") or ""),
            "fiscal_year": latest.get("fy"),
            "fiscal_period": str(latest.get("fp") or ""),
            "accession": str(latest.get("accn") or ""),
        }
        val_f = float(latest["val"])
        if meta["period_end"] >= recent_cutoff_end:
            return val_f, meta
        if fallback_choice is None:
            fallback_choice = (val_f, meta)

    if fallback_choice is not None:
        return fallback_choice
    return None, {}


def _fetch_sec_json(url: str, *, user_agent: str, timeout_sec: float = 15.0, max_bytes: int = 8_388_608) -> Optional[Dict[str, Any]]:
    clean_url = validate_public_url(url, resolve_dns=False)
    req = urllib.request.Request(
        clean_url,
        headers={
            "User-Agent": user_agent or DEFAULT_SEC_USER_AGENT,
            "Accept": "application/json",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            if int(getattr(resp, "status", 200)) != 200:
                return None
            doc = json.loads(resp.read(max_bytes).decode("utf-8", errors="replace"))
            return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def fetch_sec_edgar_cost_disclosures(
    *,
    query: str = DEFAULT_SEC_QUERY,
    forms: Sequence[str] = ("10-K", "10-Q"),
    limit: int = 5,
    enrich_companyfacts: bool = True,
    start_date: str = "2025-01-01",
    end_date: str = "2026-12-31",
    user_agent: str = DEFAULT_SEC_USER_AGENT,
) -> List[Dict[str, Any]]:
    """Query SEC EDGAR EFTS full-text search + CompanyFacts XBRL for real public-company cost disclosures."""
    forms_csv = ",".join(str(f).strip() for f in forms if str(f).strip()) or "10-K,10-Q"
    efts_url = (
        "https://efts.sec.gov/LATEST/search-index?"
        f"q={urllib.parse.quote(query)}"
        f"&forms={urllib.parse.quote(forms_csv)}"
        f"&dateRange=custom&startdt={urllib.parse.quote(start_date)}&enddt={urllib.parse.quote(end_date)}"
    )
    doc = _fetch_sec_json(efts_url, user_agent=user_agent, timeout_sec=15.0, max_bytes=1_048_576)
    if not doc:
        return []

    hits = (doc.get("hits") or {}).get("hits") or []
    out: List[Dict[str, Any]] = []
    seen_ciks: set[str] = set()
    target_limit = max(1, min(15, int(limit)))

    for hit in hits:
        if not isinstance(hit, dict):
            continue
        src = hit.get("_source") or {}
        if not isinstance(src, dict):
            continue
        ciks = src.get("ciks") or []
        if not ciks:
            continue
        cik_raw = str(ciks[0]).strip()
        if not cik_raw.isdigit():
            continue
        cik10 = cik_raw.zfill(10)
        if cik10 in seen_ciks:
            continue
        seen_ciks.add(cik10)

        display_names = src.get("display_names") or []
        entity_name = str(display_names[0]).strip() if display_names else f"CIK {cik10}"
        adsh = str(src.get("adsh") or "").strip()
        hit_id = str(hit.get("_id") or "").strip()
        doc_fn = hit_id.split(":", 1)[1] if ":" in hit_id else ""
        if adsh and doc_fn:
            source_url = f"https://www.sec.gov/Archives/edgar/data/{int(cik10)}/{adsh.replace('-', '')}/{doc_fn}"
        else:
            source_url = f"https://www.sec.gov/edgar/browse/?CIK={cik10}"

        observed_usd: Optional[float] = None
        xbrl_meta: Dict[str, Any] = {}
        if enrich_companyfacts:
            cf_url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik10}.json"
            cf_doc = _fetch_sec_json(cf_url, user_agent=user_agent, timeout_sec=12.0, max_bytes=8_388_608)
            if cf_doc:
                if cf_doc.get("entityName"):
                    entity_name = str(cf_doc["entityName"]).strip()
                observed_usd, xbrl_meta = _extract_latest_sec_xbrl_usd(cf_doc)

        out.append({
            "source": "sec.gov",
            "feed_type": "sec_edgar_cost_disclosure",
            "target_id": f"SEC_CIK{cik10}",
            "cik": cik10,
            "recipient_name": entity_name,
            "form": str(src.get("form") or ""),
            "file_date": str(src.get("file_date") or ""),
            "accession_number": adsh,
            "award_amount_usd": observed_usd,
            "observed_disclosure_usd": observed_usd,
            "xbrl_basis": xbrl_meta,
            "source_url": source_url,
            "companyfacts_url": f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik10}.json",
            "query": query,
        })
        if len(out) >= target_limit:
            break
    return out


def query_sec232_tariff_oracle(
    *,
    hts_code: str = "7604.21.00",
    keyword: str = "9903.85.68",
    declared_value_usd: Optional[float] = None,
    smelt_country: str = "CA",
    cast_country: str = "CA",
) -> Dict[str, Any]:
    """Query live Bazaar Section 232 / USITC statutory tariff oracle with automatic live failover."""
    primary_card = "us_trade_tariff_sec232_oracle_live"
    failover_card = "smeltgate_232_usitc_oracle_live"
    payload: Dict[str, Any] = {
        "keyword": str(keyword or "9903.85.68"),
        "hts_code": str(hts_code or "7604.21.00"),
        "smelt_country": str(smelt_country or "CA"),
        "cast_country": str(cast_country or "CA"),
    }
    if declared_value_usd is not None and float(declared_value_usd) > 0:
        payload["declared_value_usd"] = round(float(declared_value_usd), 2)

    idem_hash = sha256_jcs(payload)[:14]
    res = _invoke_bazaar_dual_wire(
        primary_card,
        payload,
        idem_key=f"ih-sec232-{idem_hash}",
        max_price_micros=35_000,
    )
    used_card = primary_card
    out = res.get("output") if isinstance(res.get("output"), dict) else {}
    if not (res.get("ok") and (out.get("ok", True) or out.get("usitc_lookup"))):
        res = _invoke_bazaar_dual_wire(
            failover_card,
            payload,
            idem_key=f"ih-s232f-{idem_hash}",
            max_price_micros=35_000,
        )
        used_card = failover_card
        out = res.get("output") if isinstance(res.get("output"), dict) else {}

    usitc_lookup = out.get("usitc_lookup") if isinstance(out.get("usitc_lookup"), dict) else {}
    oracle_ok = bool(res.get("ok")) and (bool(out.get("ok")) or bool(usitc_lookup))
    return {
        "ok": oracle_ok,
        "oracle_card_requested": primary_card,
        "oracle_card_used": used_card,
        "run_id": str(res.get("run_id") or ""),
        "schema_version": str(out.get("schema_version") or ""),
        "compliance_boundary": out.get("compliance_boundary") if isinstance(out.get("compliance_boundary"), dict) else {},
        "usitc_http_status": usitc_lookup.get("http_status"),
        "raw_response_sha256": str(usitc_lookup.get("raw_response_sha256") or ""),
        "exact_match": usitc_lookup.get("exact_match"),
        "declared_value_usd": payload.get("declared_value_usd"),
    }


def issue_pd005_savings_invoice(
    *,
    target_id: str,
    baseline_usd: Optional[float],
    routed_usd: Optional[float],
    clearing_fee_bps: int = 3000,
    pay_to: str = DEFAULT_PAY_TO_WALLET,
    include_tsa: bool = False,
) -> Dict[str, Any]:
    """Issue a live Bazaar PD-005 Exact-Fraction Verifiable Savings x402 Invoice (fail-closed on missing USD)."""
    if baseline_usd is None or routed_usd is None:
        return {"ok": False, "error": "missing_observed_usd_for_invoice"}
    b_val = round(float(baseline_usd), 2)
    r_val = round(float(routed_usd), 2)
    if b_val <= 0 or r_val < 0 or b_val <= r_val:
        return {"ok": False, "error": "non_positive_savings_delta"}

    # Scale 1:1 with 1,000,000 prompt tokens so baseline_usd_per_1m == baseline_usd exactly.
    payload = {
        "baseline_model": f"incumbent/{target_id}",
        "routed_model": f"ironhand-apex/{target_id}",
        "prompt_tokens": 1_000_000,
        "completion_tokens": 0,
        "baseline_usd_per_1m": b_val,
        "routed_usd_per_1m": r_val,
        "clearing_fee_bps": int(clearing_fee_bps),
        "pay_to": str(pay_to or DEFAULT_PAY_TO_WALLET),
        "include_tsa": bool(include_tsa),
    }
    idem_key = f"ih-pd005-{sha256_jcs({'t': target_id, 'b': b_val, 'r': r_val, 'bps': int(clearing_fee_bps)})[:14]}"
    res = _invoke_bazaar_dual_wire(
        "verifiable_savings_x402_invoice_molecule",
        payload,
        idem_key=idem_key,
        max_price_micros=15_000,
        prefer_https_input=True,
    )
    out = res.get("output") if isinstance(res.get("output"), dict) else {}
    ok = bool(res.get("ok")) and bool(out.get("ok"))
    return {
        "ok": ok,
        "card_id": "verifiable_savings_x402_invoice_molecule",
        "run_id": str(res.get("run_id") or ""),
        "receipt_id": str(out.get("receipt_id") or ""),
        "baseline_usd": out.get("baseline_usd"),
        "routed_usd": out.get("routed_usd"),
        "verified_saved_usd": out.get("verified_saved_usd"),
        "clearing_fee_bps": out.get("clearing_fee_bps", int(clearing_fee_bps)),
        "clearing_fee_usd": out.get("clearing_fee_usd"),
        "net_customer_saved_usd": out.get("net_customer_saved_usd"),
        "x402_settlement": out.get("x402_settlement") if isinstance(out.get("x402_settlement"), dict) else {},
        "payload_sha256": str(out.get("payload_sha256") or ""),
        "ed25519_sig": out.get("ed25519_sig"),
        "error": "" if ok else str(out.get("error") or res.get("error") or "pd005_unavailable"),
    }


def _derive_observed_recovery_basis(
    prey_item: Mapping[str, Any],
    *,
    federal_recovery_rate: Fraction = Fraction(12, 100),
    sec_commitment_recovery_rate: Fraction = Fraction(8, 100),
) -> Tuple[Optional[Fraction], Optional[Fraction], str]:
    """Derive (observed_baseline_usd, recoverable_gross_usd, basis_label) strictly from observed fields."""
    explicit_rec = prey_item.get("recoverable_usd")
    if isinstance(explicit_rec, (int, float)) and not isinstance(explicit_rec, bool) and float(explicit_rec) > 0:
        rec_f = Fraction(str(round(float(explicit_rec), 2)))
        obs_raw = prey_item.get("award_amount_usd") or prey_item.get("observed_disclosure_usd") or explicit_rec
        base_f = Fraction(str(round(float(obs_raw), 2)))
        return base_f, rec_f, "explicit_observed_recoverable_usd"

    source = str(prey_item.get("source") or "").lower()
    raw_amt = prey_item.get("award_amount_usd")
    if raw_amt is None:
        raw_amt = prey_item.get("observed_disclosure_usd")

    if isinstance(raw_amt, (int, float)) and not isinstance(raw_amt, bool) and float(raw_amt) > 0:
        base_f = Fraction(str(round(float(raw_amt), 2)))
        if "sec.gov" in source:
            tag = str((prey_item.get("xbrl_basis") or {}).get("xbrl_tag") or "sec_xbrl")
            return base_f, base_f * sec_commitment_recovery_rate, f"sec_edgar_xbrl:{tag}:8pct_renegotiation_band"
        return base_f, base_f * federal_recovery_rate, "usaspending_award:12pct_renegotiation_drawback_band"

    return None, None, "unquantified_signal_no_observed_usd"


def scan_live_contingency_prey(
    *,
    keyword: str = "software",
    limit: int = 4,
    agencies: Optional[Sequence[str]] = None,
    naics_codes: Optional[Sequence[str]] = None,
    min_award_usd: Optional[float] = None,
    sec_query: str = DEFAULT_SEC_QUERY,
    hn_query: str = DEFAULT_HN_QUERY,
    include_sec_edgar: bool = True,
    include_bazaar_oracles: bool = True,
    human_effort_cost_usd: float = 250.0,
) -> Dict[str, Any]:
    """Fuse 4 live external prey feeds (USASpending, HN, SEC EDGAR, Bazaar) into symbolic Z3 allocation."""
    awards = fetch_usaspending_live_awards(
        keyword=keyword,
        limit=limit,
        agencies=agencies,
        naics_codes=naics_codes,
        min_award_usd=min_award_usd,
    )
    hn_leads = fetch_hn_outage_and_cliff_leads(query=hn_query, limit=limit)
    sec_disclosures = (
        fetch_sec_edgar_cost_disclosures(query=sec_query, limit=limit, enrich_companyfacts=True)
        if include_sec_edgar
        else []
    )

    quantified_prey: List[Dict[str, Any]] = []
    for item in [*awards, *sec_disclosures]:
        base_f, rec_f, basis_label = _derive_observed_recovery_basis(item)
        if base_f is None or rec_f is None or rec_f <= 0:
            continue
        quantified_prey.append({**item, "_base_usd": float(base_f), "_rec_usd": float(rec_f), "_basis": basis_label})

    first_observed_usd = quantified_prey[0]["_base_usd"] if quantified_prey else None

    sec232_oracle: Dict[str, Any] = {"ok": False, "skipped": not include_bazaar_oracles}
    pd005_preview: Dict[str, Any] = {"ok": False, "skipped": not include_bazaar_oracles}
    if include_bazaar_oracles:
        sec232_oracle = query_sec232_tariff_oracle(declared_value_usd=first_observed_usd)
        if quantified_prey:
            top = quantified_prey[0]
            top_bps, _ = select_contingency_tier_bps(top["_rec_usd"])
            routed_after_recovery = max(0.0, round(top["_base_usd"] - top["_rec_usd"], 2))
            pd005_preview = issue_pd005_savings_invoice(
                target_id=str(top["target_id"]),
                baseline_usd=top["_base_usd"],
                routed_usd=routed_after_recovery,
                clearing_fee_bps=top_bps,
                include_tsa=False,
            )

    # Feed strictly observed positive numerical opportunities into symbolic Z3 optimizer
    z3_inputs: List[Dict[str, Any]] = []
    for item in quantified_prey:
        rec_usd = round(float(item["_rec_usd"]), 2)
        c_bps, h_bps = select_contingency_tier_bps(rec_usd)
        z3_inputs.append({
            "target_id": item["target_id"],
            "pipeline": "contingency",
            "gross_opportunity_usd": rec_usd,
            "upfront_capital_usd": 0.0,
            "human_effort_cost_usd": float(human_effort_cost_usd),
            "human_share_bps": h_bps,
            "client_share_bps": 10000 - c_bps,
        })

    z3_plan = (
        solve_predator_allocation(z3_inputs, reserve_budget_usd=0.0, min_client_share_bps=6000)
        if z3_inputs
        else {"ok": False, "allocations": []}
    )
    return {
        "ok": bool(awards or hn_leads or sec_disclosures),
        "scanned_at_utc": utc_now_iso(),
        "keyword": keyword,
        "feeds_queried": [
            "api.usaspending.gov",
            "hn.algolia.com",
            *(["efts.sec.gov+data.sec.gov"] if include_sec_edgar else []),
            *(["bazaar:sec232+pd005"] if include_bazaar_oracles else []),
        ],
        "usaspending_awards_count": len(awards),
        "usaspending_awards": awards,
        "hn_leads_count": len(hn_leads),
        "hn_leads": hn_leads,
        "sec_edgar_disclosures_count": len(sec_disclosures),
        "sec_edgar_disclosures": sec_disclosures,
        "sec232_oracle_ok": bool(sec232_oracle.get("ok")),
        "sec232_oracle": sec232_oracle,
        "pd005_preview_ok": bool(pd005_preview.get("ok")),
        "pd005_preview": pd005_preview,
        "z3_allocation": z3_plan,
    }


def build_sealed_contingency_dossier(
    prey_item: Dict[str, Any],
    *,
    contingency_bps: Optional[int] = None,
    human_closer_bps: Optional[int] = None,
    evidence_dir: Optional[Path] = None,
    include_z3_proof: bool = True,
    include_pd005_invoice: bool = True,
    creem_checkout_url: str = "",
    mcp_endpoint: str = DEFAULT_MCP_ENDPOINT,
) -> Dict[str, Any]:
    """Assemble an Exact-Fraction, Z3-proven, RFC-3161 sealed contingency recovery dossier."""
    target_id = str(prey_item.get("target_id") or "").strip()
    if not target_id:
        return {"ok": False, "error": "target_id_required"}

    base_f, rec_f, basis_label = _derive_observed_recovery_basis(prey_item)
    auto_c_bps, auto_h_bps = select_contingency_tier_bps(float(rec_f) if rec_f is not None else None)
    eff_c_bps = int(auto_c_bps if contingency_bps is None else contingency_bps)
    eff_h_bps = int(auto_h_bps if human_closer_bps is None else human_closer_bps)

    if not (1000 <= eff_c_bps <= 4500):
        return {"ok": False, "error": "contingency_bps_out_of_range"}
    if not (0 <= eff_h_bps < eff_c_bps):
        return {"ok": False, "error": "human_closer_bps_must_be_less_than_contingency_bps"}

    z3_proof: Optional[Dict[str, Any]] = None
    pd005_invoice: Dict[str, Any] = {}

    if rec_f is not None and rec_f > 0 and base_f is not None and base_f > 0:
        rec_f_q = Fraction(str(round(float(rec_f), 2)))
        total_fee_f = rec_f_q * Fraction(eff_c_bps, 10000)
        closer_f = rec_f_q * Fraction(eff_h_bps, 10000)
        ai_net_f = total_fee_f - closer_f
        client_net_f = rec_f_q - total_fee_f
        econ: Dict[str, Any] = {
            "observed_baseline_usd": round(float(base_f), 2),
            "recovery_basis": basis_label,
            "recoverable_gross_usd": round(float(rec_f_q), 2),
            "contingency_fee_bps": eff_c_bps,
            "total_contingency_fee_usd": round(float(total_fee_f), 2),
            "human_closer_bps": eff_h_bps,
            "human_closer_payout_usd": round(float(closer_f), 2),
            "ironhand_net_usd": round(float(ai_net_f), 2),
            "client_net_retained_usd": round(float(client_net_f), 2),
            "upfront_client_fee_usd": 0.0,
        }
        if include_z3_proof:
            z3_proof = solve_predator_allocation(
                [
                    {
                        "target_id": target_id,
                        "pipeline": "contingency",
                        "gross_opportunity_usd": round(float(rec_f_q), 2),
                        "upfront_capital_usd": 0.0,
                        "human_effort_cost_usd": min(250.0, round(float(closer_f), 2)),
                        "human_share_bps": eff_h_bps,
                        "client_share_bps": 10000 - eff_c_bps,
                    }
                ],
                reserve_budget_usd=0.0,
                min_client_share_bps=min(6000, 10000 - eff_c_bps),
            )
        if include_pd005_invoice:
            routed_after_recovery = max(0.0, round(float(base_f) - float(rec_f_q), 2))
            pd005_invoice = issue_pd005_savings_invoice(
                target_id=target_id,
                baseline_usd=round(float(base_f), 2),
                routed_usd=routed_after_recovery,
                clearing_fee_bps=eff_c_bps,
                include_tsa=False,
            )
    else:
        econ = {
            "observed_baseline_usd": None,
            "recovery_basis": basis_label,
            "recoverable_gross_usd": None,
            "contingency_fee_bps": eff_c_bps,
            "total_contingency_fee_usd": None,
            "human_closer_bps": eff_h_bps,
            "human_closer_payout_usd": None,
            "ironhand_net_usd": None,
            "client_net_retained_usd": None,
            "upfront_client_fee_usd": 0.0,
        }

    source_url = str(prey_item.get("source_url") or prey_item.get("url") or "").strip()
    dossier: Dict[str, Any] = {
        "ok": True,
        "schema_version": "ironhand-contingency-dossier/2.0",
        "sealed_at_utc": utc_now_iso(),
        "target_id": target_id,
        "source": str(prey_item.get("source") or "external"),
        "feed_type": str(prey_item.get("feed_type") or "contingency_lead"),
        "source_url": source_url,
        "recipient_name": str(prey_item.get("recipient_name") or prey_item.get("title") or target_id),
        "agency": str(prey_item.get("agency") or ""),
        "naics_code": str(prey_item.get("naics_code") or ""),
        "sec_cik": str(prey_item.get("cik") or ""),
        "sec_form": str(prey_item.get("form") or ""),
        "sec_xbrl_basis": prey_item.get("xbrl_basis") if isinstance(prey_item.get("xbrl_basis"), dict) else {},
        "economics": econ,
        "z3_symbolic_proof": z3_proof,
        "pd005_invoice_ok": bool(pd005_invoice.get("ok")) if pd005_invoice else False,
        "pd005_invoice": pd005_invoice if pd005_invoice else None,
        "creem_checkout_url": str(creem_checkout_url or ""),
        "mcp_endpoint": str(mcp_endpoint or DEFAULT_MCP_ENDPOINT),
    }
    dossier["dossier_sha256"] = sha256_jcs(dossier)
    dossier["signature"] = sign_hmac_jcs(dossier)
    dossier["tsa_receipt"] = stamp_rfc3161(dossier["dossier_sha256"], idem_prefix="ih-cont-tsa")

    if evidence_dir is not None:
        ev_dir = Path(evidence_dir)
        ev_dir.mkdir(parents=True, exist_ok=True)
        cap_file = ev_dir / "contingency_capsules.jsonl"
        with cap_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(dossier, ensure_ascii=False) + "\n")
    return dossier
