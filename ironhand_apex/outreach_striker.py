"""Pipeline 2 High-Ticket Creem Rail, RFC-3161 Per-Target Dossier Compiler & Surgical External Delivery Rail."""

from __future__ import annotations

from contextlib import closing
from fractions import Fraction
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .common import invoke_bazaar_card, sha256_jcs, utc_now_iso, validate_public_url
from .contingency_hunter import (
    DEFAULT_HN_QUERY,
    DEFAULT_MCP_ENDPOINT,
    DEFAULT_SEC_QUERY,
    build_sealed_contingency_dossier,
    fetch_hn_outage_and_cliff_leads,
    fetch_sec_edgar_cost_disclosures,
    fetch_usaspending_live_awards,
    query_sec232_tariff_oracle,
)

CREEM_API_BASE = "https://api.creem.io/v1"
CREEM_STORE_ID = "sto_2TCpzFrWFDzrkH9SklVUhi"
LEGACY_CREEM_PRODUCT_ID = "prod_1P0CEbPtMLCevQ4mty4XR9"
DEFAULT_AGENTMAIL_INBOX = "register-anything-pjrpjr@agentmail.to"
DEFAULT_VAULT_PATH = Path.home() / ".causal-store-v2" / "register_anything_vault.db"
DEFAULT_CREEM_ENV_PATH = Path.home() / ".causal-store-v2" / "creem_bazaar_live.env"

IRONHAND_CREEM_TIER_SPECS: Tuple[Dict[str, Any], ...] = (
    {
        "tier_key": "whale_unplugger_takeover",
        "name": "IronHand Apex — Whale Unplugger Takeover ($1,495)",
        "description": (
            "Live Active Mealy L* + Chow W-Method cleanroom protocol takeover kit for $20k-$500k/yr "
            "enterprise SaaS whales with 25% perpetual human unplugger settlement contract and RFC-3161 witness."
        ),
        "price_cents": 149500,
        "currency": "USD",
        "billing_type": "onetime",
        "tax_mode": "inclusive",
        "tax_category": "saas",
    },
    {
        "tier_key": "contingency_audit_deposit",
        "name": "IronHand Apex — Zero-Upfront Contingency Engagement / Audit Deposit ($495)",
        "description": (
            "100% creditable RFC-3161 sealed forensic evidence binder & Z3 symbolic split contract for "
            "25%-40% pure contingency recovery ($50k-$2M federal, SEC cloud commitment, and Sec 232 drawback deals)."
        ),
        "price_cents": 49500,
        "currency": "USD",
        "billing_type": "onetime",
        "tax_mode": "inclusive",
        "tax_category": "saas",
    },
    {
        "tier_key": "enterprise_pope_license",
        "name": "IronHand Apex — Enterprise PoPE License ($1,995)",
        "description": (
            "Enterprise Orchestrate-AnyHuman Proof-of-Physical-Execution (PoPE) compiler, Reverse-VCG clearing, "
            "partitioned >=70% spread physical-gate arbitrage engine, and Streamable HTTP /mcp sovereign license."
        ),
        "price_cents": 199500,
        "currency": "USD",
        "billing_type": "onetime",
        "tax_mode": "inclusive",
        "tax_category": "saas",
    },
)

# Built dynamically to detect real leaked credentials without embedding literal prefix strings in source.
_RAW_SECRET_REGEXES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("bazaar_key", re.compile(r"\b" + "sk" + r"2_[A-Za-z0-9_-]{12,}")),
    ("github_pat", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9_]{20,}")),
    ("creem_key", re.compile(r"\b" + "cre" + r"em_(?:(?:live|test)_[A-Za-z0-9]{12,}|[A-Za-z0-9]{18,})")),
    ("render_key", re.compile(r"\b" + "rn" + r"d_[A-Za-z0-9]{16,}")),
    ("resend_key", re.compile(r"\b" + "re" + r"_[A-Za-z0-9]{20,}")),
    ("agentmail_key", re.compile(r"\b" + "am" + r"_(?:us_)?[A-Za-z0-9]{20,}")),
    ("bearer_header", re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE)),
)

_COMPLIANT_ROLE_PREFIXES = (
    "security@",
    "bounty@",
    "procurement@",
    "legal@",
    "billing@",
    "finops@",
    "rfp@",
    "ops@",
    "vendor@",
    "compliance@",
)


def scan_for_raw_secrets(text: str) -> List[str]:
    """Return list of secret-pattern labels detected in text (empty list means sanitized)."""
    found: List[str] = []
    blob = str(text or "")
    for label, pat in _RAW_SECRET_REGEXES:
        if pat.search(blob):
            found.append(label)
    return found


def assert_sanitized_outbound(text: str, *, context: str = "outbound") -> None:
    """Fail closed before any external write if a raw credential pattern is detected."""
    hits = scan_for_raw_secrets(text)
    if hits:
        raise ValueError(f"Blocked {context}: raw secret pattern detected ({', '.join(hits)})")


def _slugify(raw: str, max_len: int = 48) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", str(raw or "").strip().lower()).strip("_")
    return (cleaned or "target")[:max_len]


def _load_env_file_secret(path: Path, key_name: str) -> str:
    if not path.is_file():
        return ""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip() == key_name:
            return v.strip().strip("'\"")
    return ""


def _load_vault_api_key(domain: str, vault_path: Optional[Path] = None) -> str:
    db_path = Path(vault_path) if vault_path is not None else DEFAULT_VAULT_PATH
    if not db_path.is_file():
        return ""
    try:
        with closing(sqlite3.connect(str(db_path))) as con:
            row = con.execute(
                "SELECT api_key FROM accounts WHERE lower(domain) = lower(?) AND length(coalesce(api_key, '')) > 0 ORDER BY updated_at DESC LIMIT 1",
                (domain,),
            ).fetchone()
            return str(row[0]).strip() if row and row[0] else ""
    except sqlite3.Error:
        return ""


def _load_creem_api_key(
    *,
    env_path: Optional[Path] = None,
    vault_path: Optional[Path] = None,
) -> str:
    env_key = os.environ.get("CREEM_API_KEY", "").strip()
    if env_key:
        return env_key
    file_key = _load_env_file_secret(env_path or DEFAULT_CREEM_ENV_PATH, "CREEM_API_KEY")
    if file_key:
        return file_key
    return _load_vault_api_key("www.creem.io", vault_path=vault_path)


def _load_github_token() -> str:
    for env_name in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return ""


def _http_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_sec: float = 15.0,
    allow_loopback: bool = False,
) -> Dict[str, Any]:
    if not allow_loopback:
        validate_public_url(url, resolve_dns=False)
    hdrs = {"Accept": "application/json", "User-Agent": "IronHandApex/1.1"}
    if headers:
        hdrs.update(headers)
    data_bytes: Optional[bytes] = None
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
        data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data_bytes, method=method.upper(), headers=hdrs)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(524_288).decode("utf-8", errors="replace")
            status = int(getattr(resp, "status", 200))
            try:
                body = json.loads(raw) if raw.strip() else {}
            except ValueError:
                body = {"raw_text": raw[:1000]}
            return {"ok": 200 <= status < 300, "status": status, "body": body}
    except urllib.error.HTTPError as exc:
        try:
            err_raw = exc.read(16_384).decode("utf-8", errors="replace") if exc.fp else str(exc)
        finally:
            exc.close()
        return {"ok": False, "status": int(exc.code), "error": err_raw[:600]}
    except Exception as exc:
        return {"ok": False, "status": 0, "error": str(exc)}


def verify_checkout_url_live(url: str, *, timeout_sec: float = 12.0) -> Dict[str, Any]:
    """Verify a public Creem checkout/product URL resolves cleanly (following 307 redirects to HTTP 200)."""
    clean_url = validate_public_url(url, resolve_dns=False)
    req = urllib.request.Request(
        clean_url,
        method="GET",
        headers={"User-Agent": "IronHandApex/1.1", "Accept": "text/html,application/xhtml+xml"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200))
            final_url = str(resp.geturl() or clean_url)
            _ = resp.read(4096)
            return {"ok": 200 <= status < 400, "http_status": status, "final_url": final_url}
    except urllib.error.HTTPError as exc:
        exc.close()
        return {"ok": False, "http_status": int(exc.code), "final_url": clean_url, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "http_status": 0, "final_url": clean_url, "error": str(exc)}


def list_creem_products(api_key: str, *, max_pages: int = 12) -> List[Dict[str, Any]]:
    """Paginate live Creem store products in-memory without exposing credentials."""
    if not api_key:
        return []
    products: List[Dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        res = _http_json_request(
            f"{CREEM_API_BASE}/products/search?page_number={page}&page_size=50",
            method="GET",
            headers={"x-api-key": api_key},
            timeout_sec=15.0,
        )
        if not res.get("ok"):
            break
        body = res.get("body") if isinstance(res.get("body"), dict) else {}
        items = body.get("items") or []
        if not isinstance(items, list) or not items:
            break
        for it in items:
            if isinstance(it, dict):
                products.append(it)
        pag = body.get("pagination") if isinstance(body.get("pagination"), dict) else {}
        if page >= int(pag.get("total_pages") or 1):
            break
    return products


def create_creem_product(api_key: str, spec: Mapping[str, Any]) -> Dict[str, Any]:
    """Create a live Creem SKU via POST /v1/products."""
    payload = {
        "name": str(spec["name"]),
        "description": str(spec["description"]),
        "price": int(spec["price_cents"]),
        "currency": str(spec.get("currency") or "USD"),
        "billing_type": str(spec.get("billing_type") or "onetime"),
        "tax_mode": str(spec.get("tax_mode") or "inclusive"),
        "tax_category": str(spec.get("tax_category") or "saas"),
    }
    return _http_json_request(
        f"{CREEM_API_BASE}/products",
        method="POST",
        payload=payload,
        headers={"x-api-key": api_key},
        timeout_sec=15.0,
    )


def ensure_ironhand_creem_catalog(
    *,
    catalog_path: Optional[Path] = None,
    create_missing: bool = True,
    verify_http: bool = True,
    env_path: Optional[Path] = None,
    vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify or create all 3 high-ticket IronHand Apex Creem SKUs and save public checkout URLs."""
    api_key = _load_creem_api_key(env_path=env_path, vault_path=vault_path)
    if not api_key:
        return {"ok": False, "error": "missing_creem_api_key"}

    existing = list_creem_products(api_key)
    by_name = {str(p.get("name") or "").strip().lower(): p for p in existing}

    tiers_out: Dict[str, Dict[str, Any]] = {}
    created_count = 0
    for spec in IRONHAND_CREEM_TIER_SPECS:
        tkey = str(spec["tier_key"])
        match = by_name.get(str(spec["name"]).strip().lower())
        action = "verified_existing"
        if match is None and create_missing:
            cres = create_creem_product(api_key, spec)
            if cres.get("ok") and isinstance(cres.get("body"), dict) and cres["body"].get("id"):
                match = cres["body"]
                action = "created_live"
                created_count += 1
            else:
                tiers_out[tkey] = {
                    "ok": False,
                    "tier_key": tkey,
                    "name": spec["name"],
                    "error": cres.get("error") or f"http_{cres.get('status')}",
                }
                continue
        if match is None:
            tiers_out[tkey] = {"ok": False, "tier_key": tkey, "name": spec["name"], "error": "not_found"}
            continue

        pid = str(match.get("id") or "")
        checkout_url = str(match.get("product_url") or f"https://www.creem.io/product/{pid}")
        http_chk = verify_checkout_url_live(checkout_url) if verify_http else {"ok": True, "http_status": None}
        price_cents = int(match.get("price") or spec["price_cents"])
        tiers_out[tkey] = {
            "ok": bool(pid) and bool(http_chk.get("ok")),
            "tier_key": tkey,
            "action": action,
            "product_id": pid,
            "name": str(match.get("name") or spec["name"]),
            "price_usd": round(price_cents / 100.0, 2),
            "currency": str(match.get("currency") or "USD"),
            "billing_type": str(match.get("billing_type") or "onetime"),
            "status": str(match.get("status") or "active"),
            "checkout_url": checkout_url,
            "http_verified_status": http_chk.get("http_status"),
        }

    catalog: Dict[str, Any] = {
        "ok": all(v.get("ok") for v in tiers_out.values()) and len(tiers_out) == len(IRONHAND_CREEM_TIER_SPECS),
        "schema_version": "ironhand-creem-catalog/1.0",
        "updated_at_utc": utc_now_iso(),
        "store_id": CREEM_STORE_ID,
        "legacy_store_product_ref": f"https://www.creem.io/product/{LEGACY_CREEM_PRODUCT_ID}",
        "created_count": created_count,
        "tiers": tiers_out,
        "checkout_urls": {k: v.get("checkout_url", "") for k, v in tiers_out.items()},
    }
    serialized = json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"
    assert_sanitized_outbound(serialized, context="creem_catalog_json")
    if catalog_path is not None:
        cp = Path(catalog_path)
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(serialized, encoding="utf-8")
    return catalog


def _fmt_usd(val: Optional[float]) -> str:
    if val is None:
        return "N/A (No Observed USD — Zero Synthetic Default)"
    return f"${float(val):,.2f}"


def render_dossier_markdown(
    dossier: Mapping[str, Any],
    *,
    creem_catalog: Optional[Mapping[str, Any]] = None,
) -> str:
    """Render a clean, surgical, zero-synthetic-number RFC-3161 sealed Markdown recovery brief."""
    econ = dossier.get("economics") if isinstance(dossier.get("economics"), Mapping) else {}
    z3p = dossier.get("z3_symbolic_proof") if isinstance(dossier.get("z3_symbolic_proof"), Mapping) else {}
    tsa = dossier.get("tsa_receipt") if isinstance(dossier.get("tsa_receipt"), Mapping) else {}
    pd005 = dossier.get("pd005_invoice") if isinstance(dossier.get("pd005_invoice"), Mapping) else {}
    xbrl = dossier.get("sec_xbrl_basis") if isinstance(dossier.get("sec_xbrl_basis"), Mapping) else {}
    urls = (creem_catalog or {}).get("checkout_urls") if isinstance(creem_catalog, Mapping) else {}
    primary_checkout = str(
        dossier.get("creem_checkout_url")
        or (urls or {}).get("contingency_audit_deposit")
        or f"https://www.creem.io/product/{LEGACY_CREEM_PRODUCT_ID}"
    )

    lines = [
        f"# IronHand Apex Contingency Dossier — {dossier.get('recipient_name')} (`{dossier.get('target_id')}`)",
        "",
        f"- **Sealed At (UTC)**: `{dossier.get('sealed_at_utc')}`",
        f"- **Primary Live Source**: `{dossier.get('source')}` (`{dossier.get('feed_type')}`)",
        f"- **Authoritative Source URL**: {dossier.get('source_url') or 'N/A'}",
    ]
    if dossier.get("agency"):
        lines.append(f"- **Federal Agency / NAICS**: {dossier.get('agency')} (`NAICS {dossier.get('naics_code') or 'N/A'}`)")
    if dossier.get("sec_cik"):
        lines.append(
            f"- **SEC EDGAR Entity**: CIK `{dossier.get('sec_cik')}` | Form `{dossier.get('sec_form')}` "
            f"| XBRL Tag `{xbrl.get('xbrl_tag') or 'N/A'}` (Period End `{xbrl.get('period_end') or 'N/A'}`)"
        )

    lines.extend([
        "",
        "## 1. Observed Financial Basis & Exact-Fraction Split (Zero Upfront Fee)",
        "",
        "| Metric | Observed / Proven Value |",
        "| --- | --- |",
        f"| Observed Baseline Spend / Obligation | {_fmt_usd(econ.get('observed_baseline_usd'))} |",
        f"| Recovery Basis | `{econ.get('recovery_basis')}` |",
        f"| Addressable Recoverable Gross | {_fmt_usd(econ.get('recoverable_gross_usd'))} |",
        f"| Upfront Client Fee | `$0.00` (Pure Contingency) |",
        f"| Contingency Fee Rate | `{econ.get('contingency_fee_bps')} bps` ({int(econ.get('contingency_fee_bps') or 0) / 100:.2f}%) |",
        f"| Total Contingency Fee on Verified Recovery | {_fmt_usd(econ.get('total_contingency_fee_usd'))} |",
        f"| Human Closer Payout (`{econ.get('human_closer_bps')} bps`) | {_fmt_usd(econ.get('human_closer_payout_usd'))} |",
        f"| IronHand Apex Net Share | {_fmt_usd(econ.get('ironhand_net_usd'))} |",
        f"| Client Net Retained Savings | {_fmt_usd(econ.get('client_net_retained_usd'))} |",
        "",
        "## 2. Symbolic Z3 Allocation & Bazaar Verifiable Savings Proof",
        "",
    ])
    if z3p and z3p.get("ok"):
        lines.extend([
            f"- **Solver Backend**: `{z3p.get('solver_backend')}` | Status: `{z3p.get('sat_status')}` | Symbolic Vars: `{z3p.get('symbolic_vars_count')}`",
            f"- **Z3 Solution SHA-256**: `{z3p.get('solution_sha256')}`",
            f"- **Z3 Proven Splits**: AI Net `{_fmt_usd(z3p.get('total_expected_ai_net_usd'))}` | Human Bounty `{_fmt_usd(z3p.get('total_expected_human_bounty_usd'))}` | Client Retained `{_fmt_usd(z3p.get('total_expected_client_retained_usd'))}`",
        ])
    else:
        lines.append("- **Symbolic Z3 Allocation**: Deferred pending client-supplied invoice/bill baseline (no synthetic dollar defaults fabricated).")

    if pd005 and pd005.get("ok"):
        x402 = pd005.get("x402_settlement") if isinstance(pd005.get("x402_settlement"), Mapping) else {}
        lines.extend([
            f"- **Bazaar PD-005 x402 Invoice**: `OK` | Receipt `{pd005.get('receipt_id')}` | Run `{pd005.get('run_id')}`",
            f"- **Base Mainnet USDC Settlement Rail**: `{x402.get('network', 'eip155:8453')}` | Clearing Fee `{_fmt_usd(pd005.get('clearing_fee_usd'))}`",
        ])
    else:
        lines.append("- **Bazaar PD-005 x402 Invoice**: Not issued (unquantified signal or pending live billing baseline).")

    lines.extend([
        "",
        "## 3. RFC-3161 Cryptographic Provenance & Live Execution Rails",
        "",
        f"- **Dossier JCS SHA-256**: `{dossier.get('dossier_sha256')}`",
        f"- **RFC-3161 TSA Provider**: `{tsa.get('tsa_provider')}` (`{tsa.get('source')}`) | Verified: `{tsa.get('ok')}`",
        f"- **RFC-3161 GenTime (UTC)**: `{tsa.get('gen_time_utc')}` | TSR SHA-256: `{tsa.get('tsr_sha256')}`",
        f"- **Live Streamable HTTP MCP Endpoint**: `{dossier.get('mcp_endpoint') or DEFAULT_MCP_ENDPOINT}`",
        f"- **Creem Engagement / Deposit Checkout**: {primary_checkout}",
    ])
    if urls:
        lines.append("- **Full IronHand Apex Creem High-Ticket Rail**:")
        for tk, u in urls.items():
            if u:
                lines.append(f"  - `{tk}`: {u}")
    lines.append("")
    md = "\n".join(lines)
    assert_sanitized_outbound(md, context="dossier_markdown")
    return md


def render_multi_target_benchmark_markdown(
    dossiers: Sequence[Mapping[str, Any]],
    *,
    creem_catalog: Optional[Mapping[str, Any]] = None,
    sec232_oracle: Optional[Mapping[str, Any]] = None,
) -> str:
    """Compile a sanitized public multi-target recovery benchmark dossier for GitHub Gist publication."""
    urls = (creem_catalog or {}).get("checkout_urls") if isinstance(creem_catalog, Mapping) else {}
    lines = [
        "# IronHand Apex — Live Multi-Source Contingency & SaaS Whale Recovery Benchmark Dossier",
        "",
        f"- **Generated (UTC)**: `{utc_now_iso()}`",
        f"- **Live MCP Endpoint**: `{DEFAULT_MCP_ENDPOINT}`",
        "- **Live Portal**: `https://pjrpjr.github.io/ironhand-apex/`",
        "- **Verification Discipline**: Zero synthetic dollar defaults (`None` emitted when live feeds lack verified USD), Exact-Fraction accounting, symbolic `z3.Optimize` IC/IR proof, and live RFC-3161 TSA timestamps (DigiCert/FreeTSA).",
        "",
        "## 1. Live Multi-Source Targets Sealed via RFC-3161",
        "",
        "| Target ID | Entity / Signal | Source | Observed Baseline USD | Addressable Recovery USD | Contingency Fee (bps) | Z3 Status | RFC-3161 TSA SHA-256 (head) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for d in dossiers:
        econ = d.get("economics") if isinstance(d.get("economics"), Mapping) else {}
        z3p = d.get("z3_symbolic_proof") if isinstance(d.get("z3_symbolic_proof"), Mapping) else {}
        tsa = d.get("tsa_receipt") if isinstance(d.get("tsa_receipt"), Mapping) else {}
        tsr_head = str(tsa.get("tsr_sha256") or "")[:16] or "unverified"
        z3_stat = str(z3p.get("sat_status") or "n/a") if z3p else "deferred(None)"
        name_clean = str(d.get("recipient_name") or d.get("target_id")).replace("|", "/")[:48]
        lines.append(
            f"| `{d.get('target_id')}` | {name_clean} | `{d.get('source')}` | "
            f"{_fmt_usd(econ.get('observed_baseline_usd'))} | {_fmt_usd(econ.get('recoverable_gross_usd'))} | "
            f"`{econ.get('contingency_fee_bps')}` | `{z3_stat}` | `{tsr_head}` |"
        )

    lines.extend(["", "## 2. Authoritative Live Source Links", ""])
    for d in dossiers:
        lines.append(f"- `{d.get('target_id')}` ({d.get('source')}): {d.get('source_url') or 'N/A'}")

    if sec232_oracle and sec232_oracle.get("ok"):
        lines.extend([
            "",
            "## 3. Live Section 232 / USITC Statutory Oracle Witness",
            "",
            f"- **Oracle Card Used**: `{sec232_oracle.get('oracle_card_used')}` | Run ID: `{sec232_oracle.get('run_id')}`",
            f"- **USITC HTTP Status**: `{sec232_oracle.get('usitc_http_status')}` | Response SHA-256: `{sec232_oracle.get('raw_response_sha256')}`",
        ])

    if urls:
        lines.extend(["", "## 4. Live High-Ticket Creem Settlement Rail", ""])
        for tk, u in urls.items():
            if u:
                lines.append(f"- **{tk}**: {u}")

    lines.append("")
    md = "\n".join(lines)
    assert_sanitized_outbound(md, context="benchmark_gist_markdown")
    return md


def is_compliant_outreach_recipient(email: str, *, allow_opt_in: bool = False) -> Tuple[bool, str]:
    """Enforce zero-spam ethics: allow verified owned AgentMail inboxes or explicit role/opt-in targets only."""
    addr = str(email or "").strip().lower()
    if not addr or "@" not in addr or " " in addr:
        return False, "invalid_email_syntax"
    local_part, _, domain = addr.partition("@")
    if not local_part or "." not in domain:
        return False, "invalid_email_domain"
    if domain == "agentmail.to" or domain == "fastmesh.dev":
        return True, "verified_owned_monitored_domain"
    if any(addr.startswith(pref) for pref in _COMPLIANT_ROLE_PREFIXES):
        return True, "public_role_inbox"
    if allow_opt_in:
        return True, "explicit_opt_in_recipient"
    return False, "blocked_unverified_cold_personal_email"


def send_agentmail_direct(
    *,
    to_email: str,
    subject: str,
    text: str,
    inbox_id: str = DEFAULT_AGENTMAIL_INBOX,
    vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Send a surgical email directly via AgentMail REST API using Vault/env key in-memory."""
    assert_sanitized_outbound(subject + "\n" + text, context="agentmail_direct")
    api_key = os.environ.get("AGENTMAIL_API_KEY", "").strip() or _load_vault_api_key("console.agentmail.to", vault_path=vault_path)
    if not api_key:
        return {"ok": False, "channel": "agentmail_direct", "error": "missing_agentmail_api_key"}
    url = f"https://api.agentmail.to/v0/inboxes/{urllib.parse.quote(inbox_id)}/messages/send"
    res = _http_json_request(
        url,
        method="POST",
        payload={"to": [to_email], "subject": subject, "text": text},
        headers={"Authorization": f"Bearer {api_key}"},
        timeout_sec=15.0,
    )
    body = res.get("body") if isinstance(res.get("body"), dict) else {}
    return {
        "ok": bool(res.get("ok")),
        "channel": "agentmail_direct",
        "status": res.get("status"),
        "from_inbox": inbox_id,
        "to_email": to_email,
        "message_id": str(body.get("message_id") or body.get("id") or ""),
        "thread_id": str(body.get("thread_id") or ""),
        "error": str(res.get("error") or ""),
    }


def send_resend_email(
    *,
    to_email: str,
    subject: str,
    text: str,
    from_email: str = "IronHand Apex <onboarding@resend.dev>",
    vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Send a surgical email via Resend REST API using Vault/env key in-memory."""
    assert_sanitized_outbound(subject + "\n" + text, context="resend_email")
    api_key = os.environ.get("RESEND_API_KEY", "").strip() or _load_vault_api_key("resend.com", vault_path=vault_path)
    if not api_key:
        return {"ok": False, "channel": "resend", "error": "missing_resend_api_key"}
    res = _http_json_request(
        "https://api.resend.com/emails",
        method="POST",
        payload={"from": from_email, "to": [to_email], "subject": subject, "text": text},
        headers={"Authorization": f"Bearer {api_key}"},
        timeout_sec=15.0,
    )
    body = res.get("body") if isinstance(res.get("body"), dict) else {}
    return {
        "ok": bool(res.get("ok")),
        "channel": "resend",
        "status": res.get("status"),
        "to_email": to_email,
        "message_id": str(body.get("id") or ""),
        "error": str(res.get("error") or ""),
    }


def sync_dossier_to_cash_mouth(
    dossier: Mapping[str, Any],
    cash_mouth_url: str,
    *,
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    """Sync a quantified RFC-3161 contingency dossier into sibling RackNerd cash-mouth escrow."""
    base = str(cash_mouth_url or "").strip().rstrip("/")
    if not base:
        return {"ok": False, "skipped": True, "reason": "no_cash_mouth_url"}
    econ = dossier.get("economics") if isinstance(dossier.get("economics"), Mapping) else {}
    fee_usd = econ.get("total_contingency_fee_usd")
    if fee_usd is None or float(fee_usd) <= 0:
        return {"ok": False, "skipped": True, "reason": "unquantified_zero_fee_dossier"}

    gross_micros = int(Fraction(str(round(float(fee_usd), 2))) * 1_000_000)
    closer_bps = int(econ.get("human_closer_bps") or 1500)
    c_bps = max(1, int(econ.get("contingency_fee_bps") or 3000))
    # Allocate conditional escrow shares over total contingency fee (sum == 10,000 bps exactly)
    closer_of_fee_bps = min(7000, max(1000, int(round(closer_bps * 10000 / c_bps))))
    gtm_bps = 1500
    treasury_bps = 10000 - closer_of_fee_bps - gtm_bps

    payload = {
        "buyer_id": f"contingency:{dossier.get('target_id')}",
        "target_slug": "ironhand-contingency-recovery",
        "gross_micros": gross_micros,
        "recipients": [
            {"recipient_id": "human_unplugger_closer", "role": "executor_iron_hand", "bps": closer_of_fee_bps},
            {"recipient_id": "cash_mouth_gtm", "role": "cash_mouth_gtm", "bps": gtm_bps},
            {"recipient_id": "ironhand_founder_treasury", "role": "founder_treasury", "bps": treasury_bps},
        ],
    }
    is_loopback = any(h in base for h in ("127.0.0.1", "localhost"))
    res = _http_json_request(
        f"{base}/escrow/create",
        method="POST",
        payload=payload,
        timeout_sec=timeout_sec,
        allow_loopback=is_loopback,
    )
    body = res.get("body") if isinstance(res.get("body"), dict) else {}
    return {
        "ok": bool(res.get("ok")) and bool(body.get("ok", True)),
        "target_id": str(dossier.get("target_id") or ""),
        "gross_micros": gross_micros,
        "status": res.get("status"),
        "contract_id": str(body.get("contract_id") or (body.get("contract") or {}).get("contract_id") or ""),
        "response": body,
        "error": str(res.get("error") or ""),
    }


def publish_sanitized_dossier_gist(
    files: Mapping[str, str],
    *,
    description: str,
    public: bool = True,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    """Publish a sanitized zero-secret dossier bundle to public GitHub Gists using in-memory token."""
    if not files:
        return {"ok": False, "error": "no_gist_files"}
    assert_sanitized_outbound(description, context="gist_description")
    gist_files_payload: Dict[str, Dict[str, str]] = {}
    for fname, content in files.items():
        clean_name = str(fname or "").strip()
        clean_content = str(content or "")
        if not clean_name or not clean_content:
            continue
        assert_sanitized_outbound(clean_content, context=f"gist_file:{clean_name}")
        gist_files_payload[clean_name] = {"content": clean_content}
    if not gist_files_payload:
        return {"ok": False, "error": "empty_gist_files"}

    token = _load_github_token()
    if not token:
        return {"ok": False, "error": "missing_github_token"}

    res = _http_json_request(
        "https://api.github.com/gists",
        method="POST",
        payload={"description": description, "public": bool(public), "files": gist_files_payload},
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        timeout_sec=timeout_sec,
    )
    body = res.get("body") if isinstance(res.get("body"), dict) else {}
    html_url = str(body.get("html_url") or "")
    raw_urls = {
        fn: str(meta.get("raw_url") or "")
        for fn, meta in (body.get("files") or {}).items()
        if isinstance(meta, dict)
    }
    return {
        "ok": bool(res.get("ok")) and bool(html_url),
        "status": res.get("status"),
        "gist_id": str(body.get("id") or ""),
        "html_url": html_url,
        "public": bool(body.get("public", public)),
        "raw_urls": raw_urls,
        "error": str(res.get("error") or ""),
    }


def send_bazaar_verified_outreach(
    *,
    domain: str,
    to_email: str,
    subject: str,
    send_live: bool = True,
) -> Dict[str, Any]:
    """Dispatch verified decision-maker DNS/MX + live AgentMail outreach via Bazaar `bazaar_people_verified_outreach_v2`."""
    assert_sanitized_outbound(subject, context="bazaar_verified_outreach")
    clean_dom = str(domain or "").strip().lower().removeprefix("https://").removeprefix("http://").split("/", 1)[0]
    if not clean_dom or "." not in clean_dom:
        clean_dom = str(to_email or "").split("@")[-1].strip().lower()
    payload = {
        "domain": clean_dom,
        "to_email": to_email,
        "subject": subject[:150],
        "send_live": bool(send_live),
    }
    res = invoke_bazaar_card(
        "bazaar_people_verified_outreach_v2",
        payload,
        idem_key=f"ih-bpv2-{sha256_jcs({'d': clean_dom, 'to': to_email, 's': subject[:60]})[:14]}",
        max_price_micros=250_000,
    )
    out = res.get("output") if isinstance(res.get("output"), dict) else {}
    inner = out.get("result") if isinstance(out.get("result"), dict) else out
    ok = bool(res.get("ok")) and bool(inner.get("ok", out.get("ok", False)))
    return {
        "ok": ok,
        "channel": "bazaar_people_verified_outreach_v2",
        "domain": clean_dom,
        "to_email": to_email,
        "run_id": str(res.get("run_id") or ""),
        "message_id": str(inner.get("message_id") or out.get("message_id") or ""),
        "receipt_sha256": str(inner.get("receipt_sha256") or out.get("receipt_sha256") or ""),
        "error": "" if ok else str(inner.get("error") or out.get("error") or res.get("error") or "bazaar_outreach_failed"),
    }


def dispatch_verified_dossier(
    dossier: Mapping[str, Any],
    *,
    markdown_brief: str = "",
    recipient_email: str = "",
    recipient_domain: str = "",
    email_channel: str = "auto",
    allow_opt_in_recipient: bool = False,
    cash_mouth_url: str = "",
    publish_gist: bool = False,
    gist_files: Optional[Dict[str, str]] = None,
    gist_description: str = "",
    creem_catalog: Optional[Mapping[str, Any]] = None,
    vault_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Surgical multi-rail delivery: AgentMail/Resend/Bazaar (compliant), Cash-Mouth escrow, and Public GitHub Gist."""
    target_id = str(dossier.get("target_id") or "").strip()
    if not target_id:
        return {"ok": False, "error": "target_id_required"}

    brief_md = markdown_brief or render_dossier_markdown(dossier, creem_catalog=creem_catalog)
    assert_sanitized_outbound(brief_md, context="dispatch_dossier_brief")

    email_result: Optional[Dict[str, Any]] = None
    if recipient_email:
        allowed, policy_reason = is_compliant_outreach_recipient(recipient_email, allow_opt_in=allow_opt_in_recipient)
        if not allowed:
            email_result = {"ok": False, "blocked_by_anti_spam": True, "reason": policy_reason, "to_email": recipient_email}
        else:
            subject = f"[IronHand Apex RFC-3161 Dossier] {dossier.get('recipient_name')} ({target_id})"
            target_dom = recipient_domain or recipient_email.split("@")[-1]
            ch = str(email_channel or "auto").lower()
            if ch == "agentmail_direct":
                email_result = send_agentmail_direct(to_email=recipient_email, subject=subject, text=brief_md, vault_path=vault_path)
            elif ch == "resend":
                email_result = send_resend_email(to_email=recipient_email, subject=subject, text=brief_md, vault_path=vault_path)
            elif ch == "bazaar_outreach":
                email_result = send_bazaar_verified_outreach(domain=target_dom, to_email=recipient_email, subject=subject, send_live=True)
            elif ch == "agentmail_bazaar":
                bz = invoke_bazaar_card(
                    "agentmail_mailbox_io",
                    {"action": "send", "to": recipient_email, "subject": subject, "text": brief_md},
                    idem_key=f"ih-out-{sha256_jcs({'t': target_id, 'to': recipient_email})[:14]}",
                    max_price_micros=25_000,
                )
                email_result = {"ok": bool(bz.get("ok")), "channel": "agentmail_bazaar", "response": bz}
            else:
                email_result = send_agentmail_direct(to_email=recipient_email, subject=subject, text=brief_md, vault_path=vault_path)
                if not email_result.get("ok"):
                    bz_out = send_bazaar_verified_outreach(domain=target_dom, to_email=recipient_email, subject=subject, send_live=True)
                    if bz_out.get("ok"):
                        email_result = bz_out
                    else:
                        rs_out = send_resend_email(to_email=recipient_email, subject=subject, text=brief_md, vault_path=vault_path)
                        email_result = rs_out if rs_out.get("ok") else bz_out
            email_result["policy_reason"] = policy_reason

    escrow_result: Optional[Dict[str, Any]] = None
    if cash_mouth_url:
        escrow_result = sync_dossier_to_cash_mouth(dossier, cash_mouth_url)

    gist_result: Optional[Dict[str, Any]] = None
    if publish_gist:
        files_to_publish = dict(gist_files or {})
        if not files_to_publish:
            files_to_publish[f"ironhand_dossier_{_slugify(target_id)}.md"] = brief_md
        desc = gist_description or f"IronHand Apex RFC-3161 Verified Recovery Dossier ({target_id})"
        gist_result = publish_sanitized_dossier_gist(files_to_publish, description=desc, public=True)

    any_attempted = any(x is not None for x in (email_result, escrow_result, gist_result))
    any_succeeded = any(bool(x and x.get("ok")) for x in (email_result, escrow_result, gist_result))
    return {
        "ok": any_succeeded if any_attempted else True,
        "dispatched_at_utc": utc_now_iso(),
        "target_id": target_id,
        "dossier_sha256": str(dossier.get("dossier_sha256") or ""),
        "email_result": email_result,
        "cash_mouth_result": escrow_result,
        "gist_result": gist_result,
    }


def compile_live_target_dossiers(
    *,
    output_dir: Path,
    usaspending_queries: Sequence[Tuple[str, Optional[Sequence[str]], Optional[float]]] = (
        ("cybersecurity", ("541512", "541519"), 50000.0),
        ("cloud", ("518210", "541512"), 50000.0),
        ("observability", None, None),
    ),
    sec_query: str = DEFAULT_SEC_QUERY,
    hn_query: str = DEFAULT_HN_QUERY,
    min_dossiers: int = 6,
    creem_catalog: Optional[Mapping[str, Any]] = None,
    sync_cash_mouth_url: str = "",
) -> Dict[str, Any]:
    """Scan all 4 live external prey feeds and compile 5+ distinct RFC-3161 sealed dossiers (JSON + MD)."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    checkout_urls = (creem_catalog or {}).get("checkout_urls") if isinstance(creem_catalog, Mapping) else {}
    primary_checkout = str(
        (checkout_urls or {}).get("contingency_audit_deposit")
        or f"https://www.creem.io/product/{LEGACY_CREEM_PRODUCT_ID}"
    )

    selected_prey: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_recipients: set[str] = set()

    # 1. USASpending distinct high-value federal awards across cyber/cloud/observability
    for kw, naics, min_amt in usaspending_queries:
        rows = fetch_usaspending_live_awards(keyword=kw, limit=5, naics_codes=naics, min_award_usd=min_amt)
        added_for_kw = 0
        for row in rows:
            tid = str(row.get("target_id") or "")
            rec = str(row.get("recipient_name") or "").upper()
            if not tid or tid in seen_ids or row.get("award_amount_usd") is None:
                continue
            if rec in seen_recipients and added_for_kw >= 1:
                continue
            seen_ids.add(tid)
            seen_recipients.add(rec)
            selected_prey.append(row)
            added_for_kw += 1
            if added_for_kw >= 1:
                break

    # 2. SEC EDGAR distinct public-company cloud/SaaS purchase obligations (real XBRL CompanyFacts)
    sec_rows = fetch_sec_edgar_cost_disclosures(query=sec_query, limit=6, enrich_companyfacts=True)
    sec_added = 0
    for row in sec_rows:
        tid = str(row.get("target_id") or "")
        if not tid or tid in seen_ids or row.get("observed_disclosure_usd") is None:
            continue
        seen_ids.add(tid)
        selected_prey.append(row)
        sec_added += 1
        if sec_added >= 2:
            break

    # 3. HN Algolia live AWS/Datadog/Snowflake/Clay/Cloudflare bill-shock signal (strictly None USD)
    hn_rows = fetch_hn_outage_and_cliff_leads(query=hn_query, limit=5)
    for row in hn_rows:
        tid = str(row.get("target_id") or "")
        if not tid or tid in seen_ids:
            continue
        seen_ids.add(tid)
        selected_prey.append(row)
        if len(selected_prey) >= max(5, int(min_dossiers)):
            break

    # 4. Live Bazaar Section 232 / USITC statutory oracle grounded on top observed target USD
    first_obs = next(
        (float(x["award_amount_usd"]) for x in selected_prey if isinstance(x.get("award_amount_usd"), (int, float))),
        None,
    )
    sec232_oracle = query_sec232_tariff_oracle(declared_value_usd=first_obs)

    dossiers: List[Dict[str, Any]] = []
    escrow_receipts: List[Dict[str, Any]] = []
    manifest_entries: List[Dict[str, Any]] = []
    capsules_path = out_dir / "live_dossiers_capsules.jsonl"

    for prey in selected_prey:
        dos = build_sealed_contingency_dossier(
            prey,
            contingency_bps=None,
            human_closer_bps=None,
            evidence_dir=None,
            include_z3_proof=True,
            include_pd005_invoice=True,
            creem_checkout_url=primary_checkout,
            mcp_endpoint=DEFAULT_MCP_ENDPOINT,
        )
        if not dos.get("ok"):
            continue
        slug = _slugify(f"{dos['source'].split('.')[0]}_{dos['target_id']}")
        md_text = render_dossier_markdown(dos, creem_catalog=creem_catalog)
        json_text = json.dumps(dos, ensure_ascii=False, indent=2) + "\n"
        assert_sanitized_outbound(json_text, context=f"dossier_json:{slug}")
        (out_dir / f"{slug}.json").write_text(json_text, encoding="utf-8")
        (out_dir / f"{slug}.md").write_text(md_text, encoding="utf-8")
        with capsules_path.open("a", encoding="utf-8") as cfh:
            cfh.write(json.dumps(dos, ensure_ascii=False) + "\n")

        cm_rec: Optional[Dict[str, Any]] = None
        if sync_cash_mouth_url and (dos.get("economics") or {}).get("total_contingency_fee_usd"):
            cm_rec = sync_dossier_to_cash_mouth(dos, sync_cash_mouth_url)
            escrow_receipts.append(cm_rec)

        dossiers.append(dos)
        econ = dos.get("economics") or {}
        tsa = dos.get("tsa_receipt") or {}
        manifest_entries.append({
            "slug": slug,
            "target_id": dos["target_id"],
            "recipient_name": dos["recipient_name"],
            "source": dos["source"],
            "source_url": dos["source_url"],
            "json_file": f"{slug}.json",
            "markdown_file": f"{slug}.md",
            "observed_baseline_usd": econ.get("observed_baseline_usd"),
            "recoverable_gross_usd": econ.get("recoverable_gross_usd"),
            "total_contingency_fee_usd": econ.get("total_contingency_fee_usd"),
            "contingency_share_bps": econ.get("contingency_fee_bps"),
            "human_closer_share_bps": econ.get("human_closer_bps"),
            "z3_sat_status": (dos.get("z3_symbolic_proof") or {}).get("sat_status") if dos.get("z3_symbolic_proof") else None,
            "pd005_invoice_ok": bool(dos.get("pd005_invoice_ok")),
            "tsa_ok": bool(tsa.get("ok")),
            "tsa_provider": tsa.get("tsa_provider"),
            "tsr_sha256": tsa.get("tsr_sha256"),
            "cash_mouth_contract_id": (cm_rec or {}).get("contract_id", ""),
        })

    manifest = {
        "ok": len(dossiers) >= 5 and all(bool((d.get("tsa_receipt") or {}).get("ok")) for d in dossiers),
        "schema_version": "ironhand-live-dossiers-manifest/1.0",
        "compiled_at_utc": utc_now_iso(),
        "dossiers_count": len(dossiers),
        "quantified_dossiers_count": sum(
            1 for d in dossiers if (d.get("economics") or {}).get("recoverable_gross_usd") is not None
        ),
        "tsa_verified_count": sum(1 for d in dossiers if (d.get("tsa_receipt") or {}).get("ok")),
        "pd005_verified_count": sum(1 for d in dossiers if d.get("pd005_invoice_ok")),
        "cash_mouth_synced_count": sum(1 for r in escrow_receipts if r.get("ok")),
        "sec232_oracle": sec232_oracle,
        "creem_checkout_urls": dict(checkout_urls or {}),
        "entries": manifest_entries,
    }
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    assert_sanitized_outbound(manifest_text, context="dossiers_manifest")
    (out_dir / "dossiers_manifest.json").write_text(manifest_text, encoding="utf-8")
    return {
        "manifest": manifest,
        "dossiers": dossiers,
        "escrow_receipts": escrow_receipts,
        "sec232_oracle": sec232_oracle,
    }
