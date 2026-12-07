"""Cleanroom B2B enrichment waterfall replacing Clay Enterprise credits via live public OSINT + Bazaar."""

from __future__ import annotations

import argparse
from fractions import Fraction
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request

from ..common import invoke_bazaar_card, sha256_jcs, utc_now_iso, validate_public_url

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp")
_MAIL_PROVIDERS: Tuple[Tuple[str, str], ...] = (
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("protection.outlook.com", "Microsoft 365"),
    ("mail.protection.outlook.com", "Microsoft 365"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("messagingengine.com", "Fastmail"),
    ("protonmail.ch", "Proton Mail"),
    ("amazonses.com", "Amazon SES"),
    ("zoho.com", "Zoho Mail"),
    ("icloud.com", "Apple iCloud"),
    ("improvmx.com", "ImprovMX"),
    ("cloudflare.net", "Cloudflare Email Routing"),
)

HttpJsonFetcher = Callable[[str, Dict[str, str], float], Tuple[int, Optional[Any]]]


def normalize_public_domain(raw_domain: str) -> str:
    """Validate and normalize a public domain or website URL (rejecting private/internal hosts)."""
    s = str(raw_domain or "").strip().lower()
    if not s:
        raise ValueError("domain is required")
    if "://" in s:
        parsed = urllib.parse.urlsplit(s)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    else:
        host = s.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or not _DOMAIN_RE.match(host):
        raise ValueError(f"Invalid public domain: {raw_domain!r}")
    if host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal domain suffix: {host!r}")
    # Also run SSRF validator syntax check
    validate_public_url(f"https://{host}/", resolve_dns=False)
    return host


def _default_http_json_fetch(url: str, headers: Dict[str, str], timeout_sec: float) -> Tuple[int, Optional[Any]]:
    clean_url = validate_public_url(url, resolve_dns=True)
    req_headers = {
        "User-Agent": "IronHandClayCleanroom/1.0 (+https://github.com/pjrpjr/ironhand-apex)",
        "Accept": "application/json",
    }
    req_headers.update(headers)
    req = urllib.request.Request(clean_url, headers=req_headers, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(524_288).decode("utf-8", errors="replace")
            try:
                return status, json.loads(raw)
            except ValueError:
                return status, None
    except urllib.error.HTTPError as exc:
        try:
            if exc.fp:
                exc.read(4096)
            return int(exc.code), None
        finally:
            exc.close()
    except Exception:
        return 0, None


def _doh_query(domain: str, rtype: str, fetcher: HttpJsonFetcher, timeout_sec: float) -> Tuple[List[str], Optional[str]]:
    q_dom = urllib.parse.quote(domain)
    q_type = urllib.parse.quote(rtype.upper())
    endpoints = (
        ("cloudflare-dns.com", f"https://cloudflare-dns.com/dns-query?name={q_dom}&type={q_type}", {"Accept": "application/dns-json"}),
        ("dns.google", f"https://dns.google/resolve?name={q_dom}&type={q_type}", {"Accept": "application/json"}),
    )
    for provider, url, hdrs in endpoints:
        status, doc = fetcher(url, hdrs, timeout_sec)
        if status == 200 and isinstance(doc, dict):
            answers = doc.get("Answer") or []
            values: List[str] = []
            for ans in answers:
                if isinstance(ans, dict) and ans.get("data"):
                    values.append(str(ans["data"]).strip())
            return values, provider
    return [], None


def _identify_mail_provider(mx_records: Sequence[str]) -> Optional[str]:
    joined = " ".join(mx_records).lower()
    for suffix, label in _MAIL_PROVIDERS:
        if suffix in joined:
            return label
    return "Custom / Self-Hosted MX" if mx_records else None


def _probe_dns_mx_posture(domain: str, fetcher: HttpJsonFetcher, timeout_sec: float) -> Dict[str, Any]:
    mx_raw, doh_provider = _doh_query(domain, "MX", fetcher, timeout_sec)
    txt_raw, txt_provider = _doh_query(domain, "TXT", fetcher, timeout_sec)
    dmarc_raw, _ = _doh_query(f"_dmarc.{domain}", "TXT", fetcher, timeout_sec)
    a_raw, _ = _doh_query(domain, "A", fetcher, timeout_sec)

    mx_hosts: List[str] = []
    for entry in mx_raw:
        parts = entry.split()
        host = parts[-1].rstrip(".").lower() if parts else ""
        if host and host != ".":
            mx_hosts.append(host)

    spf_records = [t.strip('"') for t in txt_raw if "v=spf1" in t.lower()]
    dmarc_records = [t.strip('"') for t in dmarc_raw if "v=dmarc1" in t.lower()]

    return {
        "source": doh_provider or txt_provider,
        "mx_deliverable": bool(mx_hosts) if (doh_provider is not None) else None,
        "mx_hosts": sorted(set(mx_hosts)) if mx_hosts else [],
        "mail_provider": _identify_mail_provider(mx_hosts),
        "spf_present": bool(spf_records) if (txt_provider is not None) else None,
        "spf_record": spf_records[0] if spf_records else None,
        "dmarc_present": bool(dmarc_records) if (doh_provider is not None) else None,
        "dmarc_record": dmarc_records[0] if dmarc_records else None,
        "a_records": a_raw[:8],
    }


def _extract_vcard_fn(entity: Dict[str, Any]) -> Optional[str]:
    vc = entity.get("vcardArray")
    if not (isinstance(vc, list) and len(vc) >= 2 and isinstance(vc[1], list)):
        return None
    for prop in vc[1]:
        if isinstance(prop, list) and len(prop) >= 4 and str(prop[0]).lower() in ("fn", "org"):
            val = str(prop[3] or "").strip()
            if val:
                return val
    return None


def _probe_rdap_intel(domain: str, fetcher: HttpJsonFetcher, timeout_sec: float) -> Dict[str, Any]:
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    status, doc = fetcher(url, {"Accept": "application/rdap+json, application/json"}, timeout_sec)
    if status != 200 or not isinstance(doc, dict):
        return {
            "ok": False,
            "http_status": status,
            "registrar": None,
            "registrant_org": None,
            "registered_at": None,
            "expires_at": None,
            "nameservers": [],
            "domain_status": [],
        }

    registered_at: Optional[str] = None
    expires_at: Optional[str] = None
    for ev in doc.get("events") or []:
        if not isinstance(ev, dict):
            continue
        act = str(ev.get("eventAction") or "").lower()
        dt = str(ev.get("eventDate") or "").strip() or None
        if act == "registration" and registered_at is None:
            registered_at = dt
        elif act == "expiration" and expires_at is None:
            expires_at = dt

    registrar: Optional[str] = None
    registrant_org: Optional[str] = None
    for ent in doc.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = {str(r).lower() for r in (ent.get("roles") or [])}
        label = _extract_vcard_fn(ent) or str(ent.get("handle") or "").strip() or None
        if "registrar" in roles and registrar is None:
            registrar = label
        if "registrant" in roles and registrant_org is None:
            registrant_org = label

    ns = [
        str(n.get("ldhName") or "").strip().lower()
        for n in (doc.get("nameservers") or [])
        if isinstance(n, dict) and n.get("ldhName")
    ]
    dstatus = [str(s) for s in (doc.get("status") or []) if str(s).strip()]

    return {
        "ok": True,
        "http_status": status,
        "registrar": registrar,
        "registrant_org": registrant_org,
        "registered_at": registered_at,
        "expires_at": expires_at,
        "nameservers": sorted(set(ns))[:8],
        "domain_status": dstatus[:8],
    }


def _probe_github_org_intel(
    org_hint: str,
    github_repo: str,
    fetcher: HttpJsonFetcher,
    timeout_sec: float,
) -> Dict[str, Any]:
    clean_org = re.sub(r"[^A-Za-z0-9-]", "", str(org_hint or "").strip())
    clean_repo = str(github_repo or "").strip()
    if clean_repo and "/" in clean_repo and not clean_org:
        clean_org = clean_repo.split("/", 1)[0]

    org_info: Dict[str, Any] = {
        "ok": False,
        "org_login": None,
        "display_name": None,
        "blog": None,
        "location": None,
        "public_email": None,
        "public_repos": None,
        "followers": None,
        "top_languages": [],
        "verified_commit_contacts": [],
    }
    gh_headers = {"Accept": "application/vnd.github+json"}

    if clean_org:
        st, doc = fetcher(f"https://api.github.com/orgs/{urllib.parse.quote(clean_org)}", gh_headers, timeout_sec)
        if st != 200 or not isinstance(doc, dict):
            st, doc = fetcher(f"https://api.github.com/users/{urllib.parse.quote(clean_org)}", gh_headers, timeout_sec)
        if st == 200 and isinstance(doc, dict) and doc.get("login"):
            org_info["ok"] = True
            org_info["org_login"] = str(doc.get("login"))
            org_info["display_name"] = str(doc.get("name") or "").strip() or None
            org_info["blog"] = str(doc.get("blog") or "").strip() or None
            org_info["location"] = str(doc.get("location") or "").strip() or None
            org_info["public_email"] = str(doc.get("email") or "").strip() or None
            org_info["public_repos"] = int(doc["public_repos"]) if doc.get("public_repos") is not None else None
            org_info["followers"] = int(doc["followers"]) if doc.get("followers") is not None else None

            rst, rdoc = fetcher(
                f"https://api.github.com/orgs/{urllib.parse.quote(clean_org)}/repos?sort=updated&per_page=5",
                gh_headers,
                timeout_sec,
            )
            if rst == 200 and isinstance(rdoc, list):
                langs = [str(r.get("language")) for r in rdoc if isinstance(r, dict) and r.get("language")]
                org_info["top_languages"] = list(dict.fromkeys(langs))[:6]

    if clean_repo and re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", clean_repo):
        cst, cdoc = fetcher(f"https://api.github.com/repos/{clean_repo}/commits?per_page=5", gh_headers, timeout_sec)
        if cst == 200 and isinstance(cdoc, list):
            seen_emails = set()
            contacts: List[Dict[str, Optional[str]]] = []
            for row in cdoc:
                if not isinstance(row, dict):
                    continue
                author = (row.get("commit") or {}).get("author") or {}
                name = str(author.get("name") or "").strip() or None
                raw_email = str(author.get("email") or "").strip().lower()
                email = raw_email if (raw_email and "noreply" not in raw_email and "@" in raw_email) else None
                key = (name, email)
                if (name or email) and key not in seen_emails:
                    seen_emails.add(key)
                    contacts.append({"name": name, "public_commit_email": email})
            org_info["verified_commit_contacts"] = contacts[:5]
            if contacts:
                org_info["ok"] = True

    return org_info


def _probe_hn_mentions(domain: str, fetcher: HttpJsonFetcher, timeout_sec: float) -> List[Dict[str, Any]]:
    q = urllib.parse.quote(domain)
    url = f"https://hn.algolia.com/api/v1/search_by_date?query={q}&tags=story&hitsPerPage=5"
    status, doc = fetcher(url, {}, timeout_sec)
    if status != 200 or not isinstance(doc, dict):
        return []
    signals: List[Dict[str, Any]] = []
    for row in doc.get("hits") or []:
        if not isinstance(row, dict):
            continue
        oid = str(row.get("objectID") or "").strip()
        title = str(row.get("title") or "").strip()
        if not oid or not title:
            continue
        signals.append(
            {
                "object_id": oid,
                "title": title,
                "points": row.get("points"),
                "num_comments": row.get("num_comments"),
                "hn_url": f"https://news.ycombinator.com/item?id={oid}",
                "created_at": str(row.get("created_at") or ""),
            }
        )
    return signals


def compute_exact_waterfall_economics(
    *,
    incumbent_credits_per_row: Optional[float] = None,
    incumbent_usd_per_credit: Optional[float] = None,
    annual_enrichment_rows: Optional[int] = None,
    cleanroom_bazaar_micros_spent: int = 0,
) -> Dict[str, Any]:
    """Exact-Fraction unit & annual cost comparison against observed Clay credit pricing (never fabricated)."""
    cleanroom_per_row_f = Fraction(max(0, int(cleanroom_bazaar_micros_spent)), 1_000_000)

    if (
        incumbent_credits_per_row is None
        or incumbent_usd_per_credit is None
        or float(incumbent_credits_per_row) <= 0
        or float(incumbent_usd_per_credit) <= 0
    ):
        return {
            "exact_math_basis": "fractions.Fraction",
            "incumbent_usd_per_row": None,
            "cleanroom_usd_per_row": round(float(cleanroom_per_row_f), 6),
            "cleanroom_usd_per_row_exact": f"{cleanroom_per_row_f.numerator}/{cleanroom_per_row_f.denominator}",
            "savings_usd_per_row": None,
            "cost_collapse_pct": None,
            "annual_enrichment_rows": int(annual_enrichment_rows) if annual_enrichment_rows else None,
            "annual_incumbent_usd": None,
            "annual_cleanroom_usd": None,
            "annual_savings_usd": None,
        }

    credits_f = Fraction(str(incumbent_credits_per_row))
    usd_per_cred_f = Fraction(str(incumbent_usd_per_credit))
    inc_per_row_f = credits_f * usd_per_cred_f
    saved_per_row_f = max(Fraction(0), inc_per_row_f - cleanroom_per_row_f)
    collapse_pct_f = (saved_per_row_f / inc_per_row_f * 100) if inc_per_row_f > 0 else Fraction(0)

    annual_inc: Optional[float] = None
    annual_clean: Optional[float] = None
    annual_saved: Optional[float] = None
    if annual_enrichment_rows is not None and int(annual_enrichment_rows) > 0:
        rows_f = Fraction(int(annual_enrichment_rows), 1)
        annual_inc = round(float(inc_per_row_f * rows_f), 2)
        annual_clean = round(float(cleanroom_per_row_f * rows_f), 2)
        annual_saved = round(float(saved_per_row_f * rows_f), 2)

    return {
        "exact_math_basis": "fractions.Fraction",
        "incumbent_usd_per_row": round(float(inc_per_row_f), 6),
        "incumbent_usd_per_row_exact": f"{inc_per_row_f.numerator}/{inc_per_row_f.denominator}",
        "cleanroom_usd_per_row": round(float(cleanroom_per_row_f), 6),
        "cleanroom_usd_per_row_exact": f"{cleanroom_per_row_f.numerator}/{cleanroom_per_row_f.denominator}",
        "savings_usd_per_row": round(float(saved_per_row_f), 6),
        "cost_collapse_pct": round(float(collapse_pct_f), 2),
        "annual_enrichment_rows": int(annual_enrichment_rows) if annual_enrichment_rows else None,
        "annual_incumbent_usd": annual_inc,
        "annual_cleanroom_usd": annual_clean,
        "annual_savings_usd": annual_saved,
    }


class ClayWaterfallStore:
    """Thread-safe SQLite WAL persistence for cleanroom B2B domain enrichments."""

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
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clay_enrichments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL,
                    mx_deliverable INTEGER,
                    mail_provider TEXT,
                    github_org TEXT,
                    verification_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    enriched_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_clay_domain ON clay_enrichments(domain, id)")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> "ClayWaterfallStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def save_enrichment(self, record: Dict[str, Any]) -> int:
        mx_val = record.get("mx_deliverable")
        mx_int = None if mx_val is None else (1 if mx_val else 0)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO clay_enrichments
                (domain, mx_deliverable, mail_provider, github_org, verification_sha256, payload_json, enriched_at_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(record.get("domain") or ""),
                    mx_int,
                    record.get("mail_provider"),
                    (record.get("github") or {}).get("org_login"),
                    str(record.get("verification_sha256") or ""),
                    json.dumps(record, ensure_ascii=False),
                    str(record.get("enriched_at_utc") or utc_now_iso()),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def list_enrichments(self, limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, domain, mx_deliverable, mail_provider, github_org, verification_sha256, enriched_at_utc "
                "FROM clay_enrichments ORDER BY id DESC LIMIT ?",
                (lim,),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["mx_deliverable"] = None if item["mx_deliverable"] is None else bool(item["mx_deliverable"])
            out.append(item)
        return out

    def stats(self) -> Dict[str, int]:
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM clay_enrichments").fetchone()[0])
            mx_ok = int(self._conn.execute("SELECT COUNT(*) FROM clay_enrichments WHERE mx_deliverable = 1").fetchone()[0])
            gh_ok = int(self._conn.execute("SELECT COUNT(*) FROM clay_enrichments WHERE github_org IS NOT NULL").fetchone()[0])
        return {"enrichments_total": total, "mx_deliverable_total": mx_ok, "github_verified_total": gh_ok}


def enrich_domain_waterfall(
    domain: str,
    *,
    github_org: str = "",
    github_repo: str = "",
    use_bazaar: bool = True,
    incumbent_credits_per_row: Optional[float] = None,
    incumbent_usd_per_credit: Optional[float] = None,
    annual_enrichment_rows: Optional[int] = None,
    store: Optional[ClayWaterfallStore] = None,
    timeout_sec: float = 10.0,
    http_json_fetcher: Optional[HttpJsonFetcher] = None,
) -> Dict[str, Any]:
    """Run real multi-stage cleanroom B2B enrichment waterfall (zero fabricated fields)."""
    clean_domain = normalize_public_domain(domain)
    fetcher = http_json_fetcher or _default_http_json_fetch
    inferred_org = github_org.strip() or clean_domain.split(".", 1)[0]

    dns_intel = _probe_dns_mx_posture(clean_domain, fetcher, timeout_sec)
    rdap_intel = _probe_rdap_intel(clean_domain, fetcher, timeout_sec)
    gh_intel = _probe_github_org_intel(inferred_org, github_repo, fetcher, timeout_sec)
    hn_mentions = _probe_hn_mentions(clean_domain, fetcher, timeout_sec)

    bazaar_witness: Dict[str, Any] = {"invoked": False, "ok": False}
    bazaar_micros_spent = 0
    if use_bazaar:
        bz_inputs: Dict[str, Any] = {"domain": clean_domain}
        if github_repo:
            bz_inputs["github_repo"] = github_repo
        bz_res = invoke_bazaar_card(
            "bazaar_people_verified_outreach_v2",
            bz_inputs,
            idem_key=f"ih-clay-{sha256_jcs({'d': clean_domain, 'r': github_repo})[:14]}",
            max_price_micros=250_000,
            timeout_sec=min(20.0, max(5.0, float(timeout_sec))),
        )
        out = bz_res.get("output") if isinstance(bz_res.get("output"), dict) else bz_res
        if isinstance(out, dict) and out.get("ok"):
            bazaar_witness = {
                "invoked": True,
                "ok": True,
                "card_id": "bazaar_people_verified_outreach_v2",
                "transport": bz_res.get("transport", "bazaar_https"),
                "run_id": bz_res.get("run_id", ""),
                "mx_deliverable": out.get("mx_deliverable"),
                "verification_sha256": out.get("verification_sha256"),
            }
            if bz_res.get("transport") != "runner_local" and bz_res.get("price_micros"):
                bazaar_micros_spent = int(bz_res["price_micros"])
        else:
            bazaar_witness = {
                "invoked": True,
                "ok": False,
                "card_id": "bazaar_people_verified_outreach_v2",
                "error": str(bz_res.get("error") or "unavailable"),
            }

    mx_deliverable = dns_intel["mx_deliverable"]
    if mx_deliverable is None and bazaar_witness.get("ok"):
        mx_deliverable = bazaar_witness.get("mx_deliverable")

    verified_sources: List[str] = []
    if dns_intel.get("source"):
        verified_sources.append(f"doh:{dns_intel['source']}")
    if rdap_intel.get("ok"):
        verified_sources.append("rdap.org")
    if gh_intel.get("ok"):
        verified_sources.append("api.github.com")
    if hn_mentions:
        verified_sources.append("hn.algolia.com")
    if bazaar_witness.get("ok"):
        verified_sources.append("bazaar:bazaar_people_verified_outreach_v2")

    cost_comparison = compute_exact_waterfall_economics(
        incumbent_credits_per_row=incumbent_credits_per_row,
        incumbent_usd_per_credit=incumbent_usd_per_credit,
        annual_enrichment_rows=annual_enrichment_rows,
        cleanroom_bazaar_micros_spent=bazaar_micros_spent,
    )

    result: Dict[str, Any] = {
        "ok": True,
        "schema_version": "ironhand-clay-waterfall/1.0",
        "enriched_at_utc": utc_now_iso(),
        "domain": clean_domain,
        "organization_name": gh_intel["display_name"] or rdap_intel["registrant_org"],
        "website_url": gh_intel["blog"] or f"https://{clean_domain}",
        "location": gh_intel["location"],
        "public_contact_email": gh_intel["public_email"],
        "mx_deliverable": mx_deliverable,
        "mail_provider": dns_intel["mail_provider"],
        "dns_posture": dns_intel,
        "rdap": rdap_intel,
        "github": gh_intel,
        "hn_mentions_count": len(hn_mentions),
        "hn_mentions": hn_mentions,
        "bazaar_witness": bazaar_witness,
        "verified_sources": verified_sources,
        "cost_comparison": cost_comparison,
    }
    result["verification_sha256"] = sha256_jcs(result)
    if store is not None:
        result["row_id"] = store.save_enrichment(result)
    return result


def make_clay_handler(
    store: ClayWaterfallStore,
    *,
    http_json_fetcher: Optional[HttpJsonFetcher] = None,
) -> type[BaseHTTPRequestHandler]:
    class ClayDropInHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-IronHand-Cleanroom", "clay-waterfall-dropin/1.0")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))

        def _read_json(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(max(0, n), 2_097_152)) if n > 0 else b"{}"
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("JSON body must be an object")
            return doc

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = urllib.parse.parse_qs(parsed.query)
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "service": "ironhand-clay-cleanroom",
                        "storage": "sqlite-wal",
                        "utc": utc_now_iso(),
                        **store.stats(),
                    },
                )
                return
            if path == "/v1/enrichments":
                limit = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"ok": True, "enrichments": store.list_enrichments(limit=limit)})
                return
            if path == "/metrics":
                st = store.stats()
                prom = (
                    "# HELP ironhand_clay_enrichments_total Total cleanroom B2B enrichments persisted.\n"
                    "# TYPE ironhand_clay_enrichments_total counter\n"
                    f"ironhand_clay_enrichments_total {st['enrichments_total']}\n"
                    "# HELP ironhand_clay_mx_deliverable_total Domains with live verified MX records.\n"
                    "# TYPE ironhand_clay_mx_deliverable_total counter\n"
                    f"ironhand_clay_mx_deliverable_total {st['mx_deliverable_total']}\n"
                    "# HELP ironhand_clay_github_verified_total Domains with verified public GitHub orgs.\n"
                    "# TYPE ironhand_clay_github_verified_total counter\n"
                    f"ironhand_clay_github_verified_total {st['github_verified_total']}\n"
                )
                self._send(200, prom.encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"invalid_json:{exc}"})
                return

            try:
                if path in ("/v1/enrich", "/v1/clay/ingest"):
                    raw_dom = str(body.get("domain") or body.get("company_domain") or body.get("website") or "")
                    res = enrich_domain_waterfall(
                        raw_dom,
                        github_org=str(body.get("github_org") or ""),
                        github_repo=str(body.get("github_repo") or ""),
                        use_bazaar=bool(body.get("use_bazaar", False)),
                        incumbent_credits_per_row=body.get("incumbent_credits_per_row"),
                        incumbent_usd_per_credit=body.get("incumbent_usd_per_credit"),
                        annual_enrichment_rows=body.get("annual_enrichment_rows"),
                        store=store,
                        http_json_fetcher=http_json_fetcher,
                    )
                    self._send_json(200, res)
                    return

                if path == "/v1/waterfall/batch":
                    raw_domains = body.get("domains") or []
                    if not isinstance(raw_domains, list) or not raw_domains:
                        raise ValueError("domains must be a non-empty list")
                    results: List[Dict[str, Any]] = []
                    for item in raw_domains[:25]:
                        if isinstance(item, dict):
                            dom = str(item.get("domain") or item.get("company_domain") or "")
                            org = str(item.get("github_org") or "")
                            repo = str(item.get("github_repo") or "")
                        else:
                            dom, org, repo = str(item), "", ""
                        results.append(
                            enrich_domain_waterfall(
                                dom,
                                github_org=org,
                                github_repo=repo,
                                use_bazaar=bool(body.get("use_bazaar", False)),
                                incumbent_credits_per_row=body.get("incumbent_credits_per_row"),
                                incumbent_usd_per_credit=body.get("incumbent_usd_per_credit"),
                                annual_enrichment_rows=body.get("annual_enrichment_rows"),
                                store=store,
                                http_json_fetcher=http_json_fetcher,
                            )
                        )
                    self._send_json(200, {"ok": True, "count": len(results), "results": results})
                    return

                self._send_json(404, {"ok": False, "error": "not_found"})
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return ClayDropInHandler


def create_clay_server(
    store: ClayWaterfallStore,
    *,
    host: str = "0.0.0.0",
    port: int = 0,
    http_json_fetcher: Optional[HttpJsonFetcher] = None,
) -> ThreadingHTTPServer:
    """Create a live ThreadingHTTPServer serving Clay cleanroom waterfall enrichment endpoints."""
    return ThreadingHTTPServer((host, int(port)), make_clay_handler(store, http_json_fetcher=http_json_fetcher))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="IronHand Cleanroom Clay Waterfall Drop-In Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8127")))
    ap.add_argument("--db", default=os.environ.get("IRONHAND_CLAY_DB", "./clay_cleanroom.sqlite3"))
    args = ap.parse_args(list(argv) if argv is not None else None)

    store = ClayWaterfallStore(Path(args.db))
    srv = create_clay_server(store, host=args.host, port=args.port)
    try:
        srv.serve_forever()
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
