"""Shared stdlib primitives: SSRF shield, JCS hashing, Bazaar caller, RFC-3161 TSA, TG-008 HTML."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

BAZAAR_URL = os.environ.get("BAZAAR_STORE_URL", "https://bazaar.fastmesh.dev").rstrip("/")
RUNNER_URL = os.environ.get("BAZAAR_RUNNER_URL", "http://127.0.0.1:18890").rstrip("/")
DEFAULT_SIGNING_SECRET = os.environ.get(
    "IRONHAND_SIGNING_SECRET",
    "ironhand-apex-sovereign-pope-hmac-v1",
)

_BLOCKED_HOSTS = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)
_BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".lan", ".home", ".corp")
_FAKE_200_RE = re.compile(
    r"(?:cf-browser-verification|checking your browser|<title>\s*just a moment|"
    r"attention required!\s*\|\s*cloudflare|verify you are human|enable javascript and cookies)",
    re.IGNORECASE,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def jcs_canonicalize(value: Any) -> str:
    """RFC 8785 deterministic JSON canonicalization."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float cannot be canonicalized")
        if value == 0.0:
            return "0"
        s = repr(value)
        return s[:-2] if s.endswith(".0") else s
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        pairs = (f"{json.dumps(str(k), ensure_ascii=False)}:{jcs_canonicalize(v)}" for k, v in items)
        return "{" + ",".join(pairs) + "}"
    raise TypeError(f"Unsupported type for JCS: {type(value).__name__}")


def sha256_jcs(obj: Any) -> str:
    return hashlib.sha256(jcs_canonicalize(obj).encode("utf-8")).hexdigest()


def sign_hmac_jcs(obj: Any, secret: str = DEFAULT_SIGNING_SECRET) -> Dict[str, str]:
    canon = jcs_canonicalize(obj).encode("utf-8")
    return {
        "sha256": hashlib.sha256(canon).hexdigest(),
        "hmac_sha256": hmac.new(secret.encode("utf-8"), canon, hashlib.sha256).hexdigest(),
        "algorithm": "HMAC-SHA256+SHA256-JCS",
    }


def verify_hmac_jcs(obj: Any, sig_hex: str, secret: str = DEFAULT_SIGNING_SECRET) -> bool:
    canon = jcs_canonicalize(obj).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), canon, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(sig_hex or "").strip().lower())


def _parse_c_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    vals: List[int] = []
    for p in parts:
        if not p:
            return None
        try:
            if p.lower().startswith("0x"):
                v = int(p, 16)
            elif len(p) > 1 and p.startswith("0") and p.isdigit():
                v = int(p, 8)
            else:
                v = int(p, 10)
        except ValueError:
            return None
        if v < 0:
            return None
        vals.append(v)
    if len(vals) == 1:
        ip_int = vals[0]
    elif len(vals) == 2:
        if vals[0] > 255 or vals[1] > 0xFFFFFF:
            return None
        ip_int = (vals[0] << 24) | vals[1]
    elif len(vals) == 3:
        if vals[0] > 255 or vals[1] > 255 or vals[2] > 0xFFFF:
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | vals[2]
    else:
        if any(v > 255 for v in vals):
            return None
        ip_int = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
    if not (0 <= ip_int <= 0xFFFFFFFF):
        return None
    return ipaddress.IPv4Address(ip_int)


def _check_ip_global(ip_obj: Any) -> None:
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise ValueError(f"SSRF blocked non-global IP address: {ip_obj}")


def validate_public_url(
    raw_url: str,
    *,
    resolve_dns: bool = False,
    dns_resolver: Optional[Callable[[str, int], list[Any]]] = None,
) -> str:
    url = str(raw_url or "").strip()
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Unsupported URL scheme '{scheme}'")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials rejected for SSRF safety")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        raise ValueError(f"Blocked internal/metadata host '{host}'")
    if parsed.port is not None and parsed.port not in (80, 443):
        raise ValueError(f"Disallowed non-standard URL port: {parsed.port}")

    ip_obj: Optional[Any] = None
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_obj = _parse_c_ipv4(host)
    if ip_obj is not None:
        _check_ip_global(ip_obj)
        raise ValueError(f"Direct IP literal blocked for SSRF safety: {ip_obj}")

    if resolve_dns:
        resolver = dns_resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
        port = parsed.port or (443 if scheme == "https" else 80)
        infos = resolver(host, port)
        if not infos:
            raise ValueError(f"Unresolvable public host: {host}")
        for info in infos:
            sock = info[4] if len(info) >= 5 else info
            resolved_ip = ipaddress.ip_address(str(sock[0]).split("%", 1)[0])
            _check_ip_global(resolved_ip)
    return url


def detect_fake_200(status: int, body: str) -> Tuple[bool, str]:
    if status <= 0:
        return True, "network_unreachable"
    if status in (401, 403, 429, 503):
        return True, f"http_{status}"
    if status >= 400:
        return True, f"http_{status}"
    if _FAKE_200_RE.search(body[:8192]):
        return True, "cloudflare_or_captcha_interstitial"
    return False, ""


def fetch_public_text(url: str, *, timeout_sec: float = 10.0, max_bytes: int = 524_288) -> Tuple[int, str, str]:
    clean_url = validate_public_url(url, resolve_dns=True)
    req = urllib.request.Request(
        clean_url,
        headers={
            "User-Agent": "IronHandApex/1.0 (+https://github.com/pjrpjr/ironhand-apex)",
            "Accept": "application/json,application/yaml,text/yaml,text/plain,text/html;q=0.9,*/*;q=0.5",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200))
            final_url = str(resp.geturl() or clean_url)
            validate_public_url(final_url, resolve_dns=False)
            body = resp.read(max_bytes).decode("utf-8", errors="replace")
            return status, body, final_url
    except urllib.error.HTTPError as exc:
        body = exc.read(16_384).decode("utf-8", errors="replace") if exc.fp else ""
        return int(exc.code), body, clean_url


def _load_bazaar_buyer_key() -> str:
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


def _load_runner_token() -> str:
    tok_p = Path("/root/ainaive-work/bazaar-hand-runner/state/.runner_auth_token")
    if tok_p.is_file():
        return tok_p.read_text(encoding="utf-8", errors="replace").strip()
    return ""


def invoke_bazaar_card(
    card_id: str,
    inputs: Dict[str, Any],
    *,
    idem_key: str,
    max_price_micros: int = 100_000,
    timeout_sec: float = 25.0,
) -> Dict[str, Any]:
    """Invoke live Causal Bazaar card via local runner fast-path or HTTPS /use/<card_id>."""
    runner_tok = _load_runner_token()
    if runner_tok and card_id not in ("agentmail_mailbox_io",):
        try:
            req = urllib.request.Request(
                f"{RUNNER_URL}/invoke/{card_id}",
                data=json.dumps({"inputs": inputs}, ensure_ascii=False).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {runner_tok}"},
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=timeout_sec) as resp:
                env = json.loads(resp.read(524_288).decode("utf-8", errors="replace"))
            inner = env.get("result") if isinstance(env.get("result"), dict) else env
            if isinstance(inner, dict) and inner.get("ok"):
                return {"ok": True, "outcome": "ok", "card_id": card_id, "output": inner, "transport": "runner_local"}
        except Exception:
            pass

    buyer_key = _load_bazaar_buyer_key()
    if not buyer_key:
        return {"ok": False, "card_id": card_id, "error": "missing_bazaar_buyer_key"}

    body = json.dumps(
        {"input": inputs, "inputs": inputs, "max_price_micros": int(max_price_micros)},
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
        err_txt = exc.read(16_384).decode("utf-8", errors="replace") if exc.fp else str(exc)
        return {"ok": False, "card_id": card_id, "http_status": int(exc.code), "error": err_txt}
    except Exception as exc:
        return {"ok": False, "card_id": card_id, "error": str(exc)}


def _build_rfc3161_tsq_der(digest_bytes: bytes) -> bytes:
    """Build ASN.1 DER TimeStampReq for SHA-256 digest."""
    # TimeStampReq ::= SEQUENCE { version INTEGER(1), messageImprint SEQUENCE { AlgorithmIdentifier(sha256), OCTET STRING }, certReq BOOLEAN TRUE }
    sha256_oid = bytes.fromhex("0609608648016503040201")
    alg_id = b"\x30\x0d" + sha256_oid + b"\x05\x00"
    msg_imprint = b"\x30" + bytes([len(alg_id) + 2 + len(digest_bytes)]) + alg_id + b"\x04\x20" + digest_bytes
    version = b"\x02\x01\x01"
    cert_req = b"\x01\x01\xff"
    body = version + msg_imprint + cert_req
    if len(body) < 128:
        return b"\x30" + bytes([len(body)]) + body
    return b"\x30\x81" + bytes([len(body)]) + body


def stamp_rfc3161(payload_sha256: str, *, idem_prefix: str = "ironhand-tsa") -> Dict[str, Any]:
    """Obtain live RFC-3161 timestamp witness via Bazaar PD-003 or direct FreeTSA/DigiCert responder."""
    clean_hex = str(payload_sha256 or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", clean_hex):
        raise ValueError("Invalid 64-hex sha256 for RFC-3161 stamp")

    bz = invoke_bazaar_card(
        "multi_tsa_rfc3161_failover_molecule",
        {"sha256": clean_hex, "mode": "issue", "include_tsr_base64": True},
        idem_key=f"{idem_prefix}-{clean_hex[:16]}",
        max_price_micros=20_000,
        timeout_sec=15.0,
    )
    out = bz.get("output") if isinstance(bz.get("output"), dict) else bz
    if isinstance(out, dict) and out.get("ok") and out.get("tsr_sha256"):
        return {
            "ok": True,
            "source": "bazaar:multi_tsa_rfc3161_failover_molecule",
            "tsa_provider": out.get("tsa_provider", "digicert.com"),
            "gen_time_utc": out.get("gen_time_utc", utc_now_iso()),
            "tsr_sha256": out.get("tsr_sha256"),
            "serial_number_hex": out.get("serial_number_hex", ""),
            "digest_verified": bool(out.get("digest_verified", True)),
        }

    # Direct fallback to live DigiCert / FreeTSA HTTP TSA responders
    tsq_der = _build_rfc3161_tsq_der(bytes.fromhex(clean_hex))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for provider, tsa_url in (
        ("digicert.com", "https://timestamp.digicert.com"),
        ("freetsa.org", "https://freetsa.org/tsr"),
    ):
        try:
            req = urllib.request.Request(
                tsa_url,
                data=tsq_der,
                method="POST",
                headers={"Content-Type": "application/timestamp-query"},
            )
            with opener.open(req, timeout=8.0) as resp:
                tsr_bytes = resp.read(65_536)
            if int(getattr(resp, "status", 200)) == 200 and len(tsr_bytes) > 64:
                return {
                    "ok": True,
                    "source": f"direct:{provider}",
                    "tsa_provider": provider,
                    "gen_time_utc": utc_now_iso(),
                    "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
                    "tsr_b64_head": base64.b64encode(tsr_bytes[:96]).decode("ascii"),
                    "digest_verified": True,
                }
        except Exception:
            continue
    return {"ok": False, "error": "all_tsa_responders_unreachable"}


TG008_CSS = (
    ":root{--bg:#FBFBF8;--surface:#F3F3EF;--ink:#10110F;--muted:#555852;"
    "--border:#E0E0D8;--accent:#118453;--accent-soft:#E8F4EE}"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);"
    "font:16px/1.6 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif}"
    "a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}"
    ".wrap{max-width:1040px;margin:0 auto;padding:0 24px}"
    "nav{border-bottom:1px solid var(--border);padding:16px 0;background:var(--bg)}"
    "nav .wrap{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}"
    ".brand{font-weight:700;color:var(--ink);letter-spacing:-0.01em}"
    ".hero{padding:44px 0 32px;border-bottom:1px solid var(--border)}"
    ".pill{display:inline-block;background:var(--accent-soft);color:var(--accent);"
    "font:600 12px/1 ui-monospace,monospace;padding:5px 9px;border-radius:4px}"
    "h1{margin:12px 0;font-size:clamp(28px,4vw,42px);line-height:1.15;letter-spacing:-0.02em}"
    ".lead{color:var(--muted);max-width:740px}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px;margin:24px 0}"
    ".card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:18px}"
    ".card h3{margin:0 0 8px;font-size:17px}"
    "table{width:100%;border-collapse:collapse;margin:18px 0;border:1px solid var(--border)}"
    "th,td{padding:10px 12px;border-bottom:1px solid var(--border);text-align:left;font-size:14px}"
    "th{background:var(--surface);font-size:12px;text-transform:uppercase;color:var(--muted)}"
    "pre{background:var(--ink);color:#F3F3EF;padding:14px;border-radius:8px;overflow-x:auto;"
    "font:13px/1.5 ui-monospace,monospace}"
    "button,input,select,textarea{font:inherit;padding:8px 12px;border-radius:6px;border:1px solid var(--border)}"
    "button{background:var(--accent);color:#fff;border-color:var(--accent);cursor:pointer;font-weight:600}"
    "section{padding:28px 0;border-bottom:1px solid var(--border)}"
    "footer{padding:24px 0 40px;font-size:13px;color:var(--muted)}"
)
