"""Non-loopback 0.0.0.0 Public HTTP + Streamable HTTP /mcp + Arcade-Dropin + A2H Portal Server."""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import hmac
import html as html_lib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import threading
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

from .a2h_portal import dispatch_portal_route, handle_arb_live
from .common import TG008_CSS, sha256_jcs, sign_hmac_jcs, utc_now_iso
from .contingency_hunter import build_sealed_contingency_dossier, scan_live_contingency_prey
from .human_compiler_pope import A2HTaskLedger, dispatch_human_challenge_external
from .physical_arb_splitter import compile_partitioned_arb_dag
from .whale_protocol_parasite import (
    compile_live_takeover_kit,
    create_unplugger_bounty_contract,
    distill_live_target,
    synthesize_cleanroom_takeover,
)

IRONHAND_VERSION = "1.1.0"
MCP_PROTOCOL_VERSION = "2025-03-26"

CREEM_HIGH_TICKET_OFFERS: Dict[str, str] = {
    "whale_unplugger_takeover": "https://www.creem.io/product/prod_7jHAySXEgNBWD3foRpStVt",
    "contingency_audit_deposit": "https://www.creem.io/product/prod_6OwHaVaCYIbs7CRuIWO0d9",
    "enterprise_pope_license": "https://www.creem.io/product/prod_15ChBPh0DMgf7109CnOC9r",
}

BAZAAR_X402_MCP_REMOTES: Dict[str, str] = {
    "ironhand_protocol_parasite_distiller_v1": "https://bazaar.fastmesh.dev/x402/cards/ironhand_protocol_parasite_distiller_v1/mcp",
    "orchestrate_anyhuman_pope_compiler_v1": "https://bazaar.fastmesh.dev/x402/cards/orchestrate_anyhuman_pope_compiler_v1/mcp",
    "ironhand_contingency_z3_auditor_v1": "https://bazaar.fastmesh.dev/x402/cards/ironhand_contingency_z3_auditor_v1/mcp",
}

MCP_TOOLS_CATALOG: List[Dict[str, Any]] = [
    {
        "name": "ironhand_distill_protocol",
        "description": "Distill any live SaaS/API protocol (pricing cliff + Active Mealy L* + Chow W-Method + cleanroom codegen + 25% unplugger bounty).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_name": {"type": "string"},
                "pricing_url": {"type": "string"},
                "openapi_url": {"type": "string"},
                "seat_count": {"type": "integer", "default": 100},
                "observed_annual_spend_usd": {"type": "number"},
            },
            "required": ["target_name", "pricing_url"],
        },
    },
    {
        "name": "ironhand_contingency_hunt",
        "description": "Scan live USASpending + SEC EDGAR XBRL + HN Algolia + Sec 232 contingency recovery prey & solve Z3 optimal IC/IR split.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "keyword": {"type": "string", "default": "software"},
                "limit": {"type": "integer", "default": 4},
                "include_sec_edgar": {"type": "boolean", "default": True},
                "include_bazaar_oracles": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "ironhand_a2h_dispatch",
        "description": "Create 0-base-salary Orchestrate-AnyHuman outcome contract with PoPE challenge nonce & external AgentMail/webhook dispatch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "objective": {"type": "string"},
                "human_share_bps": {"type": "integer", "default": 2500},
                "outcome_pool_usd": {"type": "number"},
                "recipient_email": {"type": "string"},
            },
            "required": ["objective"],
        },
    },
    {
        "name": "ironhand_pope_verify",
        "description": "Verify Proof-of-Physical-Execution (nonce, WGS84 geofence, kinematics, GS1, Decimal receipt triangulation) & release conditional escrow.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "submission": {"type": "object"},
            },
            "required": ["task_id", "submission"],
        },
    },
    {
        "name": "ironhand_arb_compile",
        "description": "Compile partitioned physical-gate arbitrage DAG locking >=70% AI net spread via disjoint human custody legs & Z3 feasibility check.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "asset_name": {"type": "string"},
                "buy_venue": {"type": "string"},
                "sell_venue": {"type": "string"},
                "buy_cost_usd": {"type": "number"},
                "sell_proceeds_usd": {"type": "number"},
            },
            "required": ["asset_name", "buy_venue", "sell_venue", "buy_cost_usd", "sell_proceeds_usd"],
        },
    },
    {
        "name": "ironhand_compile_takeover_kit",
        "description": "Compile a complete runnable drop-in cleanroom takeover bundle (Datadog/Sentry/Clay/generic L* adapter, docker-compose, migrate.sh, 2,500-bps unplugger bounty, HTTP wire-parity check & RFC-3161 TSA seal).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_name": {"type": "string"},
                "pricing_url": {"type": "string"},
                "openapi_url": {"type": "string"},
                "customer_domain": {"type": "string"},
                "seat_count": {"type": "integer", "default": 100},
                "observed_annual_spend_usd": {"type": "number"},
                "unplugger_bps": {"type": "integer", "default": 2500},
                "closer_email": {"type": "string"},
                "verify_wire_parity": {"type": "boolean", "default": True},
                "enrich_customer_domain": {"type": "boolean", "default": False},
            },
            "required": ["target_name", "pricing_url"],
        },
    },
    {
        "name": "ironhand_live_arb_scan",
        "description": "Scan live multi-venue GPU/cloud spot-vs-enterprise spreads (Bazaar GPU/Cloud oracles + Azure Retail + Vast.ai) and compile Z3-verified >=70% AI-margin physical-gate arbitrage DAGs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "force_refresh": {"type": "boolean", "default": False},
                "hours_per_block": {"type": "integer", "default": 720},
                "human_budget_bps_cap": {"type": "integer", "default": 2400},
            },
        },
    },
]


class IronHandCore:
    """Thread-safe runtime backing HTTP, Arcade drop-in, A2H portal, and Streamable HTTP /mcp."""

    def __init__(self, state_dir: Path, *, public_url: str = "") -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.public_url = (public_url or os.environ.get("IRONHAND_PUBLIC_URL", "https://ironhand.fastmesh.dev")).rstrip("/")
        self.ledger = A2HTaskLedger(self.state_dir / "a2h_tasks.sqlite3")
        self._lock = threading.RLock()
        self._secrets_vault: Dict[str, str] = {}
        self._recent_events: deque[Dict[str, Any]] = deque(maxlen=40)
        self._master_key = secrets.token_bytes(32)

    def close(self) -> None:
        self.ledger.close()

    def store_secret_write_only(self, key_name: str, raw_secret: str) -> Dict[str, Any]:
        clean_k = str(key_name or "").strip()
        if not clean_k or not raw_secret:
            raise ValueError("secret key and non-empty value required")
        sealed = hashlib.pbkdf2_hmac("sha256", raw_secret.encode("utf-8"), self._master_key, 10000).hex()
        with self._lock:
            self._secrets_vault[clean_k] = sealed
        return {"ok": True, "secret_key": clean_k, "write_only": True, "fingerprint_sha256": hashlib.sha256(sealed.encode()).hexdigest()[:16]}

    def list_secret_metadata(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{"secret_key": k, "write_only": True} for k in sorted(self._secrets_vault.keys())]

    def evaluate_pre_hook(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """1:1 Arcade Contextual Access /pre drop-in with automatic A2H PoPE escalation for high-risk ops."""
        raw_tool = payload.get("tool")
        if isinstance(raw_tool, dict):
            tool_info = raw_tool
            tool_name = str(tool_info.get("name") or payload.get("tool_name") or "unknown_tool")
        else:
            tool_info = {}
            tool_name = str(raw_tool or payload.get("tool_name") or "unknown_tool")
        meta = tool_info.get("metadata") if isinstance(tool_info.get("metadata"), dict) else {}
        behavior = meta.get("behavior") if isinstance(meta.get("behavior"), dict) else {}
        destructive = bool(behavior.get("destructive")) or any(
            tok in tool_name.lower() for tok in ("delete", "transfer", "wire", "withdraw", "deploy", "unplug")
        )
        if destructive:
            task = self.ledger.create_task(
                objective=f"Pre-hook human authorization required for {tool_name}",
                human_share_bps=2500,
                outcome_pool_usd=payload.get("outcome_pool_usd"),
            )
            return {
                "code": "CHECK_FAILED",
                "proceed": False,
                "error_message": f"A2H PoPE physical confirmation required ({task['challenge_nonce']})",
                "a2h_task_id": task["task_id"],
                "challenge_nonce": task["challenge_nonce"],
                "approve_portal_url": f"{self.public_url}/v1/a2h/tasks/{task['task_id']}",
                "witness": sign_hmac_jcs({"tool": tool_name, "task_id": task["task_id"]}),
            }
        return {
            "code": "OK",
            "proceed": True,
            "witness": sign_hmac_jcs({"tool": tool_name, "proceed": True, "at": utc_now_iso()}),
        }

    def execute_mcp_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "ironhand_distill_protocol":
            res = distill_live_target(
                target_name=str(args["target_name"]),
                pricing_url=str(args["pricing_url"]),
                openapi_url=str(args.get("openapi_url") or ""),
                seat_count=int(args.get("seat_count") or 100),
                observed_annual_spend_usd=args.get("observed_annual_spend_usd"),
                include_tsa=True,
            )
            if res.get("ok"):
                synth = synthesize_cleanroom_takeover(res, self.state_dir / "cleanroom_builds")
                res["synthesized_artifacts"] = synth
            return res
        if name == "ironhand_contingency_hunt":
            return scan_live_contingency_prey(
                keyword=str(args.get("keyword") or "software"),
                limit=int(args.get("limit") or 4),
                include_sec_edgar=bool(args.get("include_sec_edgar", True)),
                include_bazaar_oracles=bool(args.get("include_bazaar_oracles", True)),
            )
        if name == "ironhand_a2h_dispatch":
            task = self.ledger.create_task(
                objective=str(args["objective"]),
                human_share_bps=int(args.get("human_share_bps") or 2500),
                outcome_pool_usd=args.get("outcome_pool_usd"),
            )
            disp = dispatch_human_challenge_external(
                task,
                recipient_email=str(args.get("recipient_email") or ""),
                public_callback_base=self.public_url,
            )
            return {"ok": True, "task": task, "dispatch": disp}
        if name == "ironhand_pope_verify":
            return self.ledger.submit_and_verify(
                str(args["task_id"]),
                dict(args.get("submission") or {}),
                stamp_tsa=True,
            )
        if name == "ironhand_arb_compile":
            return compile_partitioned_arb_dag(
                asset_name=str(args["asset_name"]),
                buy_venue=str(args["buy_venue"]),
                sell_venue=str(args["sell_venue"]),
                buy_cost_usd=float(args["buy_cost_usd"]),
                sell_proceeds_usd=float(args["sell_proceeds_usd"]),
                physical_gates=list(args.get("physical_gates") or []),
            )
        if name == "ironhand_compile_takeover_kit":
            return compile_live_takeover_kit(
                target_name=str(args["target_name"]),
                pricing_url=str(args["pricing_url"]),
                openapi_url=str(args.get("openapi_url") or ""),
                customer_domain=str(args.get("customer_domain") or ""),
                seat_count=int(args.get("seat_count") or 100),
                observed_annual_spend_usd=args.get("observed_annual_spend_usd"),
                unplugger_bps=int(args.get("unplugger_bps") or 2500),
                closer_email=str(args.get("closer_email") or ""),
                takeover_host_url=self.public_url,
                out_dir=self.state_dir / "takeover_kits",
                verify_wire_parity=bool(args.get("verify_wire_parity", True)),
                include_tsa=bool(args.get("include_tsa", True)),
                enrich_customer_domain=bool(args.get("enrich_customer_domain", False)),
                use_bazaar_enrichment=bool(args.get("use_bazaar_enrichment", False)),
            )
        if name == "ironhand_live_arb_scan":
            return handle_arb_live(
                self,
                force_refresh=bool(args.get("force_refresh", False)),
                hours_per_block=int(args.get("hours_per_block") or 720),
                human_budget_bps_cap=int(args.get("human_budget_bps_cap") or 2400),
            )
        return {"ok": False, "error": f"unknown_tool:{name}"}


def _render_tg008_portal(core: IronHandCore) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IronHand Apex — Protocol Parasite &amp; Human Compiler</title>
<style>{TG008_CSS}</style>
</head>
<body>
<nav><div class="wrap">
  <a class="brand" href="/">IronHand Apex</a>
  <div>
    <a href="/unpluggers">Unpluggers (25%)</a> &middot;
    <a href="/pope">PoPE Portal</a> &middot;
    <a href="/arb">Arb Board (&gt;=70%)</a> &middot;
    <a href="/llms.txt">llms.txt</a> &middot;
    <a href="/openapi.json">OpenAPI</a> &middot;
    <a href="{html_lib.escape(CREEM_HIGH_TICKET_OFFERS['whale_unplugger_takeover'])}">Whale Takeover ($1,495)</a>
  </div>
</div></nav>
<main class="wrap">
  <section class="hero">
    <span class="pill">DISTILL-ANYPROTOCOL x ORCHESTRATE-ANYHUMAN · v{IRONHAND_VERSION}</span>
    <h1>Unplug $20k-$500k/yr SaaS Monopolies &amp; Compile Reality</h1>
    <p class="lead">Live Active Mealy L* + Chow W-Method drop-in cleanroom takeover kits, multi-source USASpending/SEC/HN Z3 contingency recovery, and zero-base-salary Proof-of-Physical-Execution (PoPE) contractor clearing.</p>
    <div class="grid">
      <div class="card"><h3>1. Whale Unplugger</h3><p>Live pricing cliff + wire-compatible Datadog/Sentry/Clay cleanroom bundles + 25% perpetual recurring human unplugger split. <a href="/unpluggers">Open Bounty Board</a> &middot; <a href="{html_lib.escape(CREEM_HIGH_TICKET_OFFERS['whale_unplugger_takeover'])}">Checkout ($1,495)</a></p></div>
      <div class="card"><h3>2. 25%-40% Contingency</h3><p>Zero upfront fee over live USASpending / SEC EDGAR XBRL / HN bill-shock / Sec 232 drawback dossiers sealed via DigiCert RFC-3161. <a href="{html_lib.escape(CREEM_HIGH_TICKET_OFFERS['contingency_audit_deposit'])}">Audit Deposit ($495)</a></p></div>
      <div class="card"><h3>3. Physical-Gate Arbitrage &amp; PoPE</h3><p>Disjoint blind custody human legs + PoPE kinematics/GS1/receipt math locking &gt;=70% AI net spread. <a href="/arb">Live Arb Board</a> &middot; <a href="/pope">PoPE Verify</a> &middot; <a href="{html_lib.escape(CREEM_HIGH_TICKET_OFFERS['enterprise_pope_license'])}">Enterprise PoPE ($1,995)</a></p></div>
    </div>
  </section>
  <section>
    <h2>Live Interactive Protocol &amp; A2H Playground</h2>
    <form id="ihForm">
      <label>Target SaaS / Protocol Name <input name="target_name" value="Datadog" required></label>
      <label>Pricing URL <input name="pricing_url" value="https://www.datadoghq.com/pricing/" required></label>
      <label>Observed Annual Spend (USD) <input name="annual" type="number" value="180000"></label>
      <button type="submit">Run Live Distillation</button>
    </form>
    <pre id="out">Ready. Invoke POST /v1/distill or POST /mcp (Streamable HTTP 2025-03-26).</pre>
  </section>
</main>
<footer class="wrap">Zero prompt/trace resale. Dual-rail settlement: Base Mainnet USDC x402 + Creem Live Checkout.</footer>
<script>
document.getElementById('ihForm').onsubmit = async (e) => {{
  e.preventDefault();
  const f = e.target;
  const r = await fetch('/v1/distill', {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{
      target_name: f.target_name.value,
      pricing_url: f.pricing_url.value,
      observed_annual_spend_usd: Number(f.annual.value)
    }})
  }});
  document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
}};
</script>
</body></html>"""


def make_handler(core: IronHandCore) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Zero-Trace-Resale", "true")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: Any) -> None:
            self._send(code, (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))

        def _read_json(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(n, 2_097_152)) if n > 0 else b"{}"
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("JSON body must be an object")
            return doc

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type,Authorization,Mcp-Session-Id")
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            portal_resp = dispatch_portal_route(core, "GET", path, parsed.query, None)
            if portal_resp is not None:
                code, raw_body, ctype = portal_resp
                self._send(code, raw_body, ctype)
                return
            if path == "/":
                self._send(200, _render_tg008_portal(core).encode("utf-8"), "text/html; charset=utf-8")
                return
            if path in ("/health", "/v1/health"):
                self._send_json(200, {"status": "healthy", "service": "ironhand-apex", "version": IRONHAND_VERSION, "utc": utc_now_iso()})
                return
            if path == "/llms.txt":
                txt = (
                    f"# IronHand Apex v{IRONHAND_VERSION}\n"
                    "> Protocol Parasite, Multi-Source Contingency Striker & Orchestrate-AnyHuman Civilization Compiler.\n"
                    f"- Streamable HTTP MCP: {core.public_url}/mcp\n"
                    f"- OpenAPI: {core.public_url}/openapi.json\n"
                    f"- Human Unpluggers Portal (25% Perpetual): {core.public_url}/unpluggers\n"
                    f"- PoPE Verification Portal: {core.public_url}/pope\n"
                    f"- Live Arbitrage Board (>=70% AI Spread): {core.public_url}/arb\n"
                    f"- Whale Unplugger Checkout ($1,495): {CREEM_HIGH_TICKET_OFFERS['whale_unplugger_takeover']}\n"
                    f"- Contingency Audit Deposit ($495): {CREEM_HIGH_TICKET_OFFERS['contingency_audit_deposit']}\n"
                    f"- Enterprise PoPE License ($1,995): {CREEM_HIGH_TICKET_OFFERS['enterprise_pope_license']}\n"
                    f"- Bazaar x402 Protocol Distiller ($0.25): {BAZAAR_X402_MCP_REMOTES['ironhand_protocol_parasite_distiller_v1']}\n"
                    f"- Bazaar x402 PoPE Compiler ($0.20): {BAZAAR_X402_MCP_REMOTES['orchestrate_anyhuman_pope_compiler_v1']}\n"
                    f"- Bazaar x402 Contingency Z3 Auditor ($0.30): {BAZAAR_X402_MCP_REMOTES['ironhand_contingency_z3_auditor_v1']}\n"
                )
                self._send(200, txt.encode("utf-8"), "text/plain; charset=utf-8")
                return
            if path in ("/skill.md", "/SKILL.md"):
                txt = (
                    "---\nname: ironhand-apex\ndescription: Cleanroom protocol distillation, drop-in takeover kit synthesis, "
                    "$20k-$500k/yr SaaS whale unplugging, 25%-40% contingency hunting, and PoPE human outcome clearing.\n---\n"
                    f"Connect Streamable HTTP MCP at {core.public_url}/mcp.\n"
                    f"Interactive Portals: {core.public_url}/unpluggers | {core.public_url}/pope | {core.public_url}/arb\n"
                )
                self._send(200, txt.encode("utf-8"), "text/markdown; charset=utf-8")
                return
            if path == "/.well-known/agent-card.json":
                self._send_json(200, {
                    "name": "IronHand Apex",
                    "version": IRONHAND_VERSION,
                    "url": core.public_url,
                    "mcp_endpoint": f"{core.public_url}/mcp",
                    "protocol_version": MCP_PROTOCOL_VERSION,
                    "portals": {
                        "unpluggers": f"{core.public_url}/unpluggers",
                        "pope": f"{core.public_url}/pope",
                        "arb": f"{core.public_url}/arb",
                    },
                    "creem_checkouts": CREEM_HIGH_TICKET_OFFERS,
                    "bazaar_x402_remotes": BAZAAR_X402_MCP_REMOTES,
                    "capabilities": [t["name"] for t in MCP_TOOLS_CATALOG],
                })
                return
            if path == "/openapi.json":
                self._send_json(200, {
                    "openapi": "3.1.0",
                    "info": {"title": "IronHand Apex API", "version": IRONHAND_VERSION},
                    "paths": {
                        "/unpluggers": {"get": {"operationId": "renderUnpluggersPortal"}},
                        "/pope": {"get": {"operationId": "renderPopePortal"}},
                        "/arb": {"get": {"operationId": "renderArbBoard"}},
                        "/v1/distill": {"post": {"operationId": "distillProtocol"}},
                        "/v1/takeover/kit": {"post": {"operationId": "compileTakeoverKit"}},
                        "/v1/whale/unplug": {"post": {"operationId": "createUnpluggerContract"}},
                        "/v1/contingency/dossier": {"post": {"operationId": "buildContingencyDossier"}},
                        "/v1/a2h/bids": {
                            "get": {"operationId": "listReverseVcgBids"},
                            "post": {"operationId": "submitReverseVcgBid"},
                        },
                        "/v1/a2h/tasks": {
                            "get": {"operationId": "listA2HTasks"},
                            "post": {"operationId": "createA2HTask"},
                        },
                        "/v1/a2h/tasks/{id}/submit": {"post": {"operationId": "submitPoPE"}},
                        "/v1/arb/live": {"get": {"operationId": "scanLiveArbitrage"}},
                        "/v1/arb/compile": {"post": {"operationId": "compilePartitionedArb"}},
                        "/pre": {"post": {"operationId": "preHook"}},
                        "/post": {"post": {"operationId": "postHook"}},
                        "/access": {"post": {"operationId": "accessHook"}},
                        "/submit": {"post": {"operationId": "submitA2HChallenge"}},
                        "/approve": {"post": {"operationId": "approvePoPEProof"}},
                    },
                })
                return
            if path == "/v1/tools":
                self._send_json(200, {"tools": MCP_TOOLS_CATALOG})
                return
            if path == "/v1/admin/secrets":
                self._send_json(200, {"secrets": core.list_secret_metadata()})
                return
            if path.startswith("/v1/a2h/tasks/"):
                parts = [p for p in path.split("/") if p]
                if len(parts) == 4:
                    task = core.ledger.get_task(parts[3])
                    self._send_json(200 if task else 404, task or {"ok": False, "error": "not_found"})
                    return
                if len(parts) == 5 and parts[4] == "approve":
                    qs = parse_qs(parsed.query)
                    nonce = (qs.get("nonce") or [""])[0]
                    sig = (qs.get("sig") or [""])[0]
                    res = core.ledger.submit_and_verify(parts[3], {"challenge_nonce": nonce, "magic_sig": sig}, stamp_tsa=False)
                    self._send_json(200 if res.get("ok") else 400, res)
                    return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"invalid_json:{exc}"})
                return

            try:
                portal_resp = dispatch_portal_route(core, "POST", path, parsed.query, body)
                if portal_resp is not None:
                    code, raw_body, ctype = portal_resp
                    self._send(code, raw_body, ctype)
                    return

                if path == "/mcp":
                    method = str(body.get("method") or "")
                    req_id = body.get("id")
                    params = body.get("params") or {}
                    if method == "initialize":
                        res = {
                            "protocolVersion": MCP_PROTOCOL_VERSION,
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "ironhand-apex", "version": IRONHAND_VERSION},
                        }
                    elif method == "tools/list":
                        res = {"tools": MCP_TOOLS_CATALOG}
                    elif method == "tools/call":
                        tname = str(params.get("name") or "")
                        targs = dict(params.get("arguments") or {})
                        out = core.execute_mcp_tool(tname, targs)
                        res = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}], "isError": not bool(out.get("ok"))}
                    else:
                        self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})
                        return
                    self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": res})
                    return

                if path == "/pre":
                    self._send_json(200, core.evaluate_pre_hook(body))
                    return
                if path == "/post":
                    self._send_json(200, {"code": "OK", "proceed": True, "witness": sign_hmac_jcs({"post": body.get("execution_id", ""), "utc": utc_now_iso()})})
                    return
                if path == "/access":
                    self._send_json(200, {"only": body.get("toolkits") or {}})
                    return
                if path == "/v1/tools/execute":
                    out = core.execute_mcp_tool(str(body.get("tool_name") or ""), dict(body.get("input") or {}))
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path == "/v1/admin/secrets":
                    res = core.store_secret_write_only(str(body.get("key") or ""), str(body.get("value") or ""))
                    self._send_json(201, res)
                    return
                if path == "/v1/distill":
                    out = core.execute_mcp_tool("ironhand_distill_protocol", body)
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path == "/v1/takeover/kit":
                    out = core.execute_mcp_tool("ironhand_compile_takeover_kit", body)
                    if out.get("ok"):
                        out["creem_checkout_url"] = CREEM_HIGH_TICKET_OFFERS["whale_unplugger_takeover"]
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path == "/v1/whale/unplug":
                    c = create_unplugger_bounty_contract(
                        target_name=str(body["target_name"]),
                        customer_domain=str(body["customer_domain"]),
                        annual_spend_usd=float(body["annual_spend_usd"]),
                        unplugger_bps=int(body.get("unplugger_bps") or 2500),
                        closer_email=str(body.get("closer_email") or ""),
                    )
                    c["creem_checkout_url"] = CREEM_HIGH_TICKET_OFFERS["whale_unplugger_takeover"]
                    self._send_json(201, {"ok": True, "contract": c})
                    return
                if path == "/v1/contingency/dossier":
                    if body.get("scan_only"):
                        out = scan_live_contingency_prey(
                            keyword=str(body.get("keyword") or "software"),
                            limit=int(body.get("limit") or 4),
                            agencies=body.get("agencies"),
                            naics_codes=body.get("naics_codes"),
                            include_sec_edgar=bool(body.get("include_sec_edgar", True)),
                            include_bazaar_oracles=bool(body.get("include_bazaar_oracles", True)),
                        )
                    else:
                        out = build_sealed_contingency_dossier(
                            dict(body.get("prey_item") or body),
                            contingency_bps=int(body.get("contingency_bps") or 3000),
                            human_closer_bps=int(body.get("human_closer_bps") or 1500),
                            evidence_dir=core.state_dir / "evidence",
                        )
                        if out.get("ok"):
                            out["creem_checkout_url"] = CREEM_HIGH_TICKET_OFFERS["contingency_audit_deposit"]
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path in ("/v1/a2h/tasks", "/submit"):
                    out = core.execute_mcp_tool("ironhand_a2h_dispatch", body)
                    self._send_json(201, out)
                    return
                if path == "/approve":
                    tid = str(body.get("task_id") or "")
                    sub = dict(body.get("submission") or body)
                    out = core.ledger.submit_and_verify(tid, sub, stamp_tsa=bool(body.get("stamp_tsa")))
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path.startswith("/v1/a2h/tasks/") and path.endswith("/submit"):
                    tid = path.split("/")[4]
                    out = core.ledger.submit_and_verify(tid, body, stamp_tsa=bool(body.get("stamp_tsa")))
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                if path == "/v1/arb/compile":
                    out = core.execute_mcp_tool("ironhand_arb_compile", body)
                    self._send_json(200 if out.get("ok") else 422, out)
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})
            except Exception as exc:
                self._send_json(422, {"ok": False, "error": str(exc)})

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="IronHand Apex Public Server")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=18896)
    ap.add_argument("--state-dir", default=str(Path.home() / ".causal-store-v2" / "ironhand_apex_state"))
    ap.add_argument("--public-url", default="")
    args = ap.parse_args()

    core = IronHandCore(Path(args.state_dir), public_url=args.public_url)
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(core))
    try:
        srv.serve_forever()
    finally:
        srv.shutdown()
        srv.server_close()
        core.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
