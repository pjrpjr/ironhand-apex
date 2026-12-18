# IronHand Apex (`Distill-AnyProtocol x Orchestrate-AnyHuman`) v1.1.0

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-pjrpjr-ironhand-apex-2f81ef90/badge.svg)](https://www.tensorblock.co/mcp/servers/github-pjrpjr-ironhand-apex-2f81ef90)

Clean-room SaaS protocol distillation & wire-compatible drop-in takeover bundles, multi-source symbolic Z3 contingency/arbitrage allocation, and cryptographic Proof-of-Physical-Execution (`PoPE`) human actuator orchestration.

## Glama MCP Server Listing

IronHand Apex is listed on Glama — you can browse the server's tools, inspect its quality score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector):

<a href="https://glama.ai/mcp/servers/pjrpjr/ironhand-apex">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/pjrpjr/ironhand-apex/badges/score.svg" alt="IronHand Apex MCP server" />
</a>

- Glama listing: `https://glama.ai/mcp/servers/pjrpjr/ironhand-apex`
- Official MCP Registry: `io.github.pjrpjr/ironhand-apex` (`v1.1.0`)

## Core Architecture (`1mm` Atomic Core -> 4 Production Pillars)

1. **Whale Protocol Parasite & Runnable Cleanroom Drop-Ins (`ironhand_apex/lstar_core.py`, `whale_protocol_parasite.py`, `cleanroom_dropins/`)**
   - Active Mealy `L*` with Rivest-Schapire counterexample decomposition & Chow `W-Method` state-space conformance testing with differential equivalence verification (`0` mismatches).
   - Wire-compatible standalone cleanroom servers (`datadog_dropin.py`, `clay_waterfall_dropin.py`, `migration_kit_compiler.py`) supporting `Datadog` (`POST /api/v2/series`, `POST /api/v2/logs`, `GET /api/v1/query`, `GET /metrics`, `DD_DD_URL` Helm/env kit), `Sentry` (`POST /api/<id>/envelope/`, `/store/`, `/issues/`), and `Clay` (4-source public OSINT DoH/RDAP/GitHub/HN waterfall with zero fabricated fields).
   - Emits runnable `docker-compose.yml`, `migrate.sh`, signed `2,500`-bps (`25%`) perpetual human unplugger bounty contracts, SHA-256 manifests, and DigiCert/FreeTSA RFC-3161 TSA seals.

2. **Multi-Source Symbolic Z3 Contingency Striker (`ironhand_apex/z3_predator_allocator.py`, `contingency_hunter.py`, `outreach_striker.py`)**
   - Fuses 4 live external prey feeds with zero synthetic dollar fallbacks (`None` when unquantified): `api.usaspending.gov` federal awards, `data.sec.gov` SEC EDGAR XBRL CompanyFacts purchase obligations, `hn.algolia.com` bill-shock & SLA outage leads, and live Section 232 tariff / PD-005 verifiable savings x402 oracles.
   - Linear `z3.Optimize` enforcing `10,000`-bps exact conservation (`client + human + AI == gross`), Individual Rationality, and Incentive Compatibility across `25%-40%` zero-upfront contingency dossiers sealed with RFC-8785 JCS + RFC-3161 DER timestamps.
   - Public sanitized benchmark dossier Gist: `https://gist.github.com/pjrpjr/23cd35d2f4bebde8dc997b8b47719cf9` and archived dossiers under [`docs/cases/`](docs/cases/index.html).

3. **Orchestrate-AnyHuman PoPE Portal & Multi-Venue Arbitrage DAG (`ironhand_apex/human_compiler_pope.py`, `physical_arb_splitter.py`, `live_arb_scanner.py`, `a2h_portal.py`)**
   - Fail-closed SQLite WAL escrow ledger (`A2HTaskLedger`) + Reverse-VCG second-price bid store (`a2h_bids.sqlite3`) verified via Proof-of-Physical-Execution (`PoPE`): canonical JCS nonce, WGS84 Haversine geofence + anti-teleportation kinematics, GS1-128 check-digit verification, `Decimal` line-item receipt triangulation, and Unicode confusable/homoglyph guard.
   - Live multi-venue GPU/cloud arbitrage scanner querying Bazaar GPU & Cloud oracles, Azure Retail Prices API, and Vast.ai marketplace -> partitioned blind-custody physical-gate DAGs locking `>=70%` AI net spread.
   - Interactive TG-008 HTML portals: `/unpluggers`, `/pope`, and `/arb`.

4. **Non-Loopback Streamable HTTP `/mcp`, Drop-In Hooks & 3 Paid Causal Bazaar Organs (`ironhand_apex/ironhand_server.py`, `ironhand_daemon.py`)**
   - Streamable HTTP JSON-RPC 2.0 `/mcp` exposing 7 tools: `ironhand_distill_protocol`, `ironhand_compile_takeover_kit`, `ironhand_contingency_hunt`, `ironhand_a2h_dispatch`, `ironhand_pope_verify`, `ironhand_arb_compile`, `ironhand_live_arb_scan`.
   - Drop-in Arcade hook endpoints (`POST /pre`, `POST /post`, `POST /access`), REST takeover/bounty/arb APIs (`POST /v1/takeover/kit`, `GET/POST /v1/a2h/bids`, `GET /v1/arb/live`, `POST /submit`, `POST /approve`), SSRF guard (`validate_public_url`), and 24x7 hunting daemon synced to Cash-Mouth waterfall escrow.
   - **3 Paid Curated Causal Bazaar x402 MCP Organs (Base Mainnet USDC)**:
     - `ironhand_protocol_parasite_distiller_v1` (`$0.25`): `https://bazaar.fastmesh.dev/x402/cards/ironhand_protocol_parasite_distiller_v1/mcp`
     - `orchestrate_anyhuman_pope_compiler_v1` (`$0.20`): `https://bazaar.fastmesh.dev/x402/cards/orchestrate_anyhuman_pope_compiler_v1/mcp`
     - `ironhand_contingency_z3_auditor_v1` (`$0.30`): `https://bazaar.fastmesh.dev/x402/cards/ironhand_contingency_z3_auditor_v1/mcp`

## Commercial Checkouts (Creem Live Rail)

- **Whale Unplugger Takeover ($1,495)**: https://www.creem.io/product/prod_7jHAySXEgNBWD3foRpStVt
- **Zero-Upfront Contingency Audit Deposit ($495)**: https://www.creem.io/product/prod_6OwHaVaCYIbs7CRuIWO0d9
- **Enterprise PoPE License ($1,995)**: https://www.creem.io/product/prod_15ChBPh0DMgf7109CnOC9r

## Quick Start

```bash
pip install -r requirements.txt
python3 -W error::ResourceWarning -m unittest discover -s tests -v
python3 -m ironhand_apex.ironhand_daemon --host 0.0.0.0 --port 18906 --interval-sec 1800
```

## Live Endpoints & Portals

- **Streamable HTTP MCP**: `https://ironhand-apex.onrender.com/mcp`
- **Live Interactive Portals**: `https://ironhand-apex.onrender.com/unpluggers` · `/pope` · `/arb`
- **GitHub Pages Portal**: `https://pjrpjr.github.io/ironhand-apex/`
- **Machine Discovery**: `https://ironhand-apex.onrender.com/llms.txt` · `https://ironhand-apex.onrender.com/openapi.json`
- **License**: MIT
