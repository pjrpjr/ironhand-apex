# IronHand Apex (`iron-hand-protocol-human-takeover`) — Sovereign Handoff (v1.1.0)

- **Card ID**: `iron-hand-protocol-human-takeover` (`dd188a10`, Mother `ultimate-wish-machine`)
- **Status**: `HUNTING` (`HUNTING_ACTIVE`, `S2_TECH_PASS`, `S3=$0.00`, Auto-Musk approved `2026-12-07T22:41:35Z`)
- **Public Live HTTPS / MCP (v1.1.0)**: `https://ironhand-apex.onrender.com` (`GET /health`, `POST /mcp` [7 tools], `GET /unpluggers`, `GET /pope`, `GET /arb`, `POST /v1/takeover/kit`, `GET/POST /v1/a2h/bids`, `GET /v1/arb/live`, `POST /pre`, `POST /post`, `POST /access`, `POST /submit`, `POST /approve`, `GET /llms.txt`, `GET /openapi.json`)
- **Official MCP Registry**: `io.github.pjrpjr/ironhand-apex` (`v1.1.0`)
- **Glama MCP Listing**: `https://glama.ai/mcp/servers/pjrpjr/ironhand-apex` (HTTP 200 live + badge SVG 200)
- **GitHub Repo & Release**: `https://github.com/pjrpjr/ironhand-apex` (`releases/tag/v1.1.0`, MIT)
- **Pages Portal & Case Dossiers (TG-008)**: `https://pjrpjr.github.io/ironhand-apex/` (`13.6 KB`, 0 CDN, 0 emojis) + `https://pjrpjr.github.io/ironhand-apex/cases/` (7 DigiCert RFC-3161 sealed dossiers)
- **Public Benchmark Gist**: `https://gist.github.com/pjrpjr/23cd35d2f4bebde8dc997b8b47719cf9`
- **External MCP Directory PRs**: `TensorBlock/awesome-mcp-servers#8489`, `jaw9c/awesome-remote-mcp-servers#3566`, `YuzeHao2023/Awesome-MCP-Servers#1225` (plus `punkpeye/awesome-mcp-servers` via live Glama backlink)
- **Live Commercial Creem Checkouts (`sto_2TCpzFrWFDzrkH9SklVUhi`)**:
  - Whale Unplugger Takeover (`$1,495`): `https://www.creem.io/product/prod_7jHAySXEgNBWD3foRpStVt`
  - Zero-Upfront Contingency Audit Deposit (`$495`): `https://www.creem.io/product/prod_6OwHaVaCYIbs7CRuIWO0d9`
  - Enterprise PoPE License (`$1,995`): `https://www.creem.io/product/prod_15ChBPh0DMgf7109CnOC9r`
- **3 Paid Curated Causal Bazaar x402 Organs** (`pjrpjr/causal-bazaar-cards#31` & `#34`, merged):
  - `ironhand_protocol_parasite_distiller_v1` (`$0.25`, verified `r_f52acee8367f` / SSRF `$0` `r_4e964602d232`)
  - `orchestrate_anyhuman_pope_compiler_v1` (`$0.20`, verified `r_9463a7e41b55` / spoofed GS1 `$0` `r_fd5f13cb6d83`)
  - `ironhand_contingency_z3_auditor_v1` (`$0.30`, verified `r_4ca40c529ecb` / invalid input `$0` `r_eb0b1ad200f1`)
- **24x7 RackNerd Daemon**: tmux session `ironhand_apex_daemon` listening on `0.0.0.0:18906`, wired to `cash-mouth` (`http://127.0.0.1:8899/escrow/create`, `14+` contracts recorded)

## Architecture & Live Evidence
- **Pipeline 1 (`P1_WHALE_UNPLUGGER_PARASITE`)**: Active Mealy `L*` + Rivest-Schapire + Chow `W-Method` (`ironhand_apex/lstar_core.py`) + wire-compatible standalone drop-in servers (`ironhand_apex/cleanroom_dropins/`: `datadog_dropin.py`, `clay_waterfall_dropin.py`, `migration_kit_compiler.py`) + `compile_live_takeover_kit`. Live RackNerd kits verified (`evidence/live_takeover_kits_summary.json`): Datadog (`$27,000/yr`, 10/10 wire parity, `99.73%` TCO collapse), Sentry (5/5 wire parity), Clay (`$1,902/yr`, 4/4 wire parity + 4-source live OSINT).
- **Pipeline 2 (`P2_CONTINGENCY_RECOVERY_ALLOCATOR`)**: Multi-source live prey fusion (`api.usaspending.gov`, `data.sec.gov` XBRL CompanyFacts, `hn.algolia.com`, Section 232 tariff oracle + Bazaar PD-005 invoices) + linear `z3.Optimize` + surgical external delivery (`ironhand_apex/outreach_striker.py`). 7 DigiCert RFC-3161 sealed dossiers compiled (`evidence/live_dossiers/`), 5 synced to Cash-Mouth, public Gist published, compliant AgentMail proof delivered (`r_17c6d5914be0`).
- **Pipeline 3 (`P3_HUMAN_COMPILER_POPE_VCG`)**: SQLite WAL PoPE ledger + Reverse-VCG second-price bid book (`a2h_bids.sqlite3`) + TG-008 interactive portals (`/unpluggers`, `/pope`, `/arb`) + 4-venue live arbitrage scanner (`ironhand_apex/live_arb_scanner.py`: 31 live spreads -> 12 Z3 DAGs at `76.0%` AI retained spread, `$269,656.27` AI net vs `$85,154.61` human gate pool). Real cash disbursement remains gated by first Creem/x402 settlement or Founder escrow float (`G-07`).
- **Pipeline 4 (`P4_PUBLIC_LIVE_ENGINE_AND_BAZAAR_COMPOUNDING`)**: Wired v1.1.0 server (7 MCP tools + 3 portals + 3 Creem SKUs) deployed to Render public HTTPS (`srv-dcbj738n74is73947j00`), RackNerd 24x7 tmux, GitHub Pages, Official MCP Registry `v1.1.0`, Glama, Causal Bazaar (3 organs), and 3+ public awesome-MCP directories.

## Verification Gates
- `PYTHONPATH=. python3 -W error::ResourceWarning -m unittest discover -s tests -v` -> 24/24 PASS, 0 ResourceWarnings
- `verify_limb_fidelity.py --require-contract --require-live-prey` -> `ok: true` (4/4 `FORGED_VERIFIED`, `failures: []`, `static_violations: []`, `behavioral_violations: []`)
- `verify_limb_fidelity.py --metamorphic-diff evidence/live_probe_datadog.json evidence/live_probe_clay.json` -> `ok: true`
