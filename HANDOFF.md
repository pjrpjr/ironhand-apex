# IronHand Apex (`iron-hand-protocol-human-takeover`) — Sovereign Handoff

- **Card ID**: `iron-hand-protocol-human-takeover` (`dd188a10`, Mother `ultimate-wish-machine`)
- **Status**: `PENDING_REDTEAM` -> `HUNTING`
- **Public Live HTTPS / MCP**: `https://ironhand-apex.onrender.com` (`GET /health`, `POST /mcp`, `POST /pre`, `POST /post`, `POST /access`, `POST /submit`, `POST /approve`, `GET /llms.txt`)
- **Official MCP Registry**: `io.github.pjrpjr/ironhand-apex` (`v1.0.0`)
- **GitHub Repo & Release**: `https://github.com/pjrpjr/ironhand-apex` (`releases/tag/v1.0.0`, MIT)
- **Pages Portal (TG-008)**: `https://pjrpjr.github.io/ironhand-apex/` (`200 OK`, `10,095` bytes)
- **Causal Bazaar Paid Curated Organs** (`pjrpjr/causal-bazaar-cards#31`, merged):
  - `ironhand_protocol_parasite_distiller_v1` (`$0.25`, verified live `r_f52acee8367f`, SSRF fail-closed `$0.00` `r_4e964602d232`)
  - `orchestrate_anyhuman_pope_compiler_v1` (`$0.20`, verified live `r_9463a7e41b55`, spoofed GS1 fail-closed `$0.00` `r_fd5f13cb6d83`)
- **24x7 RackNerd Daemon**: tmux session `ironhand_apex_daemon` listening on `0.0.0.0:18906`, wired to `cash-mouth` (`http://127.0.0.1:8899/escrow/create`, `9` contracts created)

## Architecture & Live Evidence
- **Pipeline 1 (`P1_WHALE_UNPLUGGER_PARASITE`)**: Active Mealy `L*` + Rivest-Schapire + Chow `W-Method` (`ironhand_apex/lstar_core.py`) + live SaaS pricing extractor & `2,500`-bps (`25%`) perpetual human unplugger bounty (`ironhand_apex/whale_protocol_parasite.py`). Metamorphic diff verified (`verify_limb_fidelity.py --metamorphic-diff`: `ok: true`) across `Datadog` (`$27,000/yr` -> `99.73%` TCO collapse) vs `Clay` (`$1,902/yr` -> `96.21%` TCO collapse).
- **Pipeline 2 (`P2_CONTINGENCY_RECOVERY_ALLOCATOR`)**: Symbolic linear `z3.Optimize` solver (`ironhand_apex/z3_predator_allocator.py`) + live `api.usaspending.gov` & `hn.algolia.com` feeds (`ironhand_apex/contingency_hunter.py`), sealing `25%-40%` contingency dossiers with RFC-3161 TSA (`DigiCert` / `FreeTSA`). Verified live (`observability` `$8,852.61` vs `cybersecurity` `$7,893,520.70` Z3 allocations).
- **Pipeline 3 (`P3_HUMAN_COMPILER_POPE_VCG`)**: SQLite WAL 3-link escrow ledger with WGS84 geofence & anti-teleportation kinematics, GS1 check digits, `Decimal` receipt triangulation, Unicode homoglyph guard, and partitioned blind-custody arbitrage DAG reserving `>=70%` AI net spread (`76.0%` verified live against `live_gpu_and_llm_compute_arb_oracle`). Real human cash payout liquidity awaits first Creem/x402 settlement or Founder capital float (`G-07`).
- **Pipeline 4 (`P4_PUBLIC_LIVE_ENGINE_AND_BAZAAR_COMPOUNDING`)**: Deployed on Render public HTTPS (`srv-dcbj738n74is73947j00`), RackNerd 24x7 tmux, GitHub Pages, Official MCP Registry, and Causal Bazaar.

## Verification Gates
- `PYTHONPATH=. python3 -W error::ResourceWarning -m unittest discover -s tests -v` -> 6/6 OK
- `verify_limb_fidelity.py --require-contract --require-live-prey` -> `ok: true` (4/4 `FORGED_VERIFIED`, `failures: []`)
- `verify_limb_fidelity.py --metamorphic-diff evidence/live_probe_datadog.json evidence/live_probe_clay.json` -> `ok: true`
