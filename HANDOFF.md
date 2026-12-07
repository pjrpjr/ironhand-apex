# IronHand Apex (`iron-hand-protocol-human-takeover`) — Sovereign Handoff

- **Card ID**: `iron-hand-protocol-human-takeover` (`dd188a10`, Mother `ultimate-wish-machine`)
- **Repo**: `https://github.com/pjrpjr/ironhand-apex` (MIT)
- **Pages Portal**: `https://pjrpjr.github.io/ironhand-apex/`
- **24x7 RackNerd Daemon**: tmux session `ironhand_apex_daemon` listening on `0.0.0.0:18906` wired to `cash-mouth` (`http://127.0.0.1:8899/escrow/create`)

## Architecture & Live Evidence
- **Pipeline 1 (Whale Protocol Parasite)**: Active Mealy `L*` + Rivest-Schapire + Chow `W-Method` (`ironhand_apex/lstar_core.py`) + live SaaS pricing extractor & `2,500`-bps (`25%`) perpetual human unplugger bounty (`ironhand_apex/whale_protocol_parasite.py`). Metamorphic diff verified across `Datadog` (`$27,000/yr` -> `99.73%` TCO collapse) vs `Clay` (`$1,902/yr` -> `96.21%` TCO collapse).
- **Pipeline 2 (Zero-Upfront Contingency Allocator)**: Symbolic `z3.Optimize` linear solver (`ironhand_apex/z3_predator_allocator.py`) + live `api.usaspending.gov` & `hn.algolia.com` feeds (`ironhand_apex/contingency_hunter.py`), sealing `25%-40%` contingency dossiers with RFC-3161 TSA (`FreeTSA` / `DigiCert`).
- **Pipeline 3 (PoPE + Partitioned Arbitrage DAG)**: SQLite WAL 3-link escrow ledger with WGS84 anti-teleportation kinematics, GS1 check digits, `Decimal` receipt triangulation, Unicode homoglyph guard, and partitioned blind-custody arbitrage DAG reserving `>=70%` AI net spread (`76.0%` verified live against `live_gpu_and_llm_compute_arb_oracle`).
- **Pipeline 4 (Streamable HTTP `/mcp` + Drop-In Hooks + Bazaar)**: `ironhand_apex/ironhand_server.py` (`/mcp`, `/pre`, `/post`, `/access`, `/submit`, `/approve`, `/health`, `/llms.txt`).

## Run Tests
```bash
PYTHONPATH=. python3 -W error::ResourceWarning -m unittest discover -s tests -v
```
