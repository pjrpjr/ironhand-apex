# IronHand Apex (`Distill-AnyProtocol x Orchestrate-AnyHuman`)

Clean-room SaaS protocol distillation, symbolic Z3 recovery/arbitrage allocation, and cryptographic Proof-of-Physical-Execution (`PoPE`) human actuator orchestration.

## Core Architecture (`1mm` Atomic Core -> 4 Production Pillars)

1. **Whale Protocol Parasite & Cleanroom Synthesis (`ironhand_apex/lstar_core.py`, `whale_protocol_parasite.py`)**
   - Active Mealy `L*` with Rivest-Schapire counterexample decomposition & Chow `W-Method` state-space conformance testing against black-box OpenAPI/SaaS protocol surfaces.
   - Differential fuzz verification (`verify_cleanroom_equivalence`) ensuring `0` mismatches before emitting standalone zero-dependency cleanroom state machines (`CleanRoomTakeoverFSM`).
   - Exact-`Fraction` pricing cliff analysis + `2,500`-bps (`25%`) perpetual recurring human unplugger bounty contracts.

2. **Symbolic Z3 Contingency & Margin Allocator (`ironhand_apex/z3_predator_allocator.py`, `contingency_hunter.py`)**
   - Linear `z3.Optimize` (`z3.Real`, `z3.Bool`, `z3.Int`) enforcing `10,000`-bps exact conservation (`client + human + AI == gross`), client Individual Rationality, and contractor Incentive Compatibility across live `api.usaspending.gov` federal award and `hn.algolia.com` bill-shock feeds.
   - Zero-upfront `25%-40%` contingency dossiers sealed with RFC 8785 JCS + HMAC-SHA256 + RFC 3161 ASN.1 DER TSA timestamps (DigiCert / FreeTSA).

3. **Orchestrate-AnyHuman PoPE & Partitioned Arbitrage DAG (`ironhand_apex/human_compiler_pope.py`, `physical_arb_splitter.py`)**
   - Fail-closed SQLite WAL escrow ledger (`A2HTaskLedger`) verified via Proof-of-Physical-Execution (`PoPE`): canonical JCS nonce, WGS84 Haversine geofence + anti-teleportation kinematics, GS1-128 check-digit verification, `Decimal` line-item receipt triangulation, and Unicode confusable/homoglyph guard.
   - Partitioned blind-custody physical-gate arbitrage DAG (`compile_partitioned_arb_dag`) bounding human physical gate payouts (`<=2400` bps) so AI retains `>=70%` net arbitrage spread.

4. **Non-Loopback Streamable HTTP `/mcp` & Drop-In Arcade/A2H Gateway (`ironhand_apex/ironhand_server.py`, `ironhand_daemon.py`)**
   - Streamable HTTP JSON-RPC 2.0 `/mcp` (`distill_protocol_target`, `scan_contingency_prey`, `allocate_predator_capital`, `compile_arbitrage_dag`, `submit_pope_proof`, `dispatch_human_challenge`, `inspect_ledger`).
   - Drop-in Arcade hook endpoints (`POST /pre`, `POST /post`, `POST /access`) and A2H task lifecycle (`POST /submit`, `POST /approve`, `GET /tasks/<id>`).
   - SSRF host validation (`validate_public_url` blocking private, loopback, link-local, octal/hex IP literals, and DNS rebinding) + Cloudflare interstitial detector (`detect_fake_200`).

## Quick Start

```bash
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 -m ironhand_apex.ironhand_daemon --host 0.0.0.0 --port 18896 --interval-sec 1800
```

## Streamable HTTP MCP Endpoint

- Live MCP endpoint: `https://ironhand-apex.onrender.com/mcp`
- Portal & machine manifest: `https://pjrpjr.github.io/ironhand-apex/` and `https://ironhand-apex.onrender.com/llms.txt`
- License: MIT
