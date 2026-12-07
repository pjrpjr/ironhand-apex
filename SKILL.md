---
name: ironhand-apex
description: Active Mealy L* + Chow W-Method protocol distiller, Z3 symbolic contingency/margin allocator, Proof-of-Physical-Execution (PoPE) human actuator compiler, and partitioned arbitrage DAG over Streamable HTTP MCP.
---

# IronHand Apex Skill (`pjrpjr/ironhand-apex`)

Connect via Streamable HTTP MCP at `https://ironhand-apex.onrender.com/mcp` or invoke the local daemon (`python3 -m ironhand_apex.ironhand_daemon --host 0.0.0.0 --port 18896`).

## MCP Tools Exposed (`/mcp`)

- `distill_protocol_target`: Active Mealy L* distillation, differential equivalence audit, live SaaS pricing extraction, and RFC-3161 TSA sealing (`target_name`, `pricing_url`, optional `openapi_url`, `seat_count`).
- `scan_contingency_prey`: Queries live USASpending awards & Hacker News bill-shock threads and returns Exact-Fraction + Z3 allocation schedules.
- `allocate_predator_capital`: Runs `z3.Optimize` across multi-pipeline opportunities (`gross_opportunity_usd`, `upfront_capital_usd`, `human_effort_cost_usd`, `human_share_bps`) obeying 10,000-bps conservation and IR/IC bounds.
- `compile_arbitrage_dag`: Compiles partitioned blind-custody physical-gate arbitrage DAG locking `>=70%` AI retained spread (`buy_cost_usd`, `sell_proceeds_usd`, `physical_gates`).
- `submit_pope_proof`: Creates or cryptographically verifies a `PoPE` task receipt in SQLite WAL (WGS84 geofence, anti-teleportation velocity, GS1 check digit, Decimal receipt triangulation, homoglyph scan).
- `dispatch_human_challenge`: Dispatches cryptographically challengeable external A2H execution notices.
- `inspect_ledger`: Reads SQLite WAL ledger state & 3-link hash-chained audit stats.

## Drop-In Webhook / Arcade Gate Routes

- `POST /pre` | `POST /post` | `POST /access`: Stateful Arcade-compatible hook endpoints enforcing PoPE / escrow policy.
- `POST /submit`: Create a new A2H / PoPE bounty challenge.
- `POST /approve`: Submit physical execution proof (`nonce`, `lat`, `lon`, `gs1_gtin`, `receipt`, `observed_at_utc`) for cryptographic settlement verification.
- `GET /health` | `GET /llms.txt`: Live health, Z3 availability, and machine-readable interface discovery.
