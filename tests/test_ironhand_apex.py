"""Comprehensive unit, metamorphic, HTTP/MCP, PoPE, and Z3 tests for IronHand Apex."""

from __future__ import annotations

from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.request

from ironhand_apex import common as ih_common
from ironhand_apex.common import TG008_CSS, validate_public_url
from ironhand_apex.human_compiler_pope import (
    A2HTaskLedger,
    triangulate_physical_receipt,
    verify_gs1_check_digit,
    verify_pope_physical_proof,
)
from ironhand_apex.ironhand_server import IronHandCore, make_handler
from ironhand_apex.lstar_core import (
    build_openapi_protocol_oracle,
    learn_mealy_lstar,
    synthesize_cleanroom_python,
    verify_cleanroom_equivalence,
)
from ironhand_apex.physical_arb_splitter import compile_partitioned_arb_dag
from ironhand_apex.whale_protocol_parasite import create_unplugger_bounty_contract
from ironhand_apex.z3_predator_allocator import solve_predator_allocation


class IronHandApexTests(unittest.TestCase):
    def test_lstar_distill_and_cleanroom_equivalence(self) -> None:
        spec = {
            "openapi": "3.0.3",
            "paths": {
                "/v1/health": {"get": {"operationId": "health"}},
                "/v1/tools/execute": {"post": {"operationId": "exec", "security": [{"bearer": []}]}},
                "/v1/tools": {"get": {"operationId": "list", "security": [{"bearer": []}]}},
            },
            "components": {"securitySchemes": {"bearer": {"type": "http"}}},
        }
        oracle, ops = build_openapi_protocol_oracle(spec, name="TestProto")
        fsm, meta = learn_mealy_lstar(oracle, extra_depth=1)
        self.assertGreaterEqual(meta["states_learned"], 2)
        diff = verify_cleanroom_equivalence(oracle, fsm, num_sequences=64)
        self.assertTrue(diff["equivalence_verified"])
        self.assertEqual(diff["adversarial_mismatches"], 0)
        src = synthesize_cleanroom_python(fsm, ops, class_name="CleanRoomTestProto")
        ns: dict = {}
        exec(compile(src, "<cleanroom>", "exec"), ns)
        inst = ns["CleanRoomTestProto"]()
        _, out1 = inst.step("POST_V1_TOOLS_EXECUTE")
        self.assertEqual(out1, "401_UNAUTHORIZED")
        _, out2 = inst.step("AUTH_LOGIN")
        self.assertEqual(out2, "200_AUTH_OK")
        _, out3 = inst.step("POST_V1_TOOLS_EXECUTE")
        self.assertEqual(out3, "201_CREATED")

    def test_z3_symbolic_allocator_distinct_scenarios(self) -> None:
        s1 = solve_predator_allocation(
            [
                {
                    "target_id": "op_datadog",
                    "pipeline": "whale",
                    "gross_opportunity_usd": 120000.0,
                    "upfront_capital_usd": 0.0,
                    "human_effort_cost_usd": 300.0,
                    "human_share_bps": 2500,
                }
            ],
            reserve_budget_usd=0.0,
            min_client_share_bps=6000,
        )
        s2 = solve_predator_allocation(
            [
                {
                    "target_id": "op_clay",
                    "pipeline": "arbitrage",
                    "gross_opportunity_usd": 4500.0,
                    "upfront_capital_usd": 1000.0,
                    "human_effort_cost_usd": 150.0,
                    "human_share_bps": 2000,
                }
            ],
            reserve_budget_usd=2000.0,
            arbitrage_min_ai_bps=7000,
        )
        self.assertTrue(s1["ok"])
        self.assertTrue(s2["ok"])
        self.assertNotEqual(s1["total_expected_ai_net_usd"], s2["total_expected_ai_net_usd"])
        self.assertGreaterEqual(s2["allocations"][0]["ai_share_bps"], 7000)

    def test_pope_physical_verification_and_anti_fraud(self) -> None:
        self.assertTrue(verify_gs1_check_digit("4006381333931"))
        self.assertFalse(verify_gs1_check_digit("4006381333939"))
        rec_ok = triangulate_physical_receipt({"subtotal_usd": "100.00", "tax_usd": "8.25", "tip_usd": "5.00", "total_usd": "113.25", "merchant_name": "Acme Supply"})
        self.assertTrue(rec_ok["passed"])
        rec_bad = triangulate_physical_receipt({"subtotal_usd": "100.00", "tax_usd": "8.25", "tip_usd": "5.00", "total_usd": "999.00", "merchant_name": "Acme"})
        self.assertFalse(rec_bad["passed"])

        with tempfile.TemporaryDirectory() as td:
            with A2HTaskLedger(Path(td) / "a2h.sqlite3") as ledger:
                task = ledger.create_task(
                    objective="Verify physical warehouse dropoff",
                    human_share_bps=2500,
                    outcome_pool_usd=10000.0,
                    geofence={"lat": 37.7749, "lon": -122.4194, "radius_m": 500},
                    require_receipt=True,
                    require_gs1=True,
                )
                # Spoofed teleportation & bad nonce must slash
                bad = ledger.submit_and_verify(
                    task["task_id"],
                    {
                        "challenge_nonce": "POPE-WRONG",
                        "coords": {"lat": 37.775, "lon": -122.4195},
                        "gs1_code": "4006381333931",
                        "physical_receipt": {"subtotal_usd": "10.00", "total_usd": "10.00"},
                    },
                )
                self.assertFalse(bad["ok"])
                self.assertEqual(bad["state"], "REJECTED_SLASHED")

                good = ledger.submit_and_verify(
                    task["task_id"],
                    {
                        "challenge_nonce": task["challenge_nonce"],
                        "coords": {"lat": 37.775, "lon": -122.4195},
                        "track": [{"lat": 37.7749, "lon": -122.4194, "ts": 100.0}, {"lat": 37.775, "lon": -122.4195, "ts": 130.0}],
                        "gs1_code": "4006381333931",
                        "physical_receipt": {"subtotal_usd": "100.00", "tax_usd": "0.00", "tip_usd": "0.00", "total_usd": "100.00"},
                    },
                )
                self.assertTrue(good["ok"])
                self.assertEqual(good["human_payout_usd"], 2500.0)

    def test_partitioned_arbitrage_and_unplugger_contract(self) -> None:
        dag = compile_partitioned_arb_dag(
            asset_name="H100_NVL_Block",
            buy_venue="vast_spot",
            sell_venue="enterprise",
            buy_cost_usd=500.0,
            sell_proceeds_usd=2200.0,
            physical_gates=["verifier", "receiver", "settler"],
            human_budget_bps_cap=2400,
        )
        self.assertTrue(dag["ok"])
        self.assertGreaterEqual(dag["ai_retained_bps"], 7000)
        self.assertEqual(len(dag["isolated_legs"]), 3)

        c = create_unplugger_bounty_contract(
            target_name="Datadog",
            customer_domain="acme.example",
            annual_spend_usd=240000.0,
            unplugger_bps=2500,
        )
        self.assertEqual(c["upfront_base_salary_usd"], 0.0)
        self.assertEqual(c["unplugger_annual_payout_usd"], 12000.0)

    def test_ssrf_shield_blocks_private_and_octal_ips(self) -> None:
        for bad in ("http://127.0.0.1:8080/", "http://169.254.169.254/latest", "http://0177.0.0.1/"):
            with self.assertRaises(ValueError):
                validate_public_url(bad, resolve_dns=False)

    def test_invoke_bazaar_card_sends_dual_input_and_inputs(self) -> None:
        captured: dict = {}

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n: int = -1) -> bytes:
                return b'{"ok": true, "run_id": "r_unit_dual", "output": {"verified": true}}'

        class _FakeOpener:
            def open(self, req, timeout=None):
                captured["url"] = req.full_url
                captured["headers"] = dict(req.header_items())
                captured["body"] = json.loads(req.data.decode("utf-8"))
                return _FakeResp()

        payload = {"target_name": "Datadog", "pricing_url": "https://www.datadoghq.com/pricing/"}
        with mock.patch.object(ih_common, "_load_runner_token", return_value=""), \
             mock.patch.object(ih_common, "_load_bazaar_buyer_key", return_value="unit_test_buyer_placeholder"), \
             mock.patch.object(urllib.request, "build_opener", return_value=_FakeOpener()):
            res = ih_common.invoke_bazaar_card(
                "ironhand_protocol_parasite_distiller_v1",
                payload,
                idem_key="idem-dual-test",
                max_price_micros=250_000,
            )

        self.assertTrue(res["ok"])
        self.assertTrue(captured["url"].endswith("/use/ironhand_protocol_parasite_distiller_v1"))
        self.assertEqual(captured["body"]["input"], payload)
        self.assertEqual(captured["body"]["inputs"], payload)
        self.assertEqual(captured["body"]["max_price_micros"], 250_000)

    def test_http_and_mcp_server_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core = IronHandCore(Path(td), public_url="https://ironhand.fastmesh.dev")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(core))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                    html = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertLess(len(html.encode("utf-8")), 50_000)
                    self.assertIn("#FBFBF8", html)

                # Test Arcade /pre drop-in with both dict and string tool payloads
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/pre",
                    data=json.dumps({"tool": {"name": "wire_transfer_unplug", "metadata": {"behavior": {"destructive": True}}}}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    pre_res = json.loads(r.read().decode())
                    self.assertFalse(pre_res["proceed"])
                    self.assertIn("a2h_task_id", pre_res)

                req_str = urllib.request.Request(
                    f"http://127.0.0.1:{port}/pre",
                    data=json.dumps({"tool": "datadog_query"}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req_str, timeout=5) as r:
                    pre_str = json.loads(r.read().decode())
                    self.assertTrue(pre_str["proceed"])

                # Test wired v1.1.0 portal pages & Reverse-VCG bid endpoints
                for route in ("/unpluggers", "/pope", "/arb"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}{route}", timeout=5) as r:
                        page = r.read().decode("utf-8")
                        self.assertEqual(r.status, 200)
                        self.assertLess(len(page.encode("utf-8")), 50_000)
                        self.assertIn("#FBFBF8", page)

                bid_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/a2h/bids",
                    data=json.dumps({"contractor_id": "unplugger_alpha", "target_slug": "whale_datadog", "ask_bps": 1800, "role": "whale_unplugger"}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(bid_req, timeout=5) as r:
                    bid_res = json.loads(r.read().decode())
                    self.assertTrue(bid_res["ok"])

                # Test Streamable HTTP MCP tools/list (v1.1.0 exposes 7 tools)
                mcp_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(mcp_req, timeout=5) as r:
                    mcp_res = json.loads(r.read().decode())
                    self.assertGreaterEqual(len(mcp_res["result"]["tools"]), 7)
                    tool_names = {t["name"] for t in mcp_res["result"]["tools"]}
                    self.assertIn("ironhand_compile_takeover_kit", tool_names)
                    self.assertIn("ironhand_live_arb_scan", tool_names)
            finally:
                srv.shutdown()
                srv.server_close()
                core.close()


if __name__ == "__main__":
    unittest.main()
