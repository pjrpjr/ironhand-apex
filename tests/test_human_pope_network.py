"""Tests for Pipeline 3: Multi-Venue Live Arb Scanner, A2H PoPE/Unplugger/Arb Portals, and Reverse-VCG Store."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from ironhand_apex.a2h_portal import (
    A2HBidStore,
    dispatch_portal_route,
    handle_arb_live,
    handle_bid_submission,
    list_bids,
    render_arb_board_page,
    render_pope_portal_page,
    render_unpluggers_page,
    select_vcg_winner,
)
from ironhand_apex.ironhand_server import IronHandCore
from ironhand_apex.live_arb_scanner import (
    AZURE_GPU_PRICES_URL,
    VAST_PUBLIC_BUNDLES_URL,
    scan_and_compile_live_arbitrage,
)


def _assert_tg008_html(tc: unittest.TestCase, html_text: str) -> None:
    raw = html_text.encode("utf-8")
    tc.assertLess(len(raw), 50_000)
    tc.assertIn("#FBFBF8", html_text)
    tc.assertIn("#118453", html_text)
    lower = html_text.lower()
    for banned_cdn in ("cdn.", "cdnjs", "googleapis.com", "unpkg.com", "jsdelivr.net", "<link rel=\"stylesheet\""):
        tc.assertNotIn(banned_cdn, lower)
    for ch in html_text:
        cp = ord(ch)
        tc.assertFalse(0x1F300 <= cp <= 0x1FAFF, f"Emoji U+{cp:04X} forbidden by TG-008")
        tc.assertFalse(0x2600 <= cp <= 0x27BF, f"Symbol/emoji U+{cp:04X} forbidden by TG-008")


class HumanPopeNetworkTests(unittest.TestCase):
    def _sample_bazaar_caller(self, card_id: str, inputs: dict, **kwargs: object) -> dict:
        if card_id == "live_gpu_and_llm_compute_arb_oracle":
            return {
                "ok": True,
                "run_id": "r_sample_gpu_01",
                "output": {
                    "ok": True,
                    "fetched_at_utc": "2026-12-08T00:00:00Z",
                    "ok_sources": ["runpod", "shadeform", "vast_spot"],
                    "flagship_gpu_arbitrage": {
                        "H200_SXM": {
                            "cheapest_usd_per_gpu_hr": 1.32,
                            "cheapest_provider": "vast.ai",
                            "cheapest_tier": "spot",
                            "max_usd_per_gpu_hr": 4.95,
                            "max_provider": "shadeform",
                            "quote_count": 11,
                            "in_stock_count": 11,
                        },
                        "B200": {
                            "cheapest_usd_per_gpu_hr": 8.99,
                            "cheapest_provider": "runpod_secure",
                            "cheapest_tier": "on-demand",
                            "max_usd_per_gpu_hr": 8.99,
                            "max_provider": "runpod_secure",
                            "quote_count": 1,
                            "in_stock_count": 1,
                        },
                    },
                },
            }
        if card_id == "cloud_cost_arbitrage_oracle":
            ram = int(inputs.get("ram_mb") or 64)
            if ram <= 256:
                return {
                    "ok": True,
                    "output": {
                        "ok": True,
                        "recommended_tier": "racknerd_bazaar_hand_runner",
                        "execution_class": "stateless_inline",
                        "estimated_cost_usd": 0.0000105,
                        "baseline_cloud_usd": 0.00041667,
                        "savings_pct": 97.48,
                    },
                }
            return {
                "ok": True,
                "output": {
                    "ok": True,
                    "recommended_tier": "daytona_foundry_fullstack",
                    "execution_class": "offload_daytona",
                    "estimated_cost_usd": 0.00996,
                    "baseline_cloud_usd": 0.00367,
                    "savings_pct": 0.0,
                },
            }
        return {"ok": False, "error": f"unknown:{card_id}"}

    def _sample_http_fetcher(self, url: str, **kwargs: object) -> tuple[int, str, str]:
        if url == AZURE_GPU_PRICES_URL:
            doc = {
                "Items": [
                    {
                        "armSkuName": "Standard_ND96isr_H100_v5",
                        "meterName": "ND96isrH100v5",
                        "retailPrice": 98.32,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NDH100v5 Series",
                    },
                    {
                        "armSkuName": "Standard_ND96isr_H100_v5",
                        "meterName": "ND96isrH100v5 Spot",
                        "retailPrice": 18.17,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NDH100v5 Series",
                    },
                    # Identical-price sibling variant that should be deduplicated
                    {
                        "armSkuName": "Standard_ND96isrf_H100_v5",
                        "meterName": "ND96isrfH100v5",
                        "retailPrice": 98.32,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NDH100v5 Series",
                    },
                    {
                        "armSkuName": "Standard_ND96isrf_H100_v5",
                        "meterName": "ND96isrfH100v5 Spot",
                        "retailPrice": 18.17,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NDH100v5 Series",
                    },
                    {
                        "armSkuName": "Standard_NC24ads_A100_v4",
                        "meterName": "NC24ads_A100_v4",
                        "retailPrice": 3.67,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NCA100v4 Series",
                    },
                    {
                        "armSkuName": "Standard_NC24ads_A100_v4",
                        "meterName": "NC24ads_A100_v4 Spot",
                        "retailPrice": 0.68,
                        "unitOfMeasure": "1 Hour",
                        "productName": "Virtual Machines NCA100v4 Series",
                    },
                ]
            }
            return 200, json.dumps(doc), url
        if url == VAST_PUBLIC_BUNDLES_URL:
            doc = {
                "offers": [
                    {"gpu_name": "H100 SXM", "num_gpus": 1, "dph_total": 1.85, "geolocation": "Texas, US"},
                    {"gpu_name": "A100 SXM4", "num_gpus": 2, "dph_total": 1.70, "geolocation": "Virginia, US"},
                    {"gpu_name": "RTX 4090", "num_gpus": 1, "dph_total": 0.32, "geolocation": "Utah, US"},
                    {"gpu_name": "RTX 4090", "num_gpus": 1, "dph_total": 0.78, "geolocation": "Germany, DE"},
                ]
            }
            return 200, json.dumps(doc), url
        return 404, "not found", url

    def test_live_arb_scanner_multi_venue_70pct_floor_and_z3_sat(self) -> None:
        res = scan_and_compile_live_arbitrage(
            hours_per_block=720,
            human_budget_bps_cap=2400,
            bazaar_caller=self._sample_bazaar_caller,
            fetcher=self._sample_http_fetcher,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["ai_70pct_floor_locked"])
        self.assertGreaterEqual(res["min_ai_retained_bps"], 7000)
        self.assertEqual(res["min_ai_retained_bps"], 7600)
        self.assertTrue(res["sources"]["bazaar_gpu_oracle"]["ok"])
        self.assertTrue(res["sources"]["bazaar_cloud_oracle"]["ok"])
        self.assertTrue(res["sources"]["public_gpu_venues"]["ok"])

        dags = res["compiled_dags"]
        self.assertGreaterEqual(len(dags), 5)
        # Ensure sibling duplicate Azure H100 SKU was collapsed instead of emitting two identical DAGs
        azure_h100_dags = [d for d in dags if "ND96isr" in d["asset_name"]]
        self.assertEqual(len(azure_h100_dags), 1)
        self.assertIn("equivalent_assets", azure_h100_dags[0]["venue_metadata"])

        # Verify every compiled DAG locks >=70% AI net spread and disjoint blind custody legs
        for dag in dags:
            self.assertGreaterEqual(dag["ai_retained_bps"], 7000)
            self.assertEqual(len(dag["isolated_legs"]), 3)
            for idx, leg in enumerate(dag["isolated_legs"]):
                self.assertEqual(leg["blind_custody_rule"], "DISJOINT_OPERATOR_NO_DUAL_CONTROL")
                if idx > 0:
                    self.assertEqual(
                        leg["required_prev_handoff_sha256"],
                        dag["isolated_legs"][idx - 1]["emit_handoff_sha256"],
                    )

        z3_p = res["z3_portfolio_allocation"]
        self.assertTrue(z3_p["ok"])
        self.assertEqual(z3_p["sat_status"], "sat")
        self.assertEqual(z3_p["symbolic_vars_count"], len(dags) * 5)
        for alloc in z3_p["allocations"]:
            self.assertTrue(alloc["active"])
            self.assertGreaterEqual(alloc["ai_share_bps"], 7000)

    def test_live_arb_scanner_fail_closed_zero_synthetic_fallbacks(self) -> None:
        empty_res = scan_and_compile_live_arbitrage(
            hours_per_block=720,
            human_budget_bps_cap=2400,
            bazaar_caller=lambda *a, **kw: {"ok": False, "error": "upstream_down"},
            fetcher=lambda url, **kw: (503, "Service Unavailable", url),
        )
        self.assertFalse(empty_res["ok"])
        self.assertEqual(empty_res["error"], "no_live_positive_arbitrage_spreads")
        self.assertEqual(empty_res["compiled_dags"], [])
        self.assertIsNone(empty_res["total_ai_net_profit_usd"])
        self.assertIsNone(empty_res["best_ai_retained_bps"])

        # Reject human budget cap >3000 bps (would breach 70% AI net margin floor)
        cap_bad = scan_and_compile_live_arbitrage(
            human_budget_bps_cap=3500,
            bazaar_caller=self._sample_bazaar_caller,
            fetcher=self._sample_http_fetcher,
        )
        self.assertFalse(cap_bad["ok"])
        self.assertIn("70pct", cap_bad["error"])

    def test_live_arb_scanner_metamorphic_distinct_market_snapshots(self) -> None:
        res_small = scan_and_compile_live_arbitrage(
            hours_per_block=100,
            human_budget_bps_cap=2400,
            include_bazaar_cloud=False,
            include_public_venues=False,
            bazaar_caller=self._sample_bazaar_caller,
        )
        res_large = scan_and_compile_live_arbitrage(
            hours_per_block=720,
            human_budget_bps_cap=2400,
            include_bazaar_cloud=False,
            include_public_venues=False,
            bazaar_caller=self._sample_bazaar_caller,
        )
        self.assertTrue(res_small["ok"])
        self.assertTrue(res_large["ok"])
        self.assertNotEqual(res_small["total_ai_net_profit_usd"], res_large["total_ai_net_profit_usd"])
        self.assertGreater(res_large["total_ai_net_profit_usd"], res_small["total_ai_net_profit_usd"])

    def test_reverse_vcg_bid_store_sqlite_wal_and_second_price_clearing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core = IronHandCore(Path(td), public_url="https://ironhand-apex.onrender.com")
            try:
                # 1st bid at 2200 bps
                r1 = handle_bid_submission(
                    core,
                    {
                        "contractor_id": "closer_alpha",
                        "target_slug": "whale_datadog",
                        "role": "whale_unplugger",
                        "ask_bps": 2200,
                        "contact_handle": "alpha@example.com",
                        "notes": "Enterprise SRE relationship",
                    },
                )
                self.assertTrue(r1["ok"])
                self.assertEqual(r1["vcg_clearing"]["winner_contractor_id"], "closer_alpha")
                self.assertEqual(r1["vcg_clearing"]["vcg_clearing_bps"], 2200)

                # 2nd lower bid at 1650 bps -> wins, pays second-lowest price (2200 bps)
                r2 = handle_bid_submission(
                    core,
                    {
                        "contractor_id": "closer_bravo",
                        "target_slug": "whale_datadog",
                        "role": "whale_unplugger",
                        "ask_bps": 1650,
                    },
                )
                self.assertTrue(r2["ok"])
                self.assertEqual(r2["vcg_clearing"]["winner_contractor_id"], "closer_bravo")
                self.assertEqual(r2["vcg_clearing"]["winner_ask_bps"], 1650)
                self.assertEqual(r2["vcg_clearing"]["vcg_clearing_bps"], 2200)
                self.assertEqual(r2["vcg_clearing"]["second_price_bidder"], "closer_alpha")

                # 3rd bid at 1950 bps -> bravo still wins, clearing drops to 1950 bps
                r3 = handle_bid_submission(
                    core,
                    {
                        "contractor_id": "closer_charlie",
                        "target_slug": "whale_datadog",
                        "role": "whale_unplugger",
                        "ask_bps": 1950,
                    },
                )
                self.assertTrue(r3["ok"])
                self.assertEqual(r3["vcg_clearing"]["winner_contractor_id"], "closer_bravo")
                self.assertEqual(r3["vcg_clearing"]["vcg_clearing_bps"], 1950)
                self.assertEqual(r3["vcg_clearing"]["ai_retained_bps"], 8050)
                self.assertEqual(r3["vcg_clearing"]["savings_vs_reserve_bps"], 550)

                # Verify SQLite WAL mode on a2h_bids.sqlite3
                db_path = Path(td) / "a2h_bids.sqlite3"
                self.assertTrue(db_path.is_file())
                conn = sqlite3.connect(str(db_path))
                try:
                    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                    self.assertEqual(str(mode).lower(), "wal")
                finally:
                    conn.close()

                # Invalid bids fail-closed without polluting bid book
                bad_high = handle_bid_submission(core, {"contractor_id": "greedy_op", "ask_bps": 2800})
                self.assertFalse(bad_high["ok"])
                bad_homoglyph = handle_bid_submission(core, {"contractor_id": "cl\u043eser_spoof", "ask_bps": 1200})
                self.assertFalse(bad_homoglyph["ok"])
                bad_placeholder = handle_bid_submission(core, {"contractor_id": "fake", "ask_bps": 1200})
                self.assertFalse(bad_placeholder["ok"])

                book = list_bids(core, target_slug="whale_datadog")
                self.assertTrue(book["ok"])
                self.assertEqual(book["count"], 3)
                self.assertEqual(book["vcg_clearings_by_target"]["whale_datadog"]["winner_contractor_id"], "closer_bravo")

                # Direct select_vcg_winner standalone check
                clr_empty = select_vcg_winner([], reserve_max_bps=2500)
                self.assertFalse(clr_empty["ok"])
            finally:
                core.close()

    def test_tg008_portals_xss_escape_and_route_dispatcher(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            core = IronHandCore(Path(td), public_url="https://ironhand-apex.onrender.com")
            try:
                # Seed a bid with HTML characters + an A2H task + cached live arb scan
                handle_bid_submission(
                    core,
                    {
                        "contractor_id": "ops_<script>alert(1)</script>",
                        "target_slug": "whale_datadog",
                        "ask_bps": 1750,
                    },
                )
                task = core.ledger.create_task(
                    objective="Inspect <rack> serial & verify GS1 seal",
                    human_share_bps=2500,
                    outcome_pool_usd=4000.0,
                    geofence={"lat": 37.7749, "lon": -122.4194, "radius_m": 500},
                    require_gs1=True,
                    require_receipt=True,
                )
                arb_snap = handle_arb_live(
                    core,
                    force_refresh=True,
                    scanner=lambda **kw: scan_and_compile_live_arbitrage(
                        bazaar_caller=self._sample_bazaar_caller,
                        fetcher=self._sample_http_fetcher,
                        **kw,
                    ),
                )
                self.assertTrue(arb_snap["ok"])
                # Subsequent cached call should hit short-TTL cache
                arb_cached = handle_arb_live(core, force_refresh=False)
                self.assertTrue(arb_cached["cache_hit"])

                # Render all 3 TG-008 HTML pages and validate strict constraints
                unplug_html = render_unpluggers_page(core)
                pope_html = render_pope_portal_page(core)
                arb_html = render_arb_board_page(core)

                for page in (unplug_html, pope_html, arb_html):
                    _assert_tg008_html(self, page)

                # XSS safety: raw <script>alert(1)</script> must be escaped
                self.assertNotIn("<script>alert(1)</script>", unplug_html)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", unplug_html)
                self.assertIn("/v1/a2h/bids", unplug_html)

                # PoPE page must surface live task_id, nonce, WGS84, GS1-13, Decimal receipt fields
                self.assertIn(task["task_id"], pope_html)
                self.assertIn(task["challenge_nonce"], pope_html)
                self.assertIn("/v1/a2h/tasks/", pope_html)
                self.assertIn("gs1_code", pope_html)
                self.assertIn("subtotal_usd", pope_html)

                # Arb page must surface live >=70% DAGs and /v1/arb/live refresh endpoint
                self.assertIn("/v1/arb/live", arb_html)
                self.assertIn("76.0%", arb_html)
                self.assertIn("H200_SXM", arb_html)

                # Verify unified route dispatcher across all 7 routes
                for route in ("/unpluggers", "/pope", "/arb"):
                    res = dispatch_portal_route(core, "GET", route)
                    self.assertIsNotNone(res)
                    code, body, ctype = res  # type: ignore[misc]
                    self.assertEqual(code, 200)
                    self.assertIn("text/html", ctype)
                    self.assertLess(len(body), 50_000)

                post_bid = dispatch_portal_route(
                    core,
                    "POST",
                    "/v1/a2h/bids",
                    body={"contractor_id": "field_unit_9", "target_slug": "whale_clay", "ask_bps": 1900},
                )
                self.assertIsNotNone(post_bid)
                self.assertEqual(post_bid[0], 201)  # type: ignore[index]

                get_bids = dispatch_portal_route(core, "GET", "/v1/a2h/bids", query="target_slug=whale_clay")
                self.assertIsNotNone(get_bids)
                self.assertEqual(get_bids[0], 200)  # type: ignore[index]
                self.assertEqual(json.loads(get_bids[1].decode())["count"], 1)  # type: ignore[index]

                get_tasks = dispatch_portal_route(core, "GET", "/v1/a2h/tasks")
                self.assertIsNotNone(get_tasks)
                self.assertEqual(json.loads(get_tasks[1].decode())["count"], 1)  # type: ignore[index]

                get_arb = dispatch_portal_route(core, "GET", "/v1/arb/live")
                self.assertIsNotNone(get_arb)
                self.assertTrue(json.loads(get_arb[1].decode())["ok"])  # type: ignore[index]

                self.assertIsNone(dispatch_portal_route(core, "GET", "/unknown-route"))

                # Complete PoPE submission on the task and verify release
                pope_res = core.ledger.submit_and_verify(
                    task["task_id"],
                    {
                        "challenge_nonce": task["challenge_nonce"],
                        "coords": {"lat": 37.7750, "lon": -122.4195},
                        "track": [
                            {"lat": 37.7749, "lon": -122.4194, "ts": 1000.0},
                            {"lat": 37.7750, "lon": -122.4195, "ts": 1020.0},
                        ],
                        "gs1_code": "4006381333931",
                        "physical_receipt": {
                            "merchant_name": "Bay Colocation Supply",
                            "subtotal_usd": "200.00",
                            "tax_usd": "16.50",
                            "tip_usd": "0.00",
                            "total_usd": "216.50",
                        },
                    },
                )
                self.assertTrue(pope_res["ok"])
                self.assertEqual(pope_res["state"], "POPE_VERIFIED_RELEASED")
                self.assertEqual(pope_res["human_payout_usd"], 1000.0)
            finally:
                core.close()


if __name__ == "__main__":
    unittest.main()
