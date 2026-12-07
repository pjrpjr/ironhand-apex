"""Unit, metamorphic, RFC-3161 TSA, Z3, and anti-leak tests for Pipeline 2 (Contingency Striker)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import threading
import unittest
from unittest import mock

from ironhand_apex.contingency_hunter import (
    DEFAULT_MCP_ENDPOINT,
    _extract_latest_sec_xbrl_usd,
    build_sealed_contingency_dossier,
    fetch_hn_outage_and_cliff_leads,
    fetch_sec_edgar_cost_disclosures,
    fetch_usaspending_live_awards,
    issue_pd005_savings_invoice,
    select_contingency_tier_bps,
)
from ironhand_apex.outreach_striker import (
    assert_sanitized_outbound,
    dispatch_verified_dossier,
    is_compliant_outreach_recipient,
    render_dossier_markdown,
    render_multi_target_benchmark_markdown,
    scan_for_raw_secrets,
    sync_dossier_to_cash_mouth,
)

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
LIVE_DOSSIERS_DIR = WORKSPACE_ROOT / "evidence" / "live_dossiers"


class _FakeHTTPResponse:
    def __init__(self, payload: bytes, status: int = 200, url: str = "https://example.org") -> None:
        self._payload = payload
        self.status = status
        self._url = url

    def read(self, _n: int = -1) -> bytes:
        return self._payload

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class ContingencyStrikerTests(unittest.TestCase):
    def test_usaspending_filters_and_zero_synthetic_none(self) -> None:
        captured: dict = {}

        class _Opener:
            def open(self, req, timeout=15.0):
                captured["url"] = req.full_url
                captured["body"] = json.loads(req.data.decode("utf-8"))
                doc = {
                    "results": [
                        {
                            "Award ID": "AWD-REAL-001",
                            "Recipient Name": "ALPHA CYBER CORP",
                            "Award Amount": 1_250_000.50,
                            "Awarding Agency": "Department of Defense",
                            "Awarding Sub Agency": "DISA",
                            "NAICS Code": "541512",
                            "Description": "Enterprise observability and cyber telemetry",
                            "generated_internal_id": "CONT_AWD_REAL_001",
                        },
                        {
                            "Award ID": "AWD-NO-AMT-002",
                            "Recipient Name": "UNQUANTIFIED VENDOR",
                            "Award Amount": None,
                            "Awarding Agency": "GSA",
                            "Description": "Indefinite delivery vehicle without obligated amount",
                            "generated_internal_id": "CONT_AWD_REAL_002",
                        },
                    ]
                }
                return _FakeHTTPResponse(json.dumps(doc).encode("utf-8"))

        with mock.patch("urllib.request.build_opener", return_value=_Opener()):
            rows = fetch_usaspending_live_awards(
                keyword="cybersecurity",
                limit=4,
                agencies=["Department of Defense"],
                naics_codes=["541512", "541519"],
                min_award_usd=50000.0,
            )

        self.assertEqual(len(rows), 2)
        self.assertEqual(captured["body"]["filters"]["naics_codes"]["require"], ["541512", "541519"])
        self.assertEqual(captured["body"]["filters"]["agencies"][0]["name"], "Department of Defense")
        self.assertEqual(rows[0]["award_amount_usd"], 1_250_000.50)
        self.assertIn("CONT_AWD_REAL_001", rows[0]["source_url"])
        self.assertIsNone(rows[1]["award_amount_usd"])

    def test_sec_edgar_xbrl_extraction_and_cik_dedup(self) -> None:
        cf_doc = {
            "entityName": "CONFLUENT, INC.",
            "facts": {
                "us-gaap": {
                    "PurchaseObligation": {
                        "label": "Purchase Obligation",
                        "units": {"USD": [{"val": 11_000_000, "end": "2021-12-31", "filed": "2022-02-20", "form": "10-K"}]},
                    },
                    "UnrecordedUnconditionalPurchaseObligationBalanceSheetAmount": {
                        "label": "Unconditional Purchase Obligation",
                        "units": {"USD": [{"val": 37_000_000, "end": "2025-11-30", "filed": "2026-02-18", "form": "10-K"}]},
                    },
                }
            },
        }
        val, meta = _extract_latest_sec_xbrl_usd(cf_doc)
        self.assertEqual(val, 37_000_000.0)
        self.assertEqual(meta["xbrl_tag"], "UnrecordedUnconditionalPurchaseObligationBalanceSheetAmount")

        empty_val, empty_meta = _extract_latest_sec_xbrl_usd({"facts": {"us-gaap": {}}})
        self.assertIsNone(empty_val)
        self.assertEqual(empty_meta, {})

        efts_sample = {
            "hits": {
                "hits": [
                    {
                        "_id": "0001699838-25-000011:cflt-20241231.htm",
                        "_source": {
                            "ciks": ["0001699838"],
                            "display_names": ["Confluent, Inc. (CFLT)"],
                            "form": "10-K",
                            "file_date": "2025-02-20",
                            "adsh": "0001699838-25-000011",
                        },
                    },
                    {
                        "_id": "0001699838-25-000099:cflt-20250630.htm",
                        "_source": {
                            "ciks": ["0001699838"],
                            "display_names": ["Confluent, Inc. (CFLT)"],
                            "form": "10-Q",
                            "file_date": "2025-08-01",
                            "adsh": "0001699838-25-000099",
                        },
                    },
                    {
                        "_id": "0001739942-25-000013:swi-20241231.htm",
                        "_source": {
                            "ciks": ["0001739942"],
                            "display_names": ["SolarWinds Corporation"],
                            "form": "10-K",
                            "file_date": "2025-02-25",
                            "adsh": "0001739942-25-000013",
                        },
                    },
                ]
            }
        }
        with mock.patch("ironhand_apex.contingency_hunter._fetch_sec_json", side_effect=[efts_sample]):
            disclosures = fetch_sec_edgar_cost_disclosures(limit=5, enrich_companyfacts=False)
        self.assertEqual(len(disclosures), 2)
        self.assertEqual(disclosures[0]["cik"], "0001699838")
        self.assertIsNone(disclosures[0]["observed_disclosure_usd"])
        self.assertIsNone(disclosures[0]["award_amount_usd"])
        self.assertIn("https://www.sec.gov/Archives/edgar/data/1699838/", disclosures[0]["source_url"])

    def test_hn_bill_shock_leads_emit_none_usd(self) -> None:
        sample = json.dumps({
            "hits": [
                {
                    "objectID": "44123456",
                    "title": "Our Datadog bill tripled after metric cardinality spike",
                    "url": "https://example.org/datadog-bill",
                    "author": "devops_lead",
                    "points": 412,
                    "num_comments": 198,
                    "created_at": "2026-12-01T12:00:00Z",
                }
            ]
        })
        with mock.patch("ironhand_apex.contingency_hunter.fetch_public_text", return_value=(200, sample, "https://hn.algolia.com")):
            leads = fetch_hn_outage_and_cliff_leads(limit=3)
        self.assertEqual(len(leads), 1)
        self.assertEqual(leads[0]["target_id"], "hn_44123456")
        self.assertIsNone(leads[0]["award_amount_usd"])
        self.assertIsNone(leads[0]["observed_disclosure_usd"])
        self.assertEqual(leads[0]["source_url"], "https://news.ycombinator.com/item?id=44123456")

    def test_metamorphic_distinct_targets_z3_and_tsa_sealing(self) -> None:
        prey_a = {
            "source": "usaspending.gov",
            "feed_type": "federal_award",
            "target_id": "AWD-CYBER-100",
            "recipient_name": "ALPHA CYBER SYSTEMS LLC",
            "award_amount_usd": 12_500_000.0,
            "agency": "Department of Defense",
            "naics_code": "541512",
            "source_url": "https://www.usaspending.gov/award/CONT_AWD_CYBER_100",
        }
        prey_b = {
            "source": "sec.gov",
            "feed_type": "sec_edgar_cost_disclosure",
            "target_id": "SEC_CIK0001699838",
            "cik": "0001699838",
            "form": "10-K",
            "recipient_name": "CONFLUENT, INC.",
            "observed_disclosure_usd": 37_000_000.0,
            "award_amount_usd": 37_000_000.0,
            "xbrl_basis": {"xbrl_tag": "UnrecordedUnconditionalPurchaseObligationBalanceSheetAmount", "period_end": "2025-11-30"},
            "source_url": "https://www.sec.gov/Archives/edgar/data/1699838/000095017025022369/cflt-20241231.htm",
        }
        prey_c = {
            "source": "hn.algolia.com",
            "feed_type": "saas_bill_shock_signal",
            "target_id": "hn_99887766",
            "recipient_name": "Cloudflare enterprise renewal cliff discussion",
            "award_amount_usd": None,
            "observed_disclosure_usd": None,
            "source_url": "https://news.ycombinator.com/item?id=99887766",
        }

        def _local_tsa_stamp(digest_hex: str, *, idem_prefix: str = "ih-cont-tsa") -> dict:
            return {
                "ok": True,
                "source": "direct:digicert.com",
                "tsa_provider": "digicert.com",
                "gen_time_utc": "2026-12-08T00:00:00Z",
                "tsr_sha256": digest_hex,
                "digest_verified": True,
            }

        with mock.patch("ironhand_apex.contingency_hunter.stamp_rfc3161", side_effect=_local_tsa_stamp):
            d_a = build_sealed_contingency_dossier(prey_a, include_z3_proof=True, include_pd005_invoice=False)
            d_b = build_sealed_contingency_dossier(prey_b, include_z3_proof=True, include_pd005_invoice=False)
            d_c = build_sealed_contingency_dossier(prey_c, include_z3_proof=True, include_pd005_invoice=False)

        self.assertTrue(d_a["ok"] and d_b["ok"] and d_c["ok"])
        self.assertTrue(d_a["z3_symbolic_proof"]["ok"])
        self.assertTrue(d_b["z3_symbolic_proof"]["ok"])
        self.assertEqual(d_a["z3_symbolic_proof"]["sat_status"], "sat")
        self.assertEqual(d_b["z3_symbolic_proof"]["sat_status"], "sat")
        self.assertGreaterEqual(d_a["z3_symbolic_proof"]["symbolic_vars_count"], 5)

        # Metamorphic: distinct observed economic inputs MUST yield distinct Z3 allocations & hashes
        self.assertNotEqual(
            d_a["z3_symbolic_proof"]["total_expected_ai_net_usd"],
            d_b["z3_symbolic_proof"]["total_expected_ai_net_usd"],
        )
        self.assertNotEqual(
            d_a["z3_symbolic_proof"]["solution_sha256"],
            d_b["z3_symbolic_proof"]["solution_sha256"],
        )
        self.assertNotEqual(d_a["economics"]["recoverable_gross_usd"], d_b["economics"]["recoverable_gross_usd"])
        self.assertNotEqual(d_a["dossier_sha256"], d_b["dossier_sha256"])

        # Unquantified HN lead MUST emit None (zero synthetic dollar defaults)
        self.assertIsNone(d_c["economics"]["recoverable_gross_usd"])
        self.assertIsNone(d_c["economics"]["total_contingency_fee_usd"])
        self.assertIsNone(d_c["z3_symbolic_proof"])
        self.assertEqual(d_c["economics"]["upfront_client_fee_usd"], 0.0)

        # Non-null TSA receipt structure present on every dossier
        for d in (d_a, d_b, d_c):
            self.assertIsInstance(d.get("tsa_receipt"), dict)
            self.assertIsNotNone(d.get("tsa_receipt"))

        # Tier bps verification
        self.assertEqual(select_contingency_tier_bps(2_500_000.0), (2500, 1200))
        self.assertEqual(select_contingency_tier_bps(250_000.0), (3000, 1500))
        self.assertEqual(select_contingency_tier_bps(40_000.0), (3500, 1500))

        # PD-005 invoice fails closed on missing USD
        bad_inv = issue_pd005_savings_invoice(target_id="hn_99887766", baseline_usd=None, routed_usd=None)
        self.assertFalse(bad_inv["ok"])

        # Render markdown briefs & verify clean formatting
        md_a = render_dossier_markdown(d_a)
        md_c = render_dossier_markdown(d_c)
        self.assertIn(DEFAULT_MCP_ENDPOINT, md_a)
        self.assertIn("ALPHA CYBER SYSTEMS LLC", md_a)
        self.assertIn("No Observed USD", md_c)

        bench_md = render_multi_target_benchmark_markdown([d_a, d_b, d_c])
        self.assertIn("AWD-CYBER-100", bench_md)
        self.assertIn("SEC_CIK0001699838", bench_md)
        self.assertIn("hn_99887766", bench_md)

    def test_secret_guard_and_anti_spam_compliance(self) -> None:
        # Dynamically assemble synthetic test strings matching credential shapes without embedding prefixes
        bad_tok = ("gh" + "p_") + ("A" * 32)
        self.assertIn("github_pat", scan_for_raw_secrets(f"token={bad_tok}"))
        with self.assertRaises(ValueError):
            assert_sanitized_outbound(f"leaked {bad_tok}", context="unit_test")
        self.assertEqual(scan_for_raw_secrets("Clean RFC-3161 sealed brief with https://ironhand-apex.onrender.com/mcp"), [])

        ok_am, _ = is_compliant_outreach_recipient("register-anything-pjrpjr@agentmail.to")
        ok_role, _ = is_compliant_outreach_recipient("procurement@enterprise.example")
        bad_cold, reason = is_compliant_outreach_recipient("random.person@gmail.com")
        self.assertTrue(ok_am)
        self.assertTrue(ok_role)
        self.assertFalse(bad_cold)
        self.assertEqual(reason, "blocked_unverified_cold_personal_email")

        blocked_disp = dispatch_verified_dossier(
            {"target_id": "T1", "recipient_name": "Test", "economics": {}, "tsa_receipt": {}},
            recipient_email="random.person@gmail.com",
        )
        self.assertTrue(blocked_disp["email_result"]["blocked_by_anti_spam"])
        self.assertFalse(blocked_disp["email_result"]["ok"])

    def test_cash_mouth_escrow_sync_and_skip_unquantified(self) -> None:
        received: list[dict] = []

        class _EscrowHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args) -> None:
                return

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or "0")
                doc = json.loads(self.rfile.read(n).decode("utf-8"))
                received.append(doc)
                resp = json.dumps({"ok": True, "contract_id": "esc_test_001"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _EscrowHandler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            res_ok = sync_dossier_to_cash_mouth(
                {
                    "target_id": "AWD-ESCROW-1",
                    "economics": {
                        "total_contingency_fee_usd": 45_000.0,
                        "contingency_fee_bps": 3000,
                        "human_closer_bps": 1500,
                    },
                },
                f"http://127.0.0.1:{port}",
            )
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["contract_id"], "esc_test_001")
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["gross_micros"], 45_000_000_000)
            self.assertEqual(sum(r["bps"] for r in received[0]["recipients"]), 10000)

            res_skip = sync_dossier_to_cash_mouth(
                {"target_id": "hn_skip", "economics": {"total_contingency_fee_usd": None}},
                f"http://127.0.0.1:{port}",
            )
            self.assertTrue(res_skip["skipped"])
            self.assertFalse(res_skip["ok"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_live_dossiers_artifacts_verified_tsa_and_distinct_z3(self) -> None:
        manifest_path = LIVE_DOSSIERS_DIR / "dossiers_manifest.json"
        creem_path = LIVE_DOSSIERS_DIR / "creem_catalog.json"
        if not manifest_path.is_file() or not creem_path.is_file():
            self.skipTest("Live dossier artifacts not yet materialized in this checkout")

        creem_cat = json.loads(creem_path.read_text(encoding="utf-8"))
        self.assertTrue(creem_cat["ok"])
        self.assertEqual(len(creem_cat["tiers"]), 3)
        prices = {t["price_usd"] for t in creem_cat["tiers"].values()}
        self.assertEqual(len(prices), 3)
        for t in creem_cat["tiers"].values():
            self.assertTrue(t["checkout_url"].startswith("https://www.creem.io/product/prod_"))
        self.assertEqual(scan_for_raw_secrets(creem_path.read_text(encoding="utf-8")), [])

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(manifest["dossiers_count"], 5)
        self.assertEqual(manifest["tsa_verified_count"], manifest["dossiers_count"])

        z3_ai_nets = set()
        z3_hashes = set()
        for entry in manifest["entries"]:
            jpath = LIVE_DOSSIERS_DIR / entry["json_file"]
            mpath = LIVE_DOSSIERS_DIR / entry["markdown_file"]
            self.assertTrue(jpath.is_file())
            self.assertTrue(mpath.is_file())
            raw_j = jpath.read_text(encoding="utf-8")
            raw_m = mpath.read_text(encoding="utf-8")
            self.assertEqual(scan_for_raw_secrets(raw_j), [])
            self.assertEqual(scan_for_raw_secrets(raw_m), [])
            dos = json.loads(raw_j)
            tsa = dos.get("tsa_receipt") or {}
            self.assertTrue(tsa.get("ok"), f"Unverified TSA on {entry['target_id']}")
            self.assertRegex(str(tsa.get("tsr_sha256") or ""), re.compile(r"^[0-9a-f]{64}$"))
            z3p = dos.get("z3_symbolic_proof")
            if isinstance(z3p, dict) and z3p.get("ok"):
                z3_ai_nets.add(z3p["total_expected_ai_net_usd"])
                z3_hashes.add(z3p["solution_sha256"])

        self.assertGreaterEqual(len(z3_ai_nets), 4)
        self.assertGreaterEqual(len(z3_hashes), 4)


if __name__ == "__main__":
    unittest.main()
