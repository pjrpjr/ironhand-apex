"""Unit, metamorphic, and live HTTP wire-protocol parity tests for Pipeline 1 cleanroom drop-ins."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import zlib

from ironhand_apex.cleanroom_dropins import (
    ClayWaterfallStore,
    DatadogTelemetryStore,
    compile_takeover_bundle,
    compute_exact_waterfall_economics,
    create_clay_server,
    create_datadog_server,
    detect_adapter_kind,
    enrich_domain_waterfall,
    generate_datadog_migration_kit,
    normalize_public_domain,
    parse_datadog_query,
)
from ironhand_apex.common import sha256_jcs, utc_now_iso, verify_hmac_jcs
from ironhand_apex.lstar_core import (
    build_openapi_protocol_oracle,
    learn_mealy_lstar,
    synthesize_cleanroom_python,
    verify_cleanroom_equivalence,
)
from ironhand_apex.whale_protocol_parasite import compile_live_takeover_kit


def _http_req(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers or {}))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=5) as resp:
            return int(getattr(resp, "status", 200)), resp.read(262_144).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            err_txt = exc.read(65_536).decode("utf-8", errors="replace") if exc.fp else ""
            return int(exc.code), err_txt
        finally:
            exc.close()


def _make_distilled_fixture(
    target_name: str,
    pricing_url: str,
    annual_incumbent_usd: float | None,
) -> dict:
    slug = target_name.lower().replace(" ", "_")
    spec = {
        "openapi": "3.0.3",
        "paths": {
            f"/v1/{slug}/ingest": {"post": {"operationId": f"ingest_{slug}", "security": [{"bearer": []}]}},
            f"/v1/{slug}/query": {"get": {"operationId": f"query_{slug}", "security": [{"bearer": []}]}},
            "/v1/health": {"get": {"operationId": "health"}},
        },
        "components": {"securitySchemes": {"bearer": {"type": "http"}}},
    }
    oracle, ops = build_openapi_protocol_oracle(spec, name=target_name)
    fsm, meta = learn_mealy_lstar(oracle, extra_depth=1)
    diff = verify_cleanroom_equivalence(oracle, fsm, num_sequences=64)
    src = synthesize_cleanroom_python(fsm, ops, class_name=f"CleanRoom{target_name.replace(' ', '')}")
    econ = (
        {
            "annual_incumbent_usd": annual_incumbent_usd,
            "cleanroom_infra_cost_usd": 72.0,
            "annual_gross_savings_usd": round(annual_incumbent_usd - 72.0, 2),
            "ironhand_takeover_fee_usd": round((annual_incumbent_usd - 72.0) * 0.2, 2),
            "human_unplugger_perpetual_25pct_usd": round((annual_incumbent_usd - 72.0) * 0.05, 2),
            "tco_collapse_pct": round((annual_incumbent_usd - 72.0) / annual_incumbent_usd * 100.0, 2),
        }
        if annual_incumbent_usd
        else {
            "annual_incumbent_usd": None,
            "cleanroom_infra_cost_usd": 72.0,
            "annual_gross_savings_usd": None,
            "ironhand_takeover_fee_usd": None,
            "human_unplugger_perpetual_25pct_usd": None,
            "tco_collapse_pct": None,
        }
    )
    doc = {
        "ok": True,
        "distilled_at_utc": utc_now_iso(),
        "target_name": target_name,
        "pricing_url": pricing_url,
        "openapi_url": "",
        "seat_count": 100,
        "pricing_intel": {"ok": annual_incumbent_usd is not None, "annual_incumbent_usd": annual_incumbent_usd},
        "hn_pain_signals_count": 0,
        "hn_pain_signals": [],
        "lstar_mealy_fsm": fsm.to_dict(),
        "lstar_stats": meta,
        "differential_equivalence": diff,
        "bazaar_pd006_witness": {},
        "dd2vm_witness": {},
        "operations_siphoned": ops,
        "economics": econ,
        "cleanroom_code_sha256": sha256_jcs({"src": src}),
        "cleanroom_source": src,
    }
    doc["digest_sha256"] = sha256_jcs(doc)
    return doc


def _stub_public_osint_fetcher(url: str, headers: dict[str, str], timeout_sec: float) -> tuple[int, object | None]:
    if "cloudflare-dns.com/dns-query" in url and "acme-cloud.io" in url:
        if "type=MX" in url:
            return 200, {"Answer": [{"data": "10 aspmx.l.google.com."}]}
        if "_dmarc." in url and "type=TXT" in url:
            return 200, {"Answer": [{"data": '"v=DMARC1; p=reject;"'}]}
        if "type=TXT" in url:
            return 200, {"Answer": [{"data": '"v=spf1 include:_spf.google.com ~all"'}]}
        if "type=A" in url:
            return 200, {"Answer": [{"data": "93.184.216.34"}]}
    if "rdap.org/domain/acme-cloud.io" in url:
        return 200, {
            "events": [
                {"eventAction": "registration", "eventDate": "2019-04-10T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2028-04-10T00:00:00Z"},
            ],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare Registrar"]]]},
                {"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "Acme Cloud Inc."]]]},
            ],
            "nameservers": [{"ldhName": "ns1.cloudflare.com"}, {"ldhName": "ns2.cloudflare.com"}],
            "status": ["client transfer prohibited"],
        }
    if "api.github.com/orgs/acme-cloud" in url and "/repos" not in url:
        return 200, {
            "login": "acme-cloud",
            "name": "Acme Cloud Engineering",
            "blog": "https://acme-cloud.io",
            "location": "San Francisco, CA",
            "email": "eng@acme-cloud.io",
            "public_repos": 42,
            "followers": 310,
        }
    if "api.github.com/orgs/acme-cloud/repos" in url:
        return 200, [{"language": "Rust"}, {"language": "Python"}, {"language": "Go"}]
    if "api.github.com/repos/acme-cloud/core/commits" in url:
        return 200, [
            {"commit": {"author": {"name": "Alice Dev", "email": "alice@acme-cloud.io"}}},
            {"commit": {"author": {"name": "Bot User", "email": "bot@users.noreply.github.com"}}},
        ]
    if "hn.algolia.com/api/v1/search_by_date" in url and "acme-cloud.io" in url:
        return 200, {
            "hits": [
                {
                    "objectID": "41234567",
                    "title": "Why Acme Cloud replaced Datadog with cleanroom metrics",
                    "points": 188,
                    "num_comments": 64,
                    "created_at": "2026-10-01T12:00:00Z",
                }
            ]
        }
    return 404, None


class CleanroomDropInsTests(unittest.TestCase):
    def test_datadog_dropin_full_wire_protocol_and_alerts(self) -> None:
        parsed = parse_datadog_query("max:system.cpu.user{env:prod,service:billing}")
        self.assertEqual(parsed["aggr"], "max")
        self.assertEqual(parsed["metric"], "system.cpu.user")
        self.assertEqual(parsed["required_tags"], ["env:prod", "service:billing"])

        with tempfile.TemporaryDirectory() as td:
            api_key = "ih_dd_test_key_999"
            store = DatadogTelemetryStore(Path(td) / "dd.sqlite3")
            srv = create_datadog_server(store, host="0.0.0.0", port=0, api_key=api_key)
            port = int(srv.server_address[1])
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                now_sec = int(time.time())

                st_h, b_h = _http_req(f"{base}/health")
                self.assertEqual(st_h, 200)
                self.assertEqual(json.loads(b_h)["storage"], "sqlite-wal")

                # Auth enforcement on /api/v1/validate
                st_bad, _ = _http_req(f"{base}/api/v1/validate", headers={"DD-API-KEY": "wrong"})
                self.assertEqual(st_bad, 403)
                st_ok_hdr, b_ok = _http_req(f"{base}/api/v1/validate", headers={"DD-API-KEY": api_key})
                self.assertEqual(st_ok_hdr, 200)
                self.assertTrue(json.loads(b_ok)["valid"])
                st_ok_qs, _ = _http_req(f"{base}/api/v1/validate?api_key={api_key}")
                self.assertEqual(st_ok_qs, 200)

                # Create real threshold monitor
                mon_body = json.dumps(
                    {
                        "name": "Prod CPU High",
                        "query": "avg(last_5m):avg:system.cpu.user{env:prod} > 80.0",
                    }
                ).encode("utf-8")
                st_m, b_m = _http_req(
                    f"{base}/api/v1/monitor",
                    method="POST",
                    body=mon_body,
                    headers={"Content-Type": "application/json", "DD-API-KEY": api_key},
                )
                self.assertEqual(st_m, 201)
                self.assertEqual(json.loads(b_m)["threshold"], 80.0)

                # Ingest gzipped /api/v2/series (prod firing alert + staging non-matching tag)
                v2_payload = json.dumps(
                    {
                        "series": [
                            {
                                "metric": "system.cpu.user",
                                "type": 3,
                                "points": [
                                    {"timestamp": now_sec - 20, "value": 92.5},
                                    {"timestamp": now_sec - 10, "value": 55.0},
                                ],
                                "resources": [{"name": "api-01", "type": "host"}],
                                "tags": ["env:prod", "service:billing"],
                                "unit": "percent",
                            },
                            {
                                "metric": "system.cpu.user",
                                "type": 3,
                                "points": [{"timestamp": now_sec - 20, "value": 99.0}],
                                "resources": [{"name": "stg-01", "type": "host"}],
                                "tags": ["env:staging"],
                            },
                        ]
                    }
                ).encode("utf-8")
                st_v2, b_v2 = _http_req(
                    f"{base}/api/v2/series",
                    method="POST",
                    body=gzip.compress(v2_payload),
                    headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "DD-API-KEY": api_key},
                )
                self.assertEqual(st_v2, 202)
                self.assertEqual(json.loads(b_v2), {"errors": []})

                # Ingest deflate-compressed /api/v1/series
                v1_payload = json.dumps(
                    {
                        "series": [
                            {
                                "metric": "http.requests.count",
                                "points": [[now_sec - 5, 14.0], [now_sec - 5, 26.0]],
                                "type": "count",
                                "host": "api-01",
                                "tags": ["env:prod"],
                            }
                        ]
                    }
                ).encode("utf-8")
                st_v1, b_v1 = _http_req(
                    f"{base}/api/v1/series",
                    method="POST",
                    body=zlib.compress(v1_payload),
                    headers={"Content-Type": "application/json", "Content-Encoding": "deflate", "DD-API-KEY": api_key},
                )
                self.assertEqual(st_v1, 202)
                self.assertEqual(json.loads(b_v1), {"status": "ok"})

                # Ingest gzipped /api/v2/logs
                logs_payload = json.dumps(
                    [
                        {
                            "ddsource": "python",
                            "service": "billing",
                            "hostname": "api-01",
                            "status": "error",
                            "ddtags": "env:prod",
                            "message": "Datadog bill shock eliminated",
                            "timestamp": now_sec * 1000,
                        }
                    ]
                ).encode("utf-8")
                st_l, b_l = _http_req(
                    f"{base}/api/v2/logs",
                    method="POST",
                    body=gzip.compress(logs_payload),
                    headers={"Content-Type": "application/json", "Content-Encoding": "gzip", "DD-API-KEY": api_key},
                )
                self.assertEqual(st_l, 202)
                self.assertEqual(json.loads(b_l), {})

                # Query filtered prod CPU points (must exclude staging 99.0!)
                q1 = urllib.parse.quote("avg:system.cpu.user{env:prod}")
                st_q1, b_q1 = _http_req(
                    f"{base}/api/v1/query?from={now_sec - 60}&to={now_sec + 60}&query={q1}",
                    headers={"DD-API-KEY": api_key},
                )
                self.assertEqual(st_q1, 200)
                q1_doc = json.loads(b_q1)
                self.assertEqual(q1_doc["status"], "ok")
                self.assertEqual([pt[1] for pt in q1_doc["series"][0]["pointlist"]], [92.5, 55.0])

                # Query sum aggregation on v1 series
                q2 = urllib.parse.quote("sum:http.requests.count{env:prod}")
                st_q2, b_q2 = _http_req(
                    f"{base}/api/v1/query?from={now_sec - 60}&to={now_sec + 60}&query={q2}",
                    headers={"DD-API-KEY": api_key},
                )
                self.assertEqual(st_q2, 200)
                self.assertEqual(json.loads(b_q2)["series"][0]["pointlist"][0][1], 40.0)

                # Verify alert fired ONLY for prod 92.5 (staging 99.0 ignored by tag filter, 55.0 recovered state to OK)
                st_a, b_a = _http_req(f"{base}/api/v1/alerts", headers={"DD-API-KEY": api_key})
                self.assertEqual(st_a, 200)
                alerts = json.loads(b_a)["alerts"]
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["observed_value"], 92.5)

                # Verify persisted logs query
                st_lg, b_lg = _http_req(f"{base}/api/v1/logs?service=billing&status=error", headers={"DD-API-KEY": api_key})
                self.assertEqual(st_lg, 200)
                self.assertEqual(len(json.loads(b_lg)["logs"]), 1)

                # Verify Prometheus /metrics exposition
                st_p, b_p = _http_req(f"{base}/metrics")
                self.assertEqual(st_p, 200)
                self.assertIn("ironhand_dd_series_points_total 5", b_p)
                self.assertIn("ironhand_dd_logs_total 1", b_p)
                self.assertIn("system_cpu_user{", b_p)
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_datadog_migration_kit_generation_and_no_fabricated_economics(self) -> None:
        kit = generate_datadog_migration_kit(
            customer_domain="payments.acme.io",
            takeover_endpoint="https://dd-cleanroom.acme.io",
            annual_dd_usd=180000.0,
        )
        self.assertTrue(kit["ok"])
        self.assertIn("DD_DD_URL=https://dd-cleanroom.acme.io", kit["env_file"])
        self.assertIn("dd_url: \"https://dd-cleanroom.acme.io\"", kit["helm_values_yaml"])
        self.assertIn("/api/v1/validate", kit["migrate_sh"])
        self.assertEqual(kit["economics"]["annual_gross_savings_usd"], 179928.0)

        kit_unpriced = generate_datadog_migration_kit(
            customer_domain="payments.acme.io",
            takeover_endpoint="https://dd-cleanroom.acme.io",
            annual_dd_usd=None,
        )
        self.assertIsNone(kit_unpriced["economics"]["annual_incumbent_usd"])
        self.assertIsNone(kit_unpriced["economics"]["annual_gross_savings_usd"])

    def test_clay_waterfall_enrichment_zero_fabrication_and_http_server(self) -> None:
        self.assertEqual(normalize_public_domain("https://www.Acme-Cloud.io/pricing"), "acme-cloud.io")
        for bad in ("localhost.local", "127.0.0.1", "corp.internal", ""):
            with self.assertRaises(ValueError):
                normalize_public_domain(bad)

        # Verified public signals + exact Fraction economics
        with tempfile.TemporaryDirectory() as td:
            with ClayWaterfallStore(Path(td) / "clay.sqlite3") as store:
                res = enrich_domain_waterfall(
                    "acme-cloud.io",
                    github_org="acme-cloud",
                    github_repo="acme-cloud/core",
                    use_bazaar=False,
                    incumbent_credits_per_row=4,
                    incumbent_usd_per_credit=0.05,
                    annual_enrichment_rows=100_000,
                    store=store,
                    http_json_fetcher=_stub_public_osint_fetcher,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["mx_deliverable"])
                self.assertEqual(res["mail_provider"], "Google Workspace")
                self.assertEqual(res["rdap"]["registrar"], "Cloudflare Registrar")
                self.assertEqual(res["github"]["public_repos"], 42)
                # Ensure noreply email filtered to None
                contacts = res["github"]["verified_commit_contacts"]
                self.assertEqual(contacts[0]["public_commit_email"], "alice@acme-cloud.io")
                self.assertIsNone(contacts[1]["public_commit_email"])
                self.assertEqual(res["hn_mentions_count"], 1)
                self.assertEqual(res["cost_comparison"]["incumbent_usd_per_row_exact"], "1/5")
                self.assertEqual(res["cost_comparison"]["cleanroom_usd_per_row_exact"], "0/1")
                self.assertEqual(res["cost_comparison"]["annual_savings_usd"], 20000.0)
                self.assertEqual(res["cost_comparison"]["cost_collapse_pct"], 100.0)

                # Unverified domain MUST yield None fields, never fabricated strings/numbers
                res_missing = enrich_domain_waterfall(
                    "unverified-domain.example",
                    use_bazaar=False,
                    store=store,
                    http_json_fetcher=_stub_public_osint_fetcher,
                )
                self.assertIsNone(res_missing["mx_deliverable"])
                self.assertIsNone(res_missing["mail_provider"])
                self.assertIsNone(res_missing["organization_name"])
                self.assertIsNone(res_missing["public_contact_email"])
                self.assertIsNone(res_missing["rdap"]["registrar"])
                self.assertIsNone(res_missing["cost_comparison"]["incumbent_usd_per_row"])

            # Live HTTP Clay server wire test
            store_http = ClayWaterfallStore(Path(td) / "clay_http.sqlite3")
            srv = create_clay_server(store_http, host="0.0.0.0", port=0, http_json_fetcher=_stub_public_osint_fetcher)
            port = int(srv.server_address[1])
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                st_b, b_b = _http_req(
                    f"{base}/v1/waterfall/batch",
                    method="POST",
                    body=json.dumps(
                        {
                            "domains": [{"domain": "acme-cloud.io", "github_org": "acme-cloud"}],
                            "use_bazaar": False,
                            "incumbent_credits_per_row": 5,
                            "incumbent_usd_per_credit": 0.04,
                        }
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(st_b, 200)
                batch_doc = json.loads(b_b)
                self.assertEqual(batch_doc["count"], 1)
                self.assertEqual(batch_doc["results"][0]["mail_provider"], "Google Workspace")

                st_m, b_m = _http_req(f"{base}/metrics")
                self.assertEqual(st_m, 200)
                self.assertIn("ironhand_clay_enrichments_total 1", b_m)
            finally:
                srv.shutdown()
                srv.server_close()
                store_http.close()

        # Pure economics exact Fraction check
        econ_none = compute_exact_waterfall_economics(cleanroom_bazaar_micros_spent=200_000)
        self.assertIsNone(econ_none["annual_savings_usd"])
        self.assertEqual(econ_none["cleanroom_usd_per_row_exact"], "1/5")

    def test_migration_kit_compiler_all_adapters_and_metamorphic_distinctness(self) -> None:
        self.assertEqual(detect_adapter_kind("Datadog", "https://www.datadoghq.com/pricing/"), "datadog")
        self.assertEqual(detect_adapter_kind("Clay Enterprise", "https://www.clay.com/pricing"), "clay")
        self.assertEqual(detect_adapter_kind("Sentry", "https://sentry.io/pricing/"), "sentry")
        self.assertEqual(detect_adapter_kind("Arcade", "https://api.arcade.dev"), "arcade")

        with tempfile.TemporaryDirectory() as td:
            out_root = Path(td)
            dd_dist = _make_distilled_fixture("Datadog", "https://www.datadoghq.com/pricing/", 180000.0)
            sentry_dist = _make_distilled_fixture("Sentry", "https://sentry.io/pricing/", 36000.0)
            clay_dist = _make_distilled_fixture("Clay", "https://www.clay.com/pricing", 18000.0)
            arcade_dist = _make_distilled_fixture("Arcade", "https://api.arcade.dev", None)

            b_dd = compile_takeover_bundle(dd_dist, out_root, customer_domain="acme.io", include_tsa=False)
            b_se = compile_takeover_bundle(sentry_dist, out_root, customer_domain="acme.io", include_tsa=False)
            b_cl = compile_takeover_bundle(
                clay_dist,
                out_root,
                customer_domain="acme-cloud.io",
                include_tsa=False,
                clay_http_fetcher=_stub_public_osint_fetcher,
            )
            b_ar = compile_takeover_bundle(arcade_dist, out_root, customer_domain="acme.io", include_tsa=False)

            for bundle in (b_dd, b_se, b_cl, b_ar):
                self.assertTrue(bundle["ok"], f"Bundle failed wire parity: {bundle['wire_parity_verification']}")
                self.assertTrue(bundle["wire_parity_verification"]["ok"])
                manifest = json.loads(Path(bundle["manifest_path"]).read_text(encoding="utf-8"))
                # Verify every file hash in manifest matches actual file bytes on disk
                bdir = Path(bundle["bundle_dir"])
                for fname, meta in manifest["files"].items():
                    actual_sha = hashlib.sha256((bdir / fname).read_bytes()).hexdigest()
                    self.assertEqual(actual_sha, meta["sha256"])
                # Verify docker-compose binds 0.0.0.0
                self.assertIn("0.0.0.0:", (bdir / "docker-compose.yml").read_text(encoding="utf-8"))
                # Verify HMAC signature on unplugger bounty agreement
                ag = json.loads((bdir / "unplugger_bounty_agreement.json").read_text(encoding="utf-8"))
                sig = ag.pop("signature")
                self.assertTrue(verify_hmac_jcs(ag, sig["hmac_sha256"]))

            # Verify metamorphic distinctness across targets
            payouts = {
                b_dd["unplugger_bounty_agreement"]["unplugger_annual_payout_usd"],
                b_se["unplugger_bounty_agreement"]["unplugger_annual_payout_usd"],
                b_cl["unplugger_bounty_agreement"]["unplugger_annual_payout_usd"],
            }
            self.assertEqual(payouts, {9000.0, 1800.0, 900.0})
            self.assertEqual(len({b_dd["bundle_sha256"], b_se["bundle_sha256"], b_cl["bundle_sha256"], b_ar["bundle_sha256"]}), 4)
            # Unpriced Arcade must NOT fabricate spend
            self.assertEqual(b_ar["unplugger_bounty_agreement"]["status"], "AWAITING_OBSERVED_INVOICE")
            self.assertIsNone(b_ar["unplugger_bounty_agreement"]["annual_displaced_spend_usd"])

            # Verify Sentry DSN snippet & Datadog Helm values snippet exist
            self.assertIn("SENTRY_DSN=", b_se["migration_kit_snippets"]["env_file"])
            self.assertIn("DD_DD_URL", b_dd["migration_kit_snippets"]["helm_values_yaml"])

    def test_compile_live_takeover_kit_wrapper_api(self) -> None:
        dd_dist = _make_distilled_fixture("Datadog", "https://www.datadoghq.com/pricing/", 240000.0)
        with tempfile.TemporaryDirectory() as td:
            with mock.patch("ironhand_apex.whale_protocol_parasite.distill_live_target", return_value=dd_dist):
                res = compile_live_takeover_kit(
                    "Datadog",
                    "https://www.datadoghq.com/pricing/",
                    customer_domain="enterprise.example",
                    observed_annual_spend_usd=240000.0,
                    out_dir=Path(td),
                    verify_wire_parity=True,
                    include_tsa=False,
                )
            self.assertTrue(res["ok"])
            self.assertEqual(res["adapter_kind"], "datadog")
            self.assertTrue(res["wire_parity_verification"]["ok"])
            self.assertEqual(res["unplugger_bounty_agreement"]["unplugger_annual_payout_usd"], 12000.0)
            self.assertEqual(res["unplugger_bounty_agreement"]["unplugger_recurring_bps"], 2500)

    def test_emitted_standalone_bundles_boot_without_ironhand_package(self) -> None:
        """Verify emitted cleanroom_adapter.py runs standalone with zero ironhand_apex on PYTHONPATH."""
        with tempfile.TemporaryDirectory() as td:
            out_root = Path(td)
            for name, url, spend in (
                ("Datadog", "https://www.datadoghq.com/pricing/", 120000.0),
                ("Clay", "https://www.clay.com/pricing", 24000.0),
                ("Sentry", "https://sentry.io/pricing/", 48000.0),
            ):
                dist = _make_distilled_fixture(name, url, spend)
                b = compile_takeover_bundle(
                    dist,
                    out_root,
                    customer_domain="standalone.example",
                    verify_wire_parity=False,
                    include_tsa=False,
                )
                bdir = Path(b["bundle_dir"])
                clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                proc = subprocess.run(
                    [sys.executable, "cleanroom_adapter.py", "--help"],
                    cwd=str(bdir),
                    env=clean_env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{name} standalone adapter failed: {proc.stderr}")
                self.assertIn("--host", proc.stdout)


if __name__ == "__main__":
    unittest.main()
