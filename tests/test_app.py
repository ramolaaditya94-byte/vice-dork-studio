"""Automated unit & integration tests for VICE DORK OSINT Panel."""

import os
import tempfile
import unittest

# Point DB to a clean temporary directory during tests
_tmp_dir = tempfile.mkdtemp(prefix="vicedork_test_")
os.environ["DATA_DIR"] = _tmp_dir

import app as flask_module
from query_engine import build_google_dork


class TestQueryEngine(unittest.TestCase):
    def test_basic_escaping_and_grouping(self):
        res = build_google_dork(
            {
                "site": "https://example.com/",
                "filetypes": ["pdf", "xlsx"],
                "intitle": "index of, admin panel",
                "intitle_mode": "OR",
                "inurl": "inurl:/backup",
                "date_after": "2025-01-01",
                "date_before": "2026-12-31",
                "exclude_sites": "www.example.com",
                "exclusions": "inurl:privacy, sample doc",
            }
        )
        self.assertEqual(res["errors"], [])
        q = res["query"]
        self.assertIn("site:example.com", q)
        self.assertIn("(filetype:pdf OR filetype:xlsx)", q)
        self.assertIn('(intitle:"index of" OR intitle:"admin panel")', q)
        self.assertIn("inurl:/backup", q)
        self.assertIn("after:2025-01-01", q)
        self.assertIn("before:2026-12-31", q)
        self.assertIn("-site:www.example.com", q)
        self.assertIn("-inurl:privacy", q)
        self.assertIn('-"sample doc"', q)
        self.assertTrue(res["google_url"].startswith("https://www.google.com/search?q="))

    def test_invalid_date_order(self):
        res = build_google_dork({"site": "example.com", "date_after": "2026-10-01", "date_before": "2025-01-01"})
        self.assertTrue(len(res["errors"]) > 0)

    def test_unscoped_warning(self):
        res = build_google_dork({"intitle": "index of"})
        self.assertTrue(any("site:" in w for w in res["warnings"]))


class TestFlaskApp(unittest.TestCase):
    def setUp(self):
        flask_module.app.config["TESTING"] = True
        self.client = flask_module.app.test_client()

    def test_homepage_and_health(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"VICE DORK", r.data)

        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.get_json()["status"], "ok")

    def test_templates_and_operators(self):
        t = self.client.get("/api/templates")
        self.assertEqual(t.status_code, 200)
        data = t.get_json()
        self.assertGreaterEqual(data["total"], 20)

        t_filtered = self.client.get("/api/templates?category=configs&q=.env")
        self.assertEqual(t_filtered.status_code, 200)
        self.assertGreaterEqual(t_filtered.get_json()["total"], 1)

        ops = self.client.get("/api/operators")
        self.assertEqual(ops.status_code, 200)
        self.assertIn("site", ops.get_json()["operators"])

    def test_auth_and_history_lifecycle(self):
        # Unauthenticated history should return 401
        r0 = self.client.get("/api/history")
        self.assertEqual(r0.status_code, 401)

        # Demo login
        r1 = self.client.post("/api/auth/demo-login")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["user"]["email"], flask_module.DEMO_EMAIL)

        # Seeded history exists
        r2 = self.client.get("/api/history")
        self.assertEqual(r2.status_code, 200)
        self.assertGreaterEqual(r2.get_json()["count"], 3)

        # Save new history item
        r3 = self.client.post(
            "/api/history",
            json={
                "query_string": "site:example.com filetype:sql",
                "category": "databases",
                "fields": {"site": "example.com", "filetypes": ["sql"]},
                "notes": "Test lab check",
            },
        )
        self.assertEqual(r3.status_code, 201)
        new_id = r3.get_json()["id"]

        # Star and update note
        r4 = self.client.patch(f"/api/history/{new_id}", json={"is_starred": True, "notes": "Updated"})
        self.assertEqual(r4.status_code, 200)

        # Export CSV and JSON
        csv_r = self.client.get("/api/history/export?format=csv")
        self.assertEqual(csv_r.status_code, 200)
        self.assertIn(b"site:example.com filetype:sql", csv_r.data)

        json_r = self.client.get("/api/history/export?format=json")
        self.assertEqual(json_r.status_code, 200)

        # Delete entry
        r5 = self.client.delete(f"/api/history/{new_id}")
        self.assertEqual(r5.status_code, 200)

    def test_ai_advisor_and_third_party_guardrail(self):
        r = self.client.post("/api/ai/suggest", json={"intent": "find exposed backup files on targetcorp.com"})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["suggested_fields"]["site"], "example.com")
        self.assertIn("targetcorp.com", data["ethical_notice"])
        self.assertNotIn("targetcorp.com", data["built"]["query"])

        e = self.client.post("/api/ai/explain", json={"query": 'site:example.com inurl:.env intext:"DB_PASSWORD"'})
        self.assertEqual(e.status_code, 200)
        self.assertEqual(e.get_json()["risk_signal"], "Critical")

    def test_cse_unconfigured_graceful(self):
        r = self.client.post("/api/search/cse", json={"query": "site:example.com"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("configured", r.get_json())


if __name__ == "__main__":
    unittest.main()
