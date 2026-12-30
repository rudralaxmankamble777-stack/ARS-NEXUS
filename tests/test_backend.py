import json
import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]


class BackendApiTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.old_db_env = os.environ.get("ARS_NEXUS_DB_PATH")
        os.environ["ARS_NEXUS_DB_PATH"] = str(Path(self.tmpdir.name) / "test.db")
        import backend
        self.client_ctx = TestClient(backend.app)
        self.client = self.client_ctx.__enter__()

    def tearDown(self):
        self.client_ctx.__exit__(None, None, None)
        if self.old_db_env is None:
            os.environ.pop("ARS_NEXUS_DB_PATH", None)
        else:
            os.environ["ARS_NEXUS_DB_PATH"] = self.old_db_env
        self.tmpdir.cleanup()

    def test_health_and_scenarios(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["status"], "ok")
        self.assertEqual(r.json()["saved_cases"], 0)

        scenarios = self.client.get("/api/scenarios").json()
        self.assertEqual({s["id"] for s in scenarios}, {"attack", "normal"})

        attack = self.client.get("/api/scenarios/attack").json()
        self.assertEqual(attack["result"]["score"], 95)
        self.assertEqual(attack["result"]["severity"], "HIGH")

    def test_upload_and_case_crud(self):
        raw = (ROOT / "data" / "attack.json").read_bytes()
        upload_resp = self.client.post(
            "/api/analyze/upload",
            files={"file": ("attack.json", raw, "application/json")},
        )
        self.assertEqual(upload_resp.status_code, 200)
        data = upload_resp.json()
        self.assertEqual(data["result"]["score"], 95)

        create_resp = self.client.post(
            "/api/cases",
            json={
                "case_name": "TEST_CASE",
                "source_label": "Upload: attack.json",
                "evidence_sha256": data["evidence_sha256"],
                "notes": "Verified via unit test",
                "evidence": data["evidence"],
            },
        )
        self.assertEqual(create_resp.status_code, 201)
        case_id = create_resp.json()["id"]

        listed = self.client.get("/api/cases").json()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["case_name"], "TEST_CASE")

        report_resp = self.client.get(f"/api/cases/{case_id}/report")
        self.assertEqual(report_resp.status_code, 200)
        self.assertEqual(report_resp.json()["summary"]["score"], 95)

        del_resp = self.client.delete(f"/api/cases/{case_id}")
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(self.client.get(f"/api/cases/{case_id}").status_code, 404)

    def test_invalid_payload_returns_400(self):
        bad = self.client.post("/api/analyze", json={"bad": "shape"})
        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
