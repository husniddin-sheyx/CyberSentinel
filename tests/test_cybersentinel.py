"""Unit & Integration tests for CyberSentinel."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Ensure project root is on sys.path
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Use isolated temp DB for tests
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp_db.name).as_posix()}"

from fastapi.testclient import TestClient  # noqa: E402
from backend.main import app  # noqa: E402
from ml.dataset_gen import generate_lab_dataset  # noqa: E402
from ml.pipeline import audit_dataset, normalize_schema  # noqa: E402


class TestCyberSentinel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client_cm = TestClient(app)
        cls.client = cls.client_cm.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client_cm.__exit__(None, None, None)
        try:
            os.unlink(_tmp_db.name)
        except OSError:
            pass

    def _login(self, username: str, password: str) -> str:
        r = self.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["access_token"]

    def test_01_dataset_schema_and_audit(self):
        df = generate_lab_dataset(n_rows=200, seed=7)
        norm = normalize_schema(df)
        self.assertEqual(len(norm), 200)
        report = audit_dataset(df)
        self.assertEqual(report["row_count"], 200)
        self.assertGreater(report["attack_ratio"], 0.05)

    def test_02_health_and_models_seeded(self):
        r = self.client.get("/api/v1/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["model_loaded"])

        token = self._login("admin", "Admin123!")
        m = self.client.get("/api/v1/models", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(m.status_code, 200)
        names = {x["name"] for x in m.json()}
        self.assertEqual(names, {"rule_based", "isolation_forest", "supervised_rf"})

    def test_03_rbac_viewer_blocked_from_mutation(self):
        reg = self.client.post(
            "/api/v1/auth/register",
            json={"username": "viewer1", "email": "v1@test.local", "password": "Viewer123!", "role": "viewer"},
        )
        self.assertEqual(reg.status_code, 200)
        v_token = reg.json()["access_token"]
        r = self.client.post(
            "/api/v1/telemetry/simulate",
            json={"count": 2, "attack_ratio": 0.5},
            headers={"Authorization": f"Bearer {v_token}"},
        )
        self.assertEqual(r.status_code, 403)

    def test_04_ingest_dedup_case_feedback_and_audit(self):
        token = self._login("analyst", "Analyst123!")
        headers = {"Authorization": f"Bearer {token}"}

        dos_flow = {
            "src_ip": "10.0.9.99",
            "dst_ip": "192.168.1.10",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "TCP",
            "duration_ms": 5000.0,
            "fwd_packets": 600,
            "bwd_packets": 5,
            "bytes_per_sec": 650000.0,
            "packets_per_sec": 950.0,
            "syn_flag_count": 90,
            "ack_flag_count": 4,
            "rst_flag_count": 8,
            "true_label": "DoS_Hulk",
        }
        r1 = self.client.post("/api/v1/telemetry/ingest", json=dos_flow, headers=headers)
        self.assertEqual(r1.status_code, 200)
        d1 = r1.json()
        self.assertTrue(d1["is_anomaly"])
        self.assertTrue(d1["alert"]["is_new"])
        alert_id = d1["alert"]["id"]
        case_id = d1["alert"]["case_id"]

        # Second identical flow must deduplicate (is_new == False, hit_count == 2)
        r2 = self.client.post("/api/v1/telemetry/ingest", json=dos_flow, headers=headers)
        self.assertEqual(r2.status_code, 200)
        d2 = r2.json()
        self.assertFalse(d2["alert"]["is_new"])
        self.assertEqual(d2["alert"]["hit_count"], 2)

        # Mark false_positive and verify FPR updates
        u = self.client.patch(f"/api/v1/alerts/{alert_id}", json={"status": "false_positive"}, headers=headers)
        self.assertEqual(u.status_code, 200)
        summary = self.client.get("/api/v1/dashboard/summary", headers=headers).json()
        self.assertGreater(summary["analyst_fpr"], 0.0)

        # Update case workflow
        c = self.client.patch(f"/api/v1/cases/{case_id}", json={"status": "closed", "summary": "Verified lab test"}, headers=headers)
        self.assertEqual(c.status_code, 200)
        self.assertEqual(c.json()["status"], "closed")

        # Audit logs recorded
        logs = self.client.get("/api/v1/audit-logs", headers=headers).json()
        actions = [l["action"] for l in logs]
        self.assertIn("alert_update", actions)
        self.assertIn("case_update", actions)


if __name__ == "__main__":
    unittest.main()
