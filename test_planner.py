import csv
import json
import pathlib
import tempfile
import unittest

from migration_planner import (
    GIDNEY_2025,
    hndl_risk,
    is_quantum_vulnerable,
    load_inventory_csv,
    main as planner_main,
    migration_plan,
    scan_inventory,
    scan_systems,
)

HEADER = ["dept", "algo", "sensitivity", "public_exposure", "secrecy_years"]


class TestHndlModel(unittest.TestCase):
    def test_long_lived_data_migrate_now(self):
        risk = hndl_risk(100, qday_year=2035, current_year=2026)
        self.assertEqual(risk["data_must_remain_secret_until"], 2126)
        self.assertEqual(risk["exposure_window_years"], 91)
        self.assertTrue(risk["harvest_now_decrypt_later"])
        self.assertEqual(risk["action"], "MIGRATE NOW")
        self.assertIn("Gidney", risk["qday_reference"]["source"])
        self.assertEqual(risk["qday_reference"], GIDNEY_2025)

    def test_short_lived_data_schedule_migration(self):
        risk = hndl_risk(5, qday_year=2035, current_year=2026)
        self.assertEqual(risk["data_must_remain_secret_until"], 2031)
        self.assertEqual(risk["exposure_window_years"], -4)
        self.assertFalse(risk["harvest_now_decrypt_later"])
        self.assertEqual(risk["action"], "SCHEDULE MIGRATION")

    def test_negative_secrecy_rejected(self):
        with self.assertRaises(ValueError):
            hndl_risk(-1)

    def test_quantum_vulnerable_classification(self):
        for algo in ("RSA-2048", "RSA-3072", "ECC-P256", "ECC-P384", "DH-2048"):
            self.assertTrue(is_quantum_vulnerable(algo), algo)
        for algo in ("ML-KEM-768", "ML-DSA-65", "AES-256-GCM", "hybrid-PQC", ""):
            self.assertFalse(is_quantum_vulnerable(algo), algo)


class TestMigrationPlan(unittest.TestCase):
    def _rows(self):
        return [
            {"dept": "land", "algo": "RSA-2048", "sensitivity": "5", "public_exposure": "1", "secrecy_years": "100", "priority": "1"},
            {"dept": "health", "algo": "RSA-3072", "sensitivity": "3", "public_exposure": "0", "secrecy_years": "50", "priority": "2"},
            {"dept": "tax", "algo": "ECC-P256", "sensitivity": "2", "public_exposure": "0", "secrecy_years": "5", "priority": "3"},
            {"dept": "municipal", "algo": "ML-KEM-768", "sensitivity": "5", "public_exposure": "1", "secrecy_years": "100", "priority": "4"},
        ]

    def test_scan_risk_levels(self):
        scanned = {row["dept"]: row for row in scan_systems(self._rows())}
        self.assertEqual(scanned["land"]["risk"], "CRITICAL")
        self.assertEqual(scanned["health"]["risk"], "HIGH")
        self.assertEqual(scanned["tax"]["risk"], "MEDIUM")
        self.assertEqual(scanned["municipal"]["risk"], "LOW")
        self.assertFalse(scanned["municipal"]["quantum_vulnerable"])

    def test_scan_inventory_report(self):
        report = scan_inventory(self._rows(), qday_year=2035)
        self.assertEqual(report["summary"]["total"], 4)
        self.assertEqual(report["summary"]["vulnerable"], 3)
        self.assertEqual(report["summary"]["not_vulnerable"], 1)
        self.assertEqual(report["summary"]["by_risk"], {
            "CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1,
        })
        self.assertEqual(report["summary"]["by_action"]["MIGRATE NOW"], 2)
        self.assertEqual(report["summary"]["by_action"]["SCHEDULE MIGRATION"], 1)
        self.assertEqual(report["summary"]["by_action"]["none, monitor"], 1)
        land = next(f for f in report["findings"] if f["dept"] == "land")
        self.assertTrue(land["quantum_vulnerable"])
        import time
        now_year = time.gmtime().tm_year
        self.assertEqual(land["data_must_remain_secret_until"], now_year + 100)
        self.assertEqual(land["exposure_window_years"], now_year + 100 - 2035)
        self.assertEqual(land["action"], "MIGRATE NOW")
        municipal = next(f for f in report["findings"] if f["dept"] == "municipal")
        self.assertFalse(municipal["quantum_vulnerable"])
        self.assertEqual(municipal["action"], "none, monitor")

    def test_wave_assignment_and_scoring(self):
        plan = migration_plan(self._rows(), qday_year=2035)
        self.assertEqual(plan["summary"], {
            "wave_1_immediate": 1,
            "wave_2_next": 1,
            "wave_3_scheduled": 1,
            "monitor": 1,
        })
        self.assertEqual(plan["waves"]["wave_1_immediate"][0]["dept"], "land")
        self.assertEqual(plan["waves"]["wave_1_immediate"][0]["action"], "MIGRATE NOW")
        self.assertEqual(plan["waves"]["wave_2_next"][0]["dept"], "health")
        self.assertEqual(plan["waves"]["wave_3_scheduled"][0]["dept"], "tax")
        self.assertEqual(plan["waves"]["monitor"][0]["dept"], "municipal")
        self.assertEqual(plan["waves"]["monitor"][0]["action"], "none, monitor")
        # Only requested fields are emitted in the report rows.
        self.assertEqual(
            set(plan["waves"]["wave_1_immediate"][0]),
            {"dept", "algo", "secrecy_years", "risk", "migration_score", "action"},
        )
        self.assertIn("qday_reference", plan)


class TestInventoryCsv(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def _write_csv(self, rows, header=HEADER):
        path = pathlib.Path(self._tmp.name) / "inventory.csv"
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            writer.writerows(rows)
        return path

    def test_valid_csv_loads(self):
        path = self._write_csv([["land", "RSA-2048", "5", "1", "100"]])
        rows = load_inventory_csv(path)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["dept"], "land")

    def test_missing_required_columns_rejected(self):
        path = self._write_csv([["land", "RSA-2048", "5"]], header=["dept", "algo", "sensitivity"])
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            load_inventory_csv(path)

    def test_empty_csv_rejected(self):
        path = self._write_csv([])
        with self.assertRaisesRegex(ValueError, "no data rows"):
            load_inventory_csv(path)

    def test_invalid_integer_rejected(self):
        path = self._write_csv([["land", "RSA-2048", "five", "1", "100"]])
        with self.assertRaisesRegex(ValueError, "must be integers"):
            load_inventory_csv(path)

    def test_invalid_public_exposure_rejected(self):
        path = self._write_csv([["land", "RSA-2048", "5", "maybe", "100"]])
        with self.assertRaisesRegex(ValueError, "public_exposure"):
            load_inventory_csv(path)

    def test_missing_file_rejected(self):
        with self.assertRaisesRegex(ValueError, "not found"):
            load_inventory_csv("/nonexistent/inventory.csv")

    def test_planner_cli_writes_report(self):
        import contextlib
        import io

        inv = self._write_csv([["land", "RSA-2048", "5", "1", "100"]])
        out = pathlib.Path(self._tmp.name) / "plan.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = planner_main(["--inventory", str(inv), "--out", str(out), "--qday-year", "2035"])
        self.assertEqual(rc, 0)
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["wave_1_immediate"], 1)


if __name__ == "__main__":
    unittest.main()
