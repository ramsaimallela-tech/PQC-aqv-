"""HNDL (Harvest-Now-Decrypt-Later) risk scanner and migration planner.

Reads a caller-supplied inventory CSV and produces a wave-by-wave migration
roadmap prioritized by data secrecy lifetime vs Q-Day estimate (Gidney 2025
reference), quantum vulnerability, sensitivity, and public exposure.

Required CSV columns:
  dept, algo, sensitivity, public_exposure, secrecy_years
Optional CSV columns:
  key_len, records_at_risk, priority  (priority defaults to 0 if absent)
"""
from __future__ import annotations

import argparse
import csv
import json
import pathlib
import sys
import time
from typing import Any, Dict, List, Optional

# Gidney 2025 reference point (public estimate): ~1M noisy qubits / <1 week to
# break RSA-2048 under stated physical assumptions. Modeled as a configurable
# planning assumption, not a certainty.
GIDNEY_2025 = {
    "source": "Gidney, 2025 (Google Quantum AI) - rough RSA-2048 resource estimate",
    "rsa_2048_logical_qubits": 1399,
    "rsa_2048_physical_qubits_approx": "<1,000,000 (noisy)",
    "rsa_2048_runtime_approx": "<1 week (under stated assumptions)",
    "note": "Estimate, not a guarantee; used for migration-risk planning.",
}

QDAY_SCENARIOS = {
    "optimistic_attacker": 2030,
    "median_planning": 2035,
    "conservative": 2040,
}

VULNERABLE_ALGOS = {
    "RSA-1024", "RSA-2048", "RSA-3072",
    "ECC-P256", "ECC-P384", "DH-1024", "DH-2048",
}
REQUIRED_COLUMNS = ("dept", "algo", "sensitivity", "public_exposure", "secrecy_years")
DEFAULT_QDAY_YEAR = QDAY_SCENARIOS["median_planning"]


def hndl_risk(secrecy_years: int, qday_year: int = DEFAULT_QDAY_YEAR,
              current_year: Optional[int] = None) -> Dict[str, Any]:
    """Explicit HNDL argument: if data must remain secret past Q-Day, migrate now."""
    if secrecy_years < 0:
        raise ValueError("secrecy_years must be non-negative")
    now = current_year or time.gmtime().tm_year
    data_expiry_year = now + int(secrecy_years)
    exposure_window = data_expiry_year - qday_year
    harvest_now_risk = data_expiry_year >= qday_year
    return {
        "current_year": now,
        "secrecy_years": int(secrecy_years),
        "data_must_remain_secret_until": data_expiry_year,
        "qday_estimate_year": qday_year,
        "qday_reference": GIDNEY_2025,
        "exposure_window_years": exposure_window,
        "harvest_now_decrypt_later": harvest_now_risk,
        "action": "MIGRATE NOW" if harvest_now_risk else "SCHEDULE MIGRATION",
        "rationale": (
            f"Data must stay secret until {data_expiry_year}, but Q-Day is estimated at {qday_year} "
            f"(window {exposure_window:+} years). Captured ciphertext can be broken after Q-Day."
            if harvest_now_risk else
            f"Data expires before estimated Q-Day ({data_expiry_year} < {qday_year}), but monitor assumptions."
        ),
    }


def is_quantum_vulnerable(algo: str) -> bool:
    algo = (algo or "").strip()
    return algo in VULNERABLE_ALGOS or algo.startswith(("RSA", "ECC", "DH"))


def scan_systems(systems: List[Dict[str, Any]], qday_year: int = DEFAULT_QDAY_YEAR) -> List[Dict[str, Any]]:
    out = []
    for idx, s in enumerate(systems, start=2):
        algo = str(s.get("algo", "")).strip()
        try:
            years = int(s.get("secrecy_years"))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Row {idx}: invalid secrecy_years {s.get('secrecy_years')!r}") from exc
        hndl = hndl_risk(years, qday_year=qday_year)
        quantum_vulnerable = is_quantum_vulnerable(algo)
        public = str(s.get("public_exposure", "")).strip() == "1"
        if quantum_vulnerable and public and hndl["harvest_now_decrypt_later"]:
            risk = "CRITICAL"
        elif quantum_vulnerable and hndl["harvest_now_decrypt_later"]:
            risk = "HIGH"
        elif quantum_vulnerable:
            risk = "MEDIUM"
        else:
            risk = "LOW"
        out.append({**s, "risk": risk, "quantum_vulnerable": quantum_vulnerable,
                    "secrecy_years": years, "hndl": hndl,
                    "quantum_deadline": "Q-Day" if risk == "CRITICAL" else ("2035" if risk == "HIGH" else "2045")})
    return out


def _enrich_rows(systems: List[Dict[str, Any]], qday_year: int = DEFAULT_QDAY_YEAR) -> List[Dict[str, Any]]:
    scanned = scan_systems(systems, qday_year=qday_year)
    for row in scanned:
        years = int(row["secrecy_years"])
        row["hndl"] = hndl_risk(years, qday_year=qday_year)
        row["hndl_exposure_window"] = row["hndl"]["exposure_window_years"]
        try:
            sens = int(row.get("sensitivity", 3))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid sensitivity for '{row.get('dept')}': {row.get('sensitivity')!r}") from exc
        row["_sensitivity"] = sens
        exposure = 1 if str(row.get("public_exposure", row.get("exposure", "0"))).strip() in ("1", "public", "True", "true") else 0
        row["migration_score"] = (max(row["hndl_exposure_window"], 0) * 2) + (sens * 10) + (exposure * 15) + (20 if row["quantum_vulnerable"] else 0)
        row["action"] = row["hndl"]["action"] if row["quantum_vulnerable"] else "none, monitor"
    scanned.sort(key=lambda r: (-r["migration_score"], -int(r.get("priority", 0) or 0)))
    return scanned


def scan_inventory(systems: List[Dict[str, Any]], qday_year: int = DEFAULT_QDAY_YEAR) -> Dict[str, Any]:
    """Read-only vulnerability scan report for an inventory (no migration plan)."""
    enriched = _enrich_rows(systems, qday_year)
    findings = []
    for row in enriched:
        findings.append({
            "dept": row.get("dept", "?"),
            "algo": row.get("algo"),
            "quantum_vulnerable": bool(row["quantum_vulnerable"]),
            "risk": row["risk"],
            "sensitivity": row["_sensitivity"],
            "secrecy_years": row["secrecy_years"],
            "data_must_remain_secret_until": row["hndl"]["data_must_remain_secret_until"],
            "exposure_window_years": row["hndl"]["exposure_window_years"],
            "action": row["action"],
            "migration_score": row["migration_score"],
        })
    by_risk = {level: sum(1 for f in findings if f["risk"] == level)
               for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    by_action: Dict[str, int] = {}
    for finding in findings:
        by_action[finding["action"]] = by_action.get(finding["action"], 0) + 1
    vulnerable = sum(1 for f in findings if f["quantum_vulnerable"])
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "qday_assumption_year": qday_year,
        "qday_reference": GIDNEY_2025,
        "summary": {
            "total": len(findings),
            "vulnerable": vulnerable,
            "not_vulnerable": len(findings) - vulnerable,
            "by_risk": by_risk,
            "by_action": by_action,
        },
        "findings": findings,
    }


def migration_plan(systems: List[Dict[str, Any]], qday_year: int = DEFAULT_QDAY_YEAR) -> Dict[str, Any]:
    """Wave-by-wave migration roadmap prioritized by HNDL exposure and sensitivity."""
    scanned = _enrich_rows(systems, qday_year)
    waves: Dict[str, List[Dict[str, Any]]] = {
        "wave_1_immediate": [], "wave_2_next": [], "wave_3_scheduled": [], "monitor": []
    }
    for row in scanned:
        if row["quantum_vulnerable"] and row["hndl"]["harvest_now_decrypt_later"] and row["_sensitivity"] >= 4:
            waves["wave_1_immediate"].append(row)
        elif row["quantum_vulnerable"] and row["hndl"]["harvest_now_decrypt_later"]:
            waves["wave_2_next"].append(row)
        elif row["quantum_vulnerable"]:
            waves["wave_3_scheduled"].append(row)
        else:
            waves["monitor"].append(row)
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "qday_assumption_year": qday_year,
        "qday_reference": GIDNEY_2025,
        "policy": "Migrate systems whose data secrecy lifetime extends beyond Q-Day first (HNDL).",
        "waves": {
            k: [{
                "dept": r.get("dept", "?"),
                "algo": r.get("algo"),
                "secrecy_years": r.get("secrecy_years"),
                "risk": r.get("risk"),
                "migration_score": r.get("migration_score"),
                "action": r["action"],
            } for r in v]
            for k, v in waves.items()
        },
        "summary": {k: len(v) for k, v in waves.items()},
    }


def load_inventory_csv(path: str) -> List[Dict[str, str]]:
    """Load and validate a caller-supplied inventory CSV."""
    if not path:
        raise ValueError("An inventory CSV path is required (--inventory)")
    csv_path = pathlib.Path(path)
    if not csv_path.is_file():
        raise ValueError(f"Inventory CSV not found: '{csv_path}'")
    try:
        with open(csv_path, newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            fields = set(reader.fieldnames or [])
            missing = [c for c in REQUIRED_COLUMNS if c not in fields]
            if missing:
                raise ValueError(
                    f"Inventory CSV '{csv_path}' is missing required columns: {', '.join(missing)}. "
                    f"Required: {', '.join(REQUIRED_COLUMNS)}"
                )
            rows = list(reader)
    except OSError as exc:
        raise ValueError(f"Cannot read inventory CSV '{csv_path}': {exc}") from exc
    if not rows:
        raise ValueError(f"Inventory CSV '{csv_path}' has no data rows")
    for idx, row in enumerate(rows, start=2):
        if not (row.get("dept") or "").strip():
            raise ValueError(f"Row {idx}: 'dept' is empty")
        if not (row.get("algo") or "").strip():
            raise ValueError(f"Row {idx}: 'algo' is empty")
        try:
            int(row.get("secrecy_years"))
            int(row.get("sensitivity"))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Row {idx}: secrecy_years and sensitivity must be integers") from exc
        exposure = str(row.get("public_exposure", "")).strip()
        if exposure not in ("0", "1", "public", "True", "true"):
            raise ValueError(f"Row {idx}: public_exposure must be 0 or 1")
    return rows


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PQC migration planner (HNDL-driven)")
    parser.add_argument("--inventory", required=True, help="Path to inventory CSV")
    parser.add_argument("--out", default="migration_plan_report.json", help="Output JSON report path")
    parser.add_argument("--qday-year", type=int, default=DEFAULT_QDAY_YEAR,
                        help=f"Q-Day planning year (default {DEFAULT_QDAY_YEAR})")
    args = parser.parse_args(argv)
    try:
        inv = load_inventory_csv(args.inventory)
        plan = migration_plan(inv, qday_year=args.qday_year)
        pathlib.Path(args.out).write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Q-Day reference: {GIDNEY_2025['source']}")
    print(f"Q-Day planning year: {args.qday_year}")
    print("Wave summary:", json.dumps(plan["summary"]))
    for wave, items in plan["waves"].items():
        print(f"\n## {wave} ({len(items)} systems)")
        for it in items:
            print(f" - {str(it['dept']):<38} algo={str(it['algo']):<12} secrecy={it['secrecy_years']:>3}y  "
                  f"risk={str(it['risk']):<8} score={it['migration_score']:>3}  {it['action']}")
    print(f"\nWrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
