"""Quantum-risk attack/detection/remediation simulation over an inventory CSV.

Honest scope:
- Detection flags algorithms in the quantum-vulnerable set (RSA/ECC/DH).
- The Shor circuit is an educational N=15 order-finding simulation; it is NOT
  an attack on real RSA-2048/ECC.
- Remediation uses the real liboqs gateway (ML-KEM-768 + ML-DSA-65) with
  in-memory ephemeral keys and verifies an encrypt/decrypt round-trip.

No hardcoded packet dataset or bundled sample inventory is used: the caller
must supply an inventory CSV path.
"""
from __future__ import annotations

import argparse
import sys
from typing import Any, Dict, List, Optional

from crypto import SovereignGateway, load_config
from migration_planner import (
    DEFAULT_QDAY_YEAR,
    hndl_risk,
    is_quantum_vulnerable,
    load_inventory_csv,
)


def _risk_for_row(years: int, qday_year: int) -> Dict[str, Any]:
    return hndl_risk(years, qday_year=qday_year)


def run_simulation(inventory_path: str, qday_year: int = DEFAULT_QDAY_YEAR) -> int:
    rows = load_inventory_csv(inventory_path)
    config = load_config()
    gateway = SovereignGateway(config=config)  # ephemeral in-memory keys (simulation only)

    vulnerable_rows = [
        row for row in rows if is_quantum_vulnerable(str(row.get("algo", "")))
    ]
    shor_result: Optional[Dict[str, Any]] = None
    if vulnerable_rows:
        from simulation.shor import run_shor_demo

        shor_result = run_shor_demo()
        print(
            f"[SHOR] backend={shor_result['backend']} attempts={shor_result['attempts']} "
            f"measured |{shor_result['bitstring']}> -> r={shor_result['r']} "
            f"-> factors {shor_result['p']} x {shor_result['q']} = 15"
        )
        print(
            "[SHOR] educational N=15 simulation only; real RSA-2048/ECC break "
            "requires CRQC-scale quantum hardware.\n"
        )
    else:
        print("[SHOR] skipped: inventory contains no quantum-vulnerable algorithms.\n")

    print(
        f"[GATEWAY] active_kem={config['active_kem']} active_sig={config['active_sig']} "
        f"hybrid_mode={config['hybrid_mode']} (in-memory ephemeral keys)\n"
    )

    total = len(rows)
    vulnerable_count = 0
    remediations_verified = 0
    resistant_count = 0
    failures: List[str] = []

    for idx, row in enumerate(rows, start=2):
        dept = str(row.get("dept", "")).strip()
        algo = str(row.get("algo", "")).strip()
        years = int(row.get("secrecy_years"))
        sensitivity = int(row.get("sensitivity"))
        exposure = str(row.get("public_exposure", "")).strip()
        vulnerable = is_quantum_vulnerable(algo)
        hndl = _risk_for_row(years, qday_year)

        print(
            f"[{idx - 1:02d}] dept={dept} algo={algo} sensitivity={sensitivity} "
            f"public_exposure={exposure} secrecy={years}y"
        )
        if not vulnerable:
            resistant_count += 1
            print(f"     [RESISTED] {algo} is not in the quantum-vulnerable set (no migration required)\n")
            continue

        vulnerable_count += 1
        print(f"     [DETECTED] {algo} is quantum-vulnerable (Shor/HNDL exposure)")
        print(
            f"     [HNDL] data secret until {hndl['data_must_remain_secret_until']}, "
            f"Q-Day={qday_year} ({hndl['exposure_window_years']:+}y) => {hndl['action']}"
        )

        records = row.get("records_at_risk")
        payload = (
            f"SIMULATED RECORD | dept={dept} | original_algo={algo} | "
            f"records_at_risk={records if records not in (None, '') else 'n/a'}"
        ).encode("utf-8")
        try:
            bundle = gateway.protect(dept, payload)
            recovered = gateway.unprotect(dept, bundle)
            ok = recovered == payload
        except Exception as exc:
            failures.append(f"row {idx - 1} ({dept}/{algo}): {exc}")
            print(f"     [REMEDIATE] FAIL: {exc}\n")
            continue
        if not ok:
            failures.append(f"row {idx - 1} ({dept}/{algo}): round-trip mismatch")
            print("     [REMEDIATE] FAIL: round-trip mismatch\n")
            continue
        remediations_verified += 1
        print(
            f"     [REMEDIATE] dept={dept} alg={bundle['alg']} sig={bundle['sig_alg']} "
            f"kid={bundle['kid']} round-trip=PASS signed=yes\n"
        )

    print("=" * 72)
    print(
        f"SIMULATION COMPLETE | rows={total} vulnerable={vulnerable_count} "
        f"remediations_verified={remediations_verified} resistant={resistant_count}"
    )
    if failures:
        print(f"FAILURES: {len(failures)}")
        for failure in failures:
            print(f" - {failure}")
        return 1
    if remediations_verified != vulnerable_count:
        print("ERROR: not all vulnerable rows were remediated")
        return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Simulate quantum-risk detection and remediation over an inventory CSV"
    )
    parser.add_argument("--inventory", required=True, help="Path to inventory CSV")
    parser.add_argument(
        "--qday-year",
        type=int,
        default=DEFAULT_QDAY_YEAR,
        help=f"Q-Day planning year (default {DEFAULT_QDAY_YEAR})",
    )
    args = parser.parse_args(argv)
    try:
        return run_simulation(args.inventory, qday_year=args.qday_year)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
