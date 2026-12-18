"""Command-line interface for the PQC crypto-agility gateway (liboqs-only).

Production commands:
  status       Show liboqs backend/config status
  encrypt      Encrypt a file into a signed versioned bundle JSON
  decrypt      Verify and decrypt a bundle JSON
  reencrypt    Re-encrypt/migrate a bundle under the active policy
  scan         Scan an inventory CSV for quantum-vulnerable systems
  plan         Build an HNDL-driven migration plan from an inventory CSV

Optional quantum-risk simulations (require requirements-sim.txt):
  simulate-attack --inventory CSV   Simulate detection/remediation on inventory
  simulate-shor                      Run Shor order-finding (N=15) demonstration
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys

from crypto import SovereignGateway, load_config
from keystore import KeyStoreError
from migration_planner import (
    DEFAULT_QDAY_YEAR,
    load_inventory_csv,
    migration_plan,
    scan_inventory,
)


def _gateway(args) -> SovereignGateway:
    return SovereignGateway(
        load_config(args.config),
        key_store_path=args.key_store,
    )


def _write_text(path_str: str, content: str) -> None:
    out = pathlib.Path(path_str)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")


def cmd_status(args) -> int:
    gw = SovereignGateway(load_config(args.config))
    status = gw.status()
    status["config_path"] = str(args.config) if args.config else "pqc_config.json (default)"
    status["cli_key_store"] = args.key_store
    print(json.dumps(status, indent=2))
    return 0


def cmd_encrypt(args) -> int:
    gw = _gateway(args)
    data = pathlib.Path(args.input).read_bytes()
    bundle = gw.protect(args.dept, data)
    _write_text(args.output, json.dumps(bundle, indent=2) + "\n")
    print(
        f"Encrypted {args.input} -> {args.output} "
        f"(dept={args.dept}, alg={bundle['alg']}, sig={bundle['sig_alg']}, kid={bundle['kid']})"
    )
    return 0


def cmd_decrypt(args) -> int:
    gw = _gateway(args)
    try:
        bundle = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Bundle '{args.input}' is not valid JSON: {exc}") from exc
    data = gw.unprotect(args.dept, bundle)
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(f"Decrypted {args.input} -> {args.output} (dept={args.dept})")
    return 0


def cmd_reencrypt(args) -> int:
    gw = _gateway(args)
    try:
        bundle = json.loads(pathlib.Path(args.input).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Bundle '{args.input}' is not valid JSON: {exc}") from exc
    new_bundle = gw.migrate_record(args.dept, bundle)
    _write_text(args.output, json.dumps(new_bundle, indent=2) + "\n")
    print(
        f"Re-encrypted {args.input} -> {args.output} "
        f"(dept={args.dept}, alg={new_bundle['alg']}, version={new_bundle['version']}, kid={new_bundle['kid']})"
    )
    return 0


def cmd_scan(args) -> int:
    rows = load_inventory_csv(args.inventory)
    report = scan_inventory(rows, qday_year=args.qday_year)
    summary = report["summary"]
    print(f"Q-Day planning year: {report['qday_assumption_year']}")
    print(
        f"Scanned {summary['total']} systems: vulnerable={summary['vulnerable']} "
        f"not_vulnerable={summary['not_vulnerable']}"
    )
    print(f"Risk counts: {json.dumps(summary['by_risk'])}")
    print("")
    for finding in report["findings"]:
        flag = "VULNERABLE" if finding["quantum_vulnerable"] else "OK"
        print(
            f"[{finding['risk']:<8}] {flag:<10} {finding['dept']:<30} "
            f"algo={str(finding['algo']):<12} secrecy={finding['secrecy_years']:>3}y "
            f"window={finding['exposure_window_years']:+}y action={finding['action']}"
        )
    if args.output:
        _write_text(args.output, json.dumps(report, indent=2) + "\n")
        print(f"\nWrote {args.output}")
    return 0


def cmd_plan(args) -> int:
    rows = load_inventory_csv(args.inventory)
    plan = migration_plan(rows, qday_year=args.qday_year)
    _write_text(args.output, json.dumps(plan, indent=2) + "\n")
    print(json.dumps(plan["summary"], indent=2))
    print(f"Wrote {args.output}")
    return 0


def cmd_simulate_attack(args) -> int:
    from simulation.attack_simulation import run_simulation

    return run_simulation(args.inventory, qday_year=args.qday_year)


def cmd_simulate_shor(args) -> int:
    from simulation.shor import main as shor_main

    return shor_main([])


def build_parser() -> argparse.ArgumentParser:
    default_key_store = os.environ.get("PQC_KEY_STORE", "keystore.json")
    p = argparse.ArgumentParser(
        description="PQC Crypto-Agility Gateway CLI (liboqs-only)"
    )
    p.add_argument("--config", help="Path to pqc_config.json (default: bundled config)")
    p.add_argument(
        "--key-store",
        default=default_key_store,
        help=f"Path to encrypted keystore (default: $PQC_KEY_STORE or {default_key_store})",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status", help="Show liboqs backend/config status")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("encrypt", help="Encrypt a file into a signed versioned bundle JSON")
    s.add_argument("--dept", default="general", help="Department profile name")
    s.add_argument("--in", dest="input", required=True, help="Plaintext input file")
    s.add_argument("--out", dest="output", required=True, help="Bundle JSON output file")
    s.set_defaults(func=cmd_encrypt)

    s = sub.add_parser("decrypt", help="Verify and decrypt a bundle JSON")
    s.add_argument("--dept", default="general", help="Department profile name")
    s.add_argument("--in", dest="input", required=True, help="Bundle JSON input file")
    s.add_argument("--out", dest="output", required=True, help="Plaintext output file")
    s.set_defaults(func=cmd_decrypt)

    s = sub.add_parser("reencrypt", help="Re-encrypt/migrate a bundle under the active policy")
    s.add_argument("--dept", default="general", help="Department profile name")
    s.add_argument("--in", dest="input", required=True, help="Bundle JSON input file")
    s.add_argument("--out", dest="output", required=True, help="Migrated bundle JSON output file")
    s.set_defaults(func=cmd_reencrypt)

    s = sub.add_parser("scan", help="Scan an inventory CSV for quantum-vulnerable systems")
    s.add_argument("--inventory", required=True, help="Path to inventory CSV")
    s.add_argument("--out", dest="output", help="Optional scan report JSON output path")
    s.add_argument(
        "--qday-year",
        type=int,
        default=DEFAULT_QDAY_YEAR,
        help=f"Q-Day planning year (default {DEFAULT_QDAY_YEAR})",
    )
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("plan", help="Build an HNDL-driven migration plan from an inventory CSV")
    s.add_argument("--inventory", required=True, help="Path to inventory CSV")
    s.add_argument("--out", dest="output", default="migration_plan_report.json", help="Plan JSON output path")
    s.add_argument(
        "--qday-year",
        type=int,
        default=DEFAULT_QDAY_YEAR,
        help=f"Q-Day planning year (default {DEFAULT_QDAY_YEAR})",
    )
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser(
        "simulate-attack",
        help="Simulate quantum-risk detection/remediation on an inventory CSV (needs qiskit-aer)",
    )
    s.add_argument("--inventory", required=True, help="Path to inventory CSV")
    s.add_argument(
        "--qday-year",
        type=int,
        default=DEFAULT_QDAY_YEAR,
        help=f"Q-Day planning year (default {DEFAULT_QDAY_YEAR})",
    )
    s.set_defaults(func=cmd_simulate_attack)

    s = sub.add_parser(
        "simulate-shor",
        help="Run honest Shor order-finding demonstration N=15 on a simulator (needs qiskit-aer)",
    )
    s.set_defaults(func=cmd_simulate_shor)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except (ValueError, KeyStoreError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
