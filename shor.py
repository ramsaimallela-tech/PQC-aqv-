"""Honest Qiskit simulation of Shor order-finding for N=15, a=7.

This is a small, educational order-finding circuit. It runs on IBM Quantum
hardware when qiskit-ibm-runtime and credentials are available, otherwise on
the local Qiskit Aer simulator. It never fabricates factors: only counts whose
derived period is even and yields non-trivial gcd factors are reported.

Factoring N=15 does NOT break RSA-2048/ECC. Breaking real 2048-bit RSA requires
a cryptographically relevant quantum computer (CRQC).
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from fractions import Fraction
from typing import Any, Dict, Optional, Tuple

try:
    from qiskit import QuantumCircuit, transpile
    _QISKIT_AVAILABLE = True
except Exception:
    QuantumCircuit = transpile = None  # type: ignore[assignment]
    _QISKIT_AVAILABLE = False

try:
    from qiskit_ibm_runtime import QiskitRuntimeService, Sampler
    _IBM_RUNTIME_AVAILABLE = True
except Exception:
    QiskitRuntimeService = Sampler = None  # type: ignore[assignment]
    _IBM_RUNTIME_AVAILABLE = False

_IBM_CACHE: Optional[Dict[str, Any]] = None


def _require_qiskit() -> None:
    if not _QISKIT_AVAILABLE or QuantumCircuit is None:
        raise RuntimeError(
            "Qiskit is not installed. Install optional simulation dependencies: "
            "pip install -r requirements-sim.txt"
        )


def c_amod15(a: int, power: int):
    """Controlled multiplication by a^power mod 15 (a in {2,7,8,11,13})."""
    if a not in (2, 7, 8, 11, 13):
        raise ValueError("'a' must be 2, 7, 8, 11 or 13")
    circuit = QuantumCircuit(4)
    for _ in range(power):
        if a in (2, 13):
            circuit.swap(0, 1)
            circuit.swap(1, 2)
            circuit.swap(2, 3)
        if a in (7, 8):
            circuit.swap(2, 3)
            circuit.swap(1, 2)
            circuit.swap(0, 1)
        if a == 11:
            circuit.swap(1, 3)
            circuit.swap(0, 2)
        if a in (7, 11, 13):
            for qubit in range(4):
                circuit.x(qubit)
    gate = circuit.to_gate()
    gate.name = f"{a}^{power} mod 15"
    return gate.control()


def qft_dagger(qc, n: int) -> None:
    """Inverse QFT on the first n qubits."""
    for qubit in range(n // 2):
        qc.swap(qubit, n - qubit - 1)
    for j in range(n):
        for m in range(j):
            qc.cp(-math.pi / float(2 ** (j - m)), m, j)
        qc.h(j)


def qpe_shor(a: int = 7, n_count: int = 8):
    """Build the order-finding circuit for a mod 15 (4-qubit work register)."""
    _require_qiskit()
    qc = QuantumCircuit(4 + n_count, n_count)
    for q in range(n_count):
        qc.h(q)
    qc.x(n_count)  # work register starts in |1>
    for q in range(n_count):
        qc.append(c_amod15(a, 2**q), [q] + list(range(n_count, n_count + 4)))
    qft_dagger(qc, n_count)
    qc.measure(range(n_count), range(n_count))
    return qc


def try_factor_from_counts(
    counts: Dict[str, int], a: int, N: int, n_count: int
) -> Optional[Tuple[str, float, int, int, int]]:
    """Return (bitstring, phase, r, p, q) only for valid even-period factors."""
    total = sum(int(v) for v in counts.values())
    if total <= 0:
        return None
    for bitstring, _count in sorted(counts.items(), key=lambda kv: -int(kv[1])):
        if not isinstance(bitstring, str) or len(bitstring) != n_count:
            continue
        if bitstring == "0" * n_count:
            continue
        phase = int(bitstring, 2) / (2 ** n_count)
        if phase == 0:
            continue
        r = Fraction(phase).limit_denominator(N).denominator
        if r <= 0 or r % 2 != 0:
            continue
        x = pow(a, r // 2, N)
        p = math.gcd(x - 1, N)
        q = math.gcd(x + 1, N)
        if p * q == N and 1 < p < N and 1 < q < N:
            return bitstring, phase, r, min(p, q), max(p, q)
    return None


def _extract_counts(result: Any, n_count: int) -> Dict[str, int]:
    data = result.data
    if hasattr(data, "meas"):
        counts = data.meas.get_counts()
    elif hasattr(data, "c"):
        counts = data.c.get_counts()
    else:
        counts = result.get_counts()
    # Qiskit may include classical bits in reversed order; normalise width.
    normalized: Dict[str, int] = {}
    for bitstring, count in counts.items():
        bits = str(bitstring).replace(" ", "")
        if len(bits) > n_count:
            bits = bits[-n_count:]
        normalized[bits] = normalized.get(bits, 0) + int(count)
    return normalized


def _run_ibm(qc, *, a: int, N: int, n_count: int, shots: int, max_attempts: int) -> Optional[Dict[str, Any]]:
    if not _IBM_RUNTIME_AVAILABLE:
        return None
    token = os.environ.get("IBM_QUANTUM_TOKEN", "").strip()
    try:
        service = QiskitRuntimeService(channel="ibm_quantum_platform", token=token or None)
        backend = service.least_busy(simulator=False, operational=True)
    except Exception:
        return None
    backend_name = backend.name
    try:
        sampler = Sampler(mode=backend)
        transpiled = transpile(qc, backend)
        for attempt in range(1, max_attempts + 1):
            job = sampler.run([transpiled], shots=shots)
            result = job.result()[0]
            counts = _extract_counts(result, n_count)
            found = try_factor_from_counts(counts, a, N, n_count)
            if found:
                bitstring, phase, r, p, q = found
                return {
                    "backend": backend_name,
                    "hardware": True,
                    "attempts": attempt,
                    "shots": shots,
                    "bitstring": bitstring,
                    "phase": phase,
                    "r": r,
                    "p": p,
                    "q": q,
                }
    except Exception:
        return None
    return None


def run_shor_demo(
    a: int = 7,
    N: int = 15,
    n_count: int = 8,
    shots: int = 1024,
    max_attempts: int = 12,
    use_ibm: bool = True,
) -> Dict[str, Any]:
    """Run Shor order-finding simulation and return verified factors."""
    global _IBM_CACHE
    if (a, N, n_count) == (7, 15, 8) and _IBM_CACHE is not None:
        return dict(_IBM_CACHE)
    _require_qiskit()
    if a not in (2, 7, 8, 11, 13):
        raise ValueError("'a' must be 2, 7, 8, 11 or 13")
    if N != 15:
        raise ValueError("This educational circuit only supports N=15")
    qc = qpe_shor(a=a, n_count=n_count)

    if use_ibm:
        ibm_result = _run_ibm(qc, a=a, N=N, n_count=n_count, shots=shots, max_attempts=max_attempts)
        if ibm_result:
            if (a, N, n_count) == (7, 15, 8):
                _IBM_CACHE = dict(ibm_result)
            return ibm_result

    try:
        from qiskit_aer import AerSimulator
    except Exception as exc:
        raise RuntimeError(
            "No quantum simulator available. Install optional dependencies: "
            "pip install -r requirements-sim.txt"
        ) from exc

    backend = AerSimulator()
    backend_name = "Qiskit AerSimulator (local)"
    transpiled = transpile(qc, backend)
    for attempt in range(1, max_attempts + 1):
        job = backend.run(transpiled, shots=shots)
        counts = job.result().get_counts()
        found = try_factor_from_counts(counts, a, N, n_count)
        if found:
            bitstring, phase, r, p, q = found
            result = {
                "backend": backend_name,
                "hardware": False,
                "attempts": attempt,
                "shots": shots,
                "bitstring": bitstring,
                "phase": phase,
                "r": r,
                "p": p,
                "q": q,
            }
            if (a, N, n_count) == (7, 15, 8):
                _IBM_CACHE = dict(result)
            return result
    raise RuntimeError(
        f"Shor simulation did not produce valid factors after {max_attempts} attempts"
    )


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Honest Shor order-finding demo (N=15, a=7)")
    parser.add_argument("--shots", type=int, default=1024)
    parser.add_argument("--max-attempts", type=int, default=12)
    parser.add_argument("--no-ibm", action="store_true", help="Force local Aer simulator")
    args = parser.parse_args(argv)
    try:
        result = run_shor_demo(
            shots=max(1, args.shots),
            max_attempts=max(1, args.max_attempts),
            use_ibm=not args.no_ibm,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Backend: {result['backend']} (attempts={result['attempts']}, shots={result['shots']})")
    print(
        f"Measured |{result['bitstring']}> (phase={result['phase']:.4f}) "
        f"-> period r={result['r']} -> factors {result['p']} x {result['q']} = 15"
    )
    print("Note: factoring N=15 is an educational simulation; RSA-2048 requires CRQC scale.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
