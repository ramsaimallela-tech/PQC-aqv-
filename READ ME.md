# PQC Crypto-Agility Gateway (liboqs-only)

A code-only, terminal-driven post-quantum cryptography toolkit for protecting
government records, migrating long-lived data away from RSA/ECC, and planning
HNDL-aware (Harvest-Now-Decrypt-Later) migrations.

All cryptography uses **real NIST PQC through liboqs** (`liboqs-python` /
`oqs`): `ML-KEM-512/768/1024` (FIPS 203) and `ML-DSA-44/65/87` (FIPS 204).
There is no pure-Python, toy, HMAC, or legacy-RSA fallback. If liboqs is not
installed, cryptographic operations fail with a clear error.

## Project structure

| Path | Purpose |
|---|---|
| `crypto.py` | Core library: algorithm registry, `AgileEncryptor`, department-aware `SovereignGateway`, versioned keys, encrypted keystore integration |
| `keystore.py` | Encrypted keystore envelope: PBKDF2-HMAC-SHA256 + AES-256-GCM, atomic writes, mode `0600` |
| `migration_planner.py` | HNDL risk model, inventory CSV validation, wave-by-wave migration planner (CLI + importable API) |
| `pqc_cli.py` | Single CLI entry point: `status`, `encrypt`, `decrypt`, `reencrypt`, `plan`, `simulate-attack`, `simulate-shor` |
| `simulation/` | Optional quantum-risk simulations (`shor.py`, `attack_simulation.py`); requires `requirements-sim.txt` |
| `tests/` | `unittest` suite for crypto, keystore, and planner |
| `pqc_config.json` | Active/backup algorithms and hybrid mode |
| `requirements.txt` | Required dependencies (`cryptography`, `liboqs-python`) |
| `requirements-sim.txt` | Optional simulation dependencies (`qiskit`, `qiskit-aer`) |

## Requirements

- Python 3.10+
- Native **liboqs** installed (e.g. under `/usr/local`) + `liboqs-python`
- Linux / WSL2 recommended

### Setup

```bash
# 1) Native liboqs (once)
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs
cmake -B build -DCMAKE_INSTALL_PREFIX=/usr/local
cmake --build build -j
sudo cmake --install build && sudo ldconfig

# 2) Python environment
cd ~/pqc
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3) Optional: only if you want the simulate-* commands
pip install -r requirements-sim.txt
```

## CLI usage

Global options (`--config`, `--key-store`) go **before** the subcommand.

```bash
python pqc_cli.py status
python pqc_cli.py encrypt  --dept land --in sample.txt --out sample.enc.json
python pqc_cli.py decrypt  --dept land --in sample.enc.json --out sample.dec.txt
python pqc_cli.py reencrypt --dept land --in sample.enc.json --out sample.new.json
python pqc_cli.py scan --inventory inventory.csv --out scan_report.json
python pqc_cli.py plan --inventory inventory.csv --out migration_plan_report.json
python pqc_cli.py simulate-attack --inventory inventory.csv
python pqc_cli.py simulate-shor
```

| Command | Behavior |
|---|---|
| `status` | Prints liboqs availability, active/backup algorithms, registered KEM/signature families, keystore format. Does not require a passphrase. |
| `encrypt` | Encrypts a file to a signed bundle JSON using the department's active key version. |
| `decrypt` | Verifies the mandatory signature and department binding, then decrypts the bundle to a file. |
| `reencrypt` | Decrypts/verifies a bundle and re-encrypts it under the current policy; if `active_kem`/`active_sig` changed, creates and stores a new key version while keeping old versions for old bundles. |
| `scan` | Scans an inventory CSV and reports vulnerable/resistant systems, risk levels, HNDL windows, and actions; optional `--out scan_report.json`. |
| `plan` | Validates an inventory CSV and writes the HNDL migration plan JSON. |
| `simulate-attack` | Optional: runs the N=15 Shor simulation and the detection/remediation flow over a caller-supplied inventory CSV. Uses ephemeral in-memory gateway keys; never touches production keystores. |
| `simulate-shor` | Optional: runs Shor order-finding for N=15, a=7 on local Qiskit Aer (or IBM Quantum if configured). Educational scale only. |

### Keystore and passphrase

The keystore is an encrypted envelope (`pqc-keystore-v1`):
PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) derives a key, and
AES-256-GCM encrypts the keyring. Files are written atomically with mode
`0600`.

Passphrase resolution order:
1. `PQC_KEYSTORE_PASSPHRASE` environment variable
2. Interactive TTY prompt (new keystores ask for confirmation)

If neither is available, the CLI exits with an error. Minimum passphrase length
is 8 characters. Plaintext/legacy keystore files are rejected.

```bash
export PQC_KEYSTORE_PASSPHRASE='use-a-strong-passphrase'
# or leave unset and run from an interactive terminal for a hidden prompt
```

Default keystore path is `keystore.json`; override with `--key-store` or the
`PQC_KEY_STORE` environment variable.

### Configuration and agility

`pqc_config.json` controls policy:

```json
{
  "active_kem": "ML-KEM-768",
  "backup_kem": "ML-KEM-1024",
  "active_sig": "ML-DSA-65",
  "backup_sig": "ML-DSA-87",
  "hybrid_mode": true
}
```

Environment overrides (no code changes):

- `PQC_ACTIVE_KEM`
- `PQC_BACKUP_KEM`
- `PQC_ACTIVE_SIG`
- `PQC_BACKUP_SIG`
- `PQC_HYBRID_MODE` (`0` or `1`)

Invalid JSON, unknown keys, wrong algorithm kinds, and unknown algorithms are
rejected.

## Inventory CSV schema (required for `plan` / `simulate-attack`)

No sample inventory is bundled. Supply your own CSV with these required columns:

`dept, algo, sensitivity, public_exposure, secrecy_years`

Optional columns used in reports/simulations: `records_at_risk`, `priority`.
`public_exposure` must be `0`/`1` (also accepts `public`, `True`, `true`).
`sensitivity` and `secrecy_years` must be integers.

Example row:

```csv
dept,algo,sensitivity,public_exposure,secrecy_years
land,RSA-2048,5,1,100
municipal,ML-KEM-768,5,1,100
```

Planner waves:

- `wave_1_immediate`: quantum-vulnerable + HNDL risk + sensitivity >= 4
- `wave_2_next`: quantum-vulnerable + HNDL risk
- `wave_3_scheduled`: quantum-vulnerable, data expires before Q-Day
- `monitor`: not in the RSA/ECC/DH vulnerable set

## Cryptographic design

### Bundle protection (`SovereignGateway.protect`)

Per-department key version contains an ML-KEM keypair, an X25519 keypair, and
an ML-DSA keypair. The bundle uses hybrid key establishment:

1. ML-KEM encapsulation -> `kem_ss` + `kem_ct`
2. Ephemeral X25519 exchange with recipient static key -> `x_ss` + `x25519_epk`
3. `HKDF-SHA256(kem_ss || x_ss, info="pqc-hybrid-v2|alg|dept|kid")` -> AES-256 key
4. AES-256-GCM encryption with department-specific AAD -> `ct`, `tag`, `iv`
5. Canonical JSON (all fields except `sig`) signed with ML-DSA -> `sig`

Signed bundle fields include: `version`, `alg`, `sig_alg`, `kid`, `kem_ct`,
`x25519_epk`, `iv`, `ct`, `tag`, `aad`, `department`, `created_at`, `profile`,
and `sig`.

### Decryption and verification (`SovereignGateway.unprotect`)

- Department binding checked against the requested department.
- Key version selected by `kid`; unknown key ids are rejected.
- Algorithm/kid labels must match the stored key version.
- Signature is mandatory and verified only with the stored trusted public key
  (never a key supplied inside the bundle).
- Hybrid mode rejects bundles missing `x25519_epk` (downgrade protection).
- Legacy/no-KEM bundles and unknown versions are rejected.
- AES-256-GCM authentication failure rejects the record.

### Key versioning and migration

Keystore schema 2 stores per-department key versions (`kid`) and an active key
version. After a config policy change, `reencrypt` creates a new key version
and keeps old versions, so previously issued bundles remain decryptable. The
bundle records its `kid`.

## Tests

```bash
cd ~/pqc
source .venv/bin/activate
python -m unittest discover -s tests -t . -v
```

The suite covers encrypted keystore behavior, mandatory signatures, tamper
detection, department binding, hybrid downgrade protection, algorithm
switching, keystore persistence, key-version migration, HNDL math, and CSV
validation.

## Operational notes and limitations

- The keystore is a local encrypted file. For production, place keys in an
  HSM/KMS and manage passphrases with an appropriate secrets manager.
- Keys are stored only in the keystore file; losing the passphrase or file
  makes encrypted bundles unrecoverable.
- There is no network service/API in this project; it is a library + CLI.
- `simulate-shor` factors N=15 only and is an educational demonstration.
  Breaking RSA-2048/ECC requires cryptographically relevant quantum hardware;
  no simulation result should be presented as a real RSA-2048 break.
- The HNDL model uses the Gidney 2025 estimate as a configurable planning
  reference (default Q-Day 2035), not a prediction guarantee.
