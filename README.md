# O-TBC

Implementation, finite verification audits, and experiment scripts for Optimistic Temporal Byzantine Certification (O-TBC).

## Requirements

- Linux with Python 3.10+
- OpenSSL 3.5+ shared library (`libcrypto.so.3`) with ML-DSA support
- CometBFT 0.38.26 (optional, for consensus adapter experiments)

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
mkdir -p outputs
```

Configure OpenSSL before running worker or consensus benchmarks:

```bash
export LD_LIBRARY_PATH=/path/to/openssl/lib64
export OTBC_LIBCRYPTO=/path/to/openssl/lib64/libcrypto.so.3
export CRYPTOGRAPHY_OPENSSL_NO_LEGACY=1
```

## Finite Audits

```bash
python scientific_audit/audit_two_epochs.py
python scientific_audit/test_terminal_oracle.py
python scientific_audit/audit_temporal.py --output outputs/temporal_checks.json
python scientific_audit/audit_horizon.py --output outputs/horizon_checks.json
```

## Benchmarks

### Core Local Benchmarks

```bash
python benchmarks/mobility_source/benchmark_mobility.py --output outputs/mobility --repeats 4 --attempts 8
python benchmarks/admission_source/benchmark_admission.py --output outputs/admission --repeats 3 --attempts 8
python artifact/systems_v8/benchmark.py --output outputs/systems
python artifact/systems_v8/benchmark_long.py --output outputs/systems-long
python artifact/systems_v8/benchmark_static.py --output outputs/systems-static
python artifact/concurrent_admission/test_contract.py outputs/admission_regression.json
python artifact/concurrent_admission/benchmark.py --output outputs/admission_core --population 42 --clients 4 --attempts 8 --repeats 10 --cases O-TBC O-TBC-off L4
python scientific_audit/boundary_benchmark.py --output outputs/boundary
python scientific_audit/otbc_certificate_cost.py --output outputs/certificates --blocks 10
```

### Extended Experiments

```bash
python experiments/run_e01_pop43.py --output outputs/e01_pop43
python experiments/run_e02_omissions.py --output outputs/e02_omissions
python experiments/run_e03_oracle_ablation.py --output outputs/e03_oracle
python experiments/run_e04_durable_ext4.py --out outputs/e04_durable_ext4
python experiments/run_e04_sustained_state.py --output outputs/e04_state
python experiments/run_e05_physical_mobile.py --out outputs/e05_physical_v2
python experiments/run_e07_dual_suffix_omission.py --out outputs/e07_dual_suffix
```

### Two-Site WAN Experiment

Start the remote gateway on Host B, then run the controller on Host A:

```bash
python experiments/run_e06_wan_persistent.py gateway --listen 0.0.0.0 --port 0 --peer-ip <HOST_A_IP> --cert server.pem --key server.key --trust ca.pem
python experiments/run_e06_wan_persistent.py run --host <HOST_B_IP> --port <PORT> --peer-name <SERVER_CN> --cert client.pem --key client.key --trust ca.pem --output outputs/e06_wan
```

### CometBFT Integration

```bash
python engine/run_valid_cases.py --comet /path/to/cometbft --output outputs/comet_smoke --repeat 1
python engine/run_engine_matrix.py --comet /path/to/cometbft --output outputs/comet_matrix
python experiments/run_comet_conformance.py --comet /path/to/cometbft --output outputs/comet_conformance
```

## Analysis and Plotting

```bash
python experiments/analyze_all.py --data-dir outputs --out outputs/summary.json
python experiments/plot_figures.py --data-dir outputs --out outputs/figures
```
