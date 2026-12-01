# ChronoFabric: Formal Verification & Fault-Tolerant Revocation Artifacts for Matter Multi-Admin IoT Devices

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

This repository contains the complete reproducible research artifacts—**Tamarin Prover v1.10.0 symbolic models**, **exhaustive BFS state-space verifier**, **Monte Carlo ICD revocation & lease-sensitivity benchmarks**, **raw CSV datasets**, and **clean-room C++17 / ARM Cortex-M33 cross-compilation prototype**—accompanying the manuscript:

> **ChronoFabric: Formal Verification and Fault-Tolerant Revocation for Embedded Matter Multi-Admin Devices**  
> Yi-Chun Teng, Department of Opto-Electronic Engineering, National Dong Hwa University, Hualien, Taiwan

---

## Repository Structure

```text
ChronoFabric/
├── tamarin/
│   ├── 01_baseline_multiadmin.spthy        # Baseline Matter Multi-Admin & ICD model (L1-L6 falsified)
│   ├── 02_chronofabric_hardened.spthy      # ChronoFabric hardened model (L1-L6 verified)
│   ├── run_verification.ps1                # One-click Docker Tamarin v1.10.0 runner
│   └── results/                            # Raw Tamarin v1.10.0 (Maude 3.4) proof logs
├── experiments/
│   ├── scripts/
│   │   ├── sim_chronofabric.py             # 500-trial Monte Carlo ICD benchmark (seed 20261129)
│   │   ├── sim_sensitivity.py              # Bounded Drift Lease (L_max) & multi-fabric scaling
│   │   ├── verify_and_bench_real.py        # Exhaustive BFS model checker & HKDF microbenchmark
│   │   └── plot_tdsc_figures.py            # Vector PDF/PNG figure generator
│   ├── cpp_prototype/
│   │   ├── chronofabric_core.hpp           # Zero-dependency C++17 core (SHA-256/HMAC/HKDF + ChronoFabric)
│   │   ├── vanilla_obj.cpp                 # ARM Cortex-M33 baseline object unit
│   │   ├── chronofabric_obj.cpp            # ARM Cortex-M33 ChronoFabric object unit
│   │   ├── diff_test_runner.cpp            # 4/4 differential attack replay + 10k-iter benchmark
│   │   ├── build_in_docker.sh              # Alpine ARM Cortex-M33 + x86_64 build script
│   │   └── run_cpp_arm_bench.ps1           # Windows PowerShell Docker runner
│   └── results/
│       ├── raw_csv/
│       │   ├── icd_revocation_benchmark.csv       # 80-row benchmark across 15s-18h sleep & 0%-30% loss
│       │   └── lease_sensitivity_scaling.csv      # 15-row L_max sweep & m=1..16 fabric scaling
│       ├── verification_and_crypto_results.txt    # Exhaustive BFS & Python crypto logs
│       └── cpp_arm_footprint.txt                  # Measured arm-none-eabi-size & C++17 replay logs
├── CITATION.cff
└── LICENSE
```

---

## Quick Reproduction Guide

### 1. Machine-Checked Formal Proofs (Tamarin Prover v1.10.0 via Docker)
```bash
# Baseline model (expected: sanity verified; L1-L6 falsified in ~2.49 s)
docker run --rm -v "$(pwd)/tamarin:/work" -w /work \
  lmandrelli/tamarin-prover:1.10.0 tamarin-prover --prove 01_baseline_multiadmin.spthy

# ChronoFabric hardened model (expected: sanity + L1-L6 all verified in ~2.83 s)
docker run --rm -v "$(pwd)/tamarin:/work" -w /work \
  lmandrelli/tamarin-prover:1.10.0 tamarin-prover --prove 02_chronofabric_hardened.spthy
```
*(On Windows PowerShell: run `.\tamarin\run_verification.ps1`.)*

### 2. ARM Cortex-M33 Footprint & C++17 Differential Attack Replay (Docker)
```bash
docker run --rm -v "$(pwd)/experiments/cpp_prototype:/work" \
  alpine:3.20 sh /work/build_in_docker.sh
```
Expected measured ARM Cortex-M33 (`-mcpu=cortex-m33 -mthumb -Os -fno-exceptions -fno-rtti`) footprint:
- **Vanilla core**: `1,320 B` Flash (`.text`), `380 B` static RAM (`.data`), `0 B` `.bss`
- **ChronoFabric**: `1,758 B` Flash (`.text`, **+438 B**), `680 B` static RAM (`.data`, **+300 B** across 5 fabrics), `0 B` `.bss`
- **Differential attack replay**: Vanilla vulnerable on `0/4` blocked; ChronoFabric blocks **`4/4`** classes (`F1`–`F4`), verifying 36-byte epoch sync in `~1.20 us/op`.

### 3. Monte Carlo ICD Revocation & Sensitivity Benchmarks (Python 3.12+)
```bash
python3 experiments/scripts/sim_chronofabric.py
python3 experiments/scripts/sim_sensitivity.py
python3 experiments/scripts/verify_and_bench_real.py
```

---

## License
Released under the [MIT License](LICENSE).
