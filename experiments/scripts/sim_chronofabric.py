#!/usr/bin/env python3
"""
ChronoFabric vs. Baseline Matter ICD Revocation & Dependability Simulator
=========================================================================
Self-contained Python 3.12 Monte Carlo simulator using only the standard library.
Evaluates four schemes across wireless packet loss rates and Matter ICD sleep
intervals (15s SIT up to 18h LIT) under both passive packet loss and adaptive
selective-drop attacks.

Outputs:
    experiments/results/raw_csv/icd_revocation_benchmark.csv
"""

from __future__ import annotations

import csv
import math
import random
import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List


SEED = 20261129
TRIALS_PER_CONFIG = 500
PACKET_LOSS_RATES = [0.0, 0.05, 0.15, 0.30]
ICD_SLEEP_INTERVALS_S = [15, 60, 600, 3600, 64800]  # 15s, 1m, 10m, 1h, 18h (Matter LIT max)
SCHEMES = [
    "Vanilla_Matter_ICD",
    "Forced_Full_CASE",
    "ChronoFabric_NoLease",
    "ChronoFabric_Full",
]

# Protocol timing and payload constants (grounded in Matter 1.4/1.5 & BLE/Thread/Wi-Fi profiles)
BASE_RTT_MS = 12.0
RESUMPTION_CRYPTO_MS = 2.5
FULL_CASE_CRYPTO_MS = 28.0
RESUMPTION_OVERHEAD_BYTES = 64
FULL_CASE_OVERHEAD_BYTES = 780
CHRONO_PIGGYBACK_BYTES = 36  # FabricID-tag (4B) + Epoch_F (4B) + Truncated/Ed25519-P256 Compact Digest (28B)
LEASE_MAX_S = 300.0          # Bounded Drift Lease (5 minutes)
MAX_RETRIES_PER_WAKE = 3
MAX_EVAL_HORIZON_S = 86400.0 # 24h evaluation window cap for adaptive attack exposure


@dataclass
class TrialMetrics:
    passive_exposure_s: float
    adaptive_exposure_s: float
    attack_mitigated: bool
    benign_success: bool
    false_lockout: bool
    handshake_latency_ms: float
    checkin_overhead_bytes: int


def p99(values: List[float]) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    idx = min(len(sorted_vals) - 1, math.ceil(0.99 * len(sorted_vals)) - 1)
    return sorted_vals[idx]


def transmit_succeeds(rng: random.Random, loss_p: float, max_attempts: int) -> tuple[bool, int]:
    """Simulate link-layer delivery with bounded retries; returns (success, attempts_used)."""
    for attempt in range(1, max_attempts + 1):
        if rng.random() >= loss_p:
            return True, attempt
    return False, max_attempts


def simulate_trial(
    rng: random.Random,
    scheme: str,
    loss_p: float,
    sleep_s: int,
) -> TrialMetrics:
    """
    Simulate one revocation + command lifecycle on an ICD device.
    Revocation occurs at t_rev uniformly in [0, sleep_s].
    Device wakes at t_wake = sleep_s (and periodically at k * sleep_s thereafter).
    """
    t_rev = rng.uniform(0.0, float(sleep_s))
    time_to_first_wake = float(sleep_s) - t_rev
    # Assume device last synced at t=0 before sleeping
    wake_age_since_sync = float(sleep_s)

    # ------------------------------------------------------------------
    # 1. Passive Packet Loss Scenario (Zombie-Access Exposure Window)
    # ------------------------------------------------------------------
    if scheme == "Vanilla_Matter_ICD":
        # Vanilla Matter pushes revocation out-of-band after wake; if dropped,
        # waits until next sleep cycle (up to 5 cycles before fallback timeout).
        exposure = time_to_first_wake
        synced = False
        for _ in range(5):
            ok, _ = transmit_succeeds(rng, loss_p, max_attempts=2)
            if ok:
                synced = True
                break
            exposure += float(sleep_s)
        passive_exp = min(exposure, MAX_EVAL_HORIZON_S)

    elif scheme == "Forced_Full_CASE":
        # Every command must execute Full CASE against active session/ACL;
        # stale resumption tickets are never honored. Exposure is 0 after wake,
        # and even pre-wake remote resumption is disallowed.
        passive_exp = 0.0

    elif scheme == "ChronoFabric_NoLease":
        # Piggybacked Epoch sync in Check-In response (up to 3 retries on wake)
        exposure = time_to_first_wake
        for _ in range(5):
            ok, _ = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
            if ok:
                break
            exposure += float(sleep_s)
        passive_exp = min(exposure, MAX_EVAL_HORIZON_S)

    elif scheme == "ChronoFabric_Full":
        # If wake_age_since_sync > LEASE_MAX_S, 0-RTT resumption is disabled before
        # wakeup check-in even completes; otherwise exposure is bounded by
        # min(time_to_sync, remaining_lease).
        remaining_lease = max(0.0, LEASE_MAX_S - t_rev)
        ok, _ = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
        if ok:
            passive_exp = min(time_to_first_wake, remaining_lease)
        else:
            # Even if piggybacked sync fails, lease expires by remaining_lease
            passive_exp = remaining_lease
    else:
        raise ValueError(f"Unknown scheme: {scheme}")

    # ------------------------------------------------------------------
    # 2. Adaptive Selective-Drop Attack Scenario
    #    Attacker drops ALL revocation/epoch-sync packets while probing
    #    device with a stale CASE Resumption ticket.
    # ------------------------------------------------------------------
    if scheme == "Vanilla_Matter_ICD":
        # Attacker drops revocation indefinitely; stale resumption stays valid
        adaptive_exp = MAX_EVAL_HORIZON_S
        mitigated = False

    elif scheme == "Forced_Full_CASE":
        # No 0-RTT resumption exists; attacker's stale ticket always fails
        adaptive_exp = 0.0
        mitigated = True

    elif scheme == "ChronoFabric_NoLease":
        # Without Bounded Drift Lease, adaptive attacker dropping Epoch sync
        # leaves stale epoch ticket valid until out-of-band recovery
        adaptive_exp = MAX_EVAL_HORIZON_S
        mitigated = False

    elif scheme == "ChronoFabric_Full":
        # Even if attacker drops 100% of Epoch sync packets, Bounded Drift Lease
        # expires by LEASE_MAX_S (at most remaining_lease after t_rev),
        # automatically disabling privileged 0-RTT resumption!
        remaining_lease = max(0.0, LEASE_MAX_S - t_rev)
        adaptive_exp = remaining_lease
        mitigated = True
    else:
        raise ValueError(f"Unknown scheme: {scheme}")

    # ------------------------------------------------------------------
    # 3. Benign Legitimate Command Dependability & Overhead
    # ------------------------------------------------------------------
    if scheme == "Vanilla_Matter_ICD":
        ok, attempts = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
        benign_success = ok
        false_lockout = not ok
        latency_ms = attempts * BASE_RTT_MS + RESUMPTION_CRYPTO_MS
        overhead_bytes = RESUMPTION_OVERHEAD_BYTES

    elif scheme == "Forced_Full_CASE":
        # Full CASE requires 3 flights (all must succeed across retries)
        all_ok = True
        total_attempts = 0
        for _flight in range(3):
            ok, attempts = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
            total_attempts += attempts
            if not ok:
                all_ok = False
                break
        benign_success = all_ok
        false_lockout = not all_ok
        latency_ms = total_attempts * (BASE_RTT_MS * 0.8) + FULL_CASE_CRYPTO_MS
        overhead_bytes = FULL_CASE_OVERHEAD_BYTES

    elif scheme == "ChronoFabric_NoLease":
        # 1-flight Check-In with piggybacked Epoch + 0-RTT resumption
        ok, attempts = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
        benign_success = ok
        false_lockout = not ok
        latency_ms = attempts * BASE_RTT_MS + RESUMPTION_CRYPTO_MS + 0.8
        overhead_bytes = RESUMPTION_OVERHEAD_BYTES + CHRONO_PIGGYBACK_BYTES

    elif scheme == "ChronoFabric_Full":
        # Piggybacked Epoch sync happens inside the Check-In exchange (0 extra RTT).
        # If Check-In succeeds, lease renews and 0-RTT resumption runs immediately.
        # If Check-In fails completely under extreme loss, lease safely blocks
        # privileged execution until link recovers (graceful fail-safe).
        ok, attempts = transmit_succeeds(rng, loss_p, max_attempts=MAX_RETRIES_PER_WAKE)
        benign_success = ok
        false_lockout = (not ok) and (wake_age_since_sync > LEASE_MAX_S)
        latency_ms = attempts * BASE_RTT_MS + RESUMPTION_CRYPTO_MS + 1.1
        overhead_bytes = RESUMPTION_OVERHEAD_BYTES + CHRONO_PIGGYBACK_BYTES

    return TrialMetrics(
        passive_exposure_s=passive_exp,
        adaptive_exposure_s=adaptive_exp,
        attack_mitigated=mitigated,
        benign_success=benign_success,
        false_lockout=false_lockout,
        handshake_latency_ms=latency_ms,
        checkin_overhead_bytes=overhead_bytes,
    )


def run_benchmark() -> Path:
    rng = random.Random(SEED)
    repo_root = Path(__file__).resolve().parents[2]
    out_dir = repo_root / "experiments" / "results" / "raw_csv"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = out_dir / "icd_revocation_benchmark.csv"

    rows: List[Dict[str, object]] = []

    for sleep_s in ICD_SLEEP_INTERVALS_S:
        for loss_p in PACKET_LOSS_RATES:
            for scheme in SCHEMES:
                trials = [
                    simulate_trial(rng, scheme, loss_p, sleep_s)
                    for _ in range(TRIALS_PER_CONFIG)
                ]
                passive_exps = [t.passive_exposure_s for t in trials]
                adaptive_exps = [t.adaptive_exposure_s for t in trials]
                latencies = [t.handshake_latency_ms for t in trials]

                rows.append(
                    {
                        "icd_sleep_s": sleep_s,
                        "packet_loss_rate": f"{loss_p:.2f}",
                        "scheme": scheme,
                        "trials": TRIALS_PER_CONFIG,
                        "passive_exposure_mean_s": f"{statistics.mean(passive_exps):.2f}",
                        "passive_exposure_p99_s": f"{p99(passive_exps):.2f}",
                        "adaptive_exposure_mean_s": f"{statistics.mean(adaptive_exps):.2f}",
                        "adaptive_exposure_p99_s": f"{p99(adaptive_exps):.2f}",
                        "adaptive_mitigation_rate_pct": f"{100.0 * sum(t.attack_mitigated for t in trials) / TRIALS_PER_CONFIG:.2f}",
                        "benign_success_rate_pct": f"{100.0 * sum(t.benign_success for t in trials) / TRIALS_PER_CONFIG:.2f}",
                        "false_lockout_rate_pct": f"{100.0 * sum(t.false_lockout for t in trials) / TRIALS_PER_CONFIG:.2f}",
                        "avg_handshake_latency_ms": f"{statistics.mean(latencies):.2f}",
                        "checkin_overhead_bytes": trials[0].checkin_overhead_bytes,
                    }
                )

    fieldnames = list(rows[0].keys())
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return out_csv


def print_summary(csv_path: Path) -> None:
    print(f"Benchmark complete. CSV written to: {csv_path}\n")
    print("Representative Comparison (ICD Sleep = 64800s [18h LIT], Packet Loss = 15%):")
    print("-" * 108)
    header = (
        f"{'Scheme':<22} | {'PassiveMean(s)':>14} | {'AdaptiveP99(s)':>14} | "
        f"{'Mitigated(%)':>12} | {'BenignOK(%)':>11} | {'Latency(ms)':>11} | {'Bytes':>5}"
    )
    print(header)
    print("-" * 108)
    with csv_path.open("r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["icd_sleep_s"] == "64800" and row["packet_loss_rate"] == "0.15":
                print(
                    f"{row['scheme']:<22} | "
                    f"{row['passive_exposure_mean_s']:>14} | "
                    f"{row['adaptive_exposure_p99_s']:>14} | "
                    f"{row['adaptive_mitigation_rate_pct']:>12} | "
                    f"{row['benign_success_rate_pct']:>11} | "
                    f"{row['avg_handshake_latency_ms']:>11} | "
                    f"{row['checkin_overhead_bytes']:>5}"
                )
    print("-" * 108)


if __name__ == "__main__":
    csv_out = run_benchmark()
    print_summary(csv_out)
