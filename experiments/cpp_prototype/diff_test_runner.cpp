#include "chronofabric_core.hpp"
#include <chrono>
#include <cstdio>

using namespace matter_ref;

static EpochSyncPayload make_signed_sync(const uint8_t ctrl_key[32], uint16_t fid, uint32_t epoch) {
    EpochSyncPayload p{};
    p.fabric_tag = static_cast<uint32_t>(fid);
    p.epoch = epoch;
    uint8_t input[8];
    std::memcpy(input, &p.fabric_tag, 4);
    std::memcpy(input + 4, &p.epoch, 4);
    uint8_t mac[32];
    hmac_sha256(ctrl_key, 32, input, sizeof(input), mac);
    std::memcpy(p.mac_or_sig, mac, 28);
    return p;
}

int main() {
    uint8_t ctrl_key1[32];
    uint8_t ctrl_key2[32];
    uint8_t shared_sec[32];
    for (int i = 0; i < 32; ++i) {
        ctrl_key1[i] = static_cast<uint8_t>(0x11 + i);
        ctrl_key2[i] = static_cast<uint8_t>(0x55 + i);
        shared_sec[i] = static_cast<uint8_t>(0xA0 + i);
    }

    // ------------------------------------------------------------------
    // Differential Test 1 & 2: F1 (Cross-Fabric Fail-Safe) & F2 (Quota)
    // ------------------------------------------------------------------
    VanillaMatterNode vn;
    vn.add_fabric(1);
    vn.add_fabric(2);
    vn.acls[0] = {1, 100, 1, 2, true};
    vn.arm_failsafe(2); // Compromised F2 locks global Fail-Safe
    bool vn_f1_blocked = !vn.arm_failsafe(1); // F1 blocked!
    vn.commit_or_reset_failsafe(1);           // F2 corrupts F1 ACL!
    bool vn_f1_corrupted = (vn.acls[0].privilege == 0);

    ChronoFabricNode cn;
    cn.add_fabric(1, ctrl_key1, 0);
    cn.add_fabric(2, ctrl_key2, 0);
    cn.acls[0] = {1, 100, 1, 2, true};
    cn.arm_scoped_failsafe(2, 0xBEEF);
    bool cn_f1_allowed = cn.arm_scoped_failsafe(1, 0xCAFE);              // F1 unaffected!
    bool cn_cross_rejected = !cn.rollback_scoped_failsafe(2, 1, 0xCAFE); // Cross-fabric rejected!

    // ------------------------------------------------------------------
    // Differential Test 3: F3 (Legacy CAT Privilege Escalation)
    // ------------------------------------------------------------------
    bool vn_legacy_cat_accepted = vn.check_cat_access(1, 100, 1, 0); // privilege wiped above; test fresh node
    VanillaMatterNode vn2;
    vn2.add_fabric(1);
    vn2.acls[0] = {1, 100, 2, 2, true}; // upgraded to v2 admin
    vn_legacy_cat_accepted = vn2.check_cat_access(1, 100, 1, 2); // old v1 still succeeds!

    cn.upgrade_cat_floor(1, 2);
    cn.acls[0].cat_version = 2;
    bool cn_legacy_cat_rejected = !cn.check_cat_access(1, 100, 1, 2); // old v1 rejected!
    bool cn_new_cat_accepted = cn.check_cat_access(1, 100, 2, 2);

    // ------------------------------------------------------------------
    // Differential Test 4: F4 (ICD Stale CASE Resumption Zombie Access)
    // ------------------------------------------------------------------
    vn2.res_cache[0] = {1, 100, 777, 1, {}, true};
    std::memcpy(vn2.res_cache[0].secret, shared_sec, 32);
    uint8_t k_out[32];
    // Even after 18h sleep + revocation, Vanilla still accepts stale resumption
    bool vn_zombie_succeeded = vn2.derive_resumption_key(1, 777, 42, k_out);

    cn.res_cache[0] = {1, 100, 777, 2, {}, true};
    std::memcpy(cn.res_cache[0].secret, shared_sec, 32);
    // (a) After 18h sleep (64,800,000 ms > 300,000 ms lease) without sync: BLOCKED
    bool cn_zombie_blocked_by_lease = !cn.derive_resumption_key(1, 777, 2, 42, 64800000ULL, true, k_out);
    // (b) After piggybacked Epoch sync advances epoch from 2 -> 3: stale ticket BLOCKED
    auto sync3 = make_signed_sync(ctrl_key1, 1, 3);
    bool cn_sync_ok = cn.process_piggybacked_epoch_sync(1, sync3, 64800000ULL);
    bool cn_zombie_blocked_by_epoch = !cn.derive_resumption_key(1, 777, 2, 43, 64800100ULL, true, k_out);

    std::printf("=== Differential Attack Replay Results (4/4 Classes) ===\n");
    std::printf("F1 Cross-Fabric Fail-Safe: Vanilla=%s | ChronoFabric=%s\n",
                vn_f1_corrupted ? "VULNERABLE" : "SAFE",
                cn_cross_rejected ? "BLOCKED" : "VULNERABLE");
    std::printf("F2 Quota Starvation:       Vanilla=%s | ChronoFabric=%s\n",
                vn_f1_blocked ? "VULNERABLE" : "SAFE",
                cn_f1_allowed ? "BLOCKED" : "VULNERABLE");
    std::printf("F3 Legacy CAT Escalation:  Vanilla=%s | ChronoFabric=%s\n",
                vn_legacy_cat_accepted ? "VULNERABLE" : "SAFE",
                (cn_legacy_cat_rejected && cn_new_cat_accepted) ? "BLOCKED" : "VULNERABLE");
    std::printf("F4 ICD Zombie Resumption:  Vanilla=%s | ChronoFabric=%s\n",
                vn_zombie_succeeded ? "VULNERABLE" : "SAFE",
                (cn_zombie_blocked_by_lease && cn_sync_ok && cn_zombie_blocked_by_epoch) ? "BLOCKED" : "VULNERABLE");

    // ------------------------------------------------------------------
    // Microbenchmark: 10,000 iterations of Vanilla vs ChronoFabric HKDF + Sync
    // ------------------------------------------------------------------
    constexpr int kIters = 10000;
    cn.res_cache[0] = {1, 100, 777, 3, {}, true};
    std::memcpy(cn.res_cache[0].secret, shared_sec, 32);

    auto t0 = std::chrono::steady_clock::now();
    volatile uint8_t sink = 0;
    for (int i = 0; i < kIters; ++i) {
        vn2.derive_resumption_key(1, 777, static_cast<uint32_t>(i), k_out);
        sink ^= k_out[0];
    }
    auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        cn.derive_resumption_key(1, 777, 3, static_cast<uint32_t>(i), 64800100ULL, true, k_out);
        sink ^= k_out[0];
    }
    auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        cn.process_piggybacked_epoch_sync(1, sync3, 64800100ULL);
    }
    auto t3 = std::chrono::steady_clock::now();

    double us_vanilla = std::chrono::duration<double, std::micro>(t1 - t0).count() / kIters;
    double us_chrono  = std::chrono::duration<double, std::micro>(t2 - t1).count() / kIters;
    double us_sync    = std::chrono::duration<double, std::micro>(t3 - t2).count() / kIters;

    std::printf("\n=== C++17 Microbenchmark (%d iterations, sink=%u) ===\n", kIters, sink);
    std::printf("Vanilla CASE Resumption HKDF:      %.3f us/op\n", us_vanilla);
    std::printf("ChronoFabric Epoch-Bound HKDF:     %.3f us/op\n", us_chrono);
    std::printf("ChronoFabric 36B Epoch Sync Verify: %.3f us/op\n", us_sync);
    return 0;
}
