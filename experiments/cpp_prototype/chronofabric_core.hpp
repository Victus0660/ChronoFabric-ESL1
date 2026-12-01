#pragma once
/*
 * ChronoFabric Clean-Room C++17 Reference Implementation
 * Mirrors Matter SDK (connectedhomeip) core structures:
 *   - FabricTable (bounded slots, per-fabric epoch & lease state)
 *   - FailSafeContext (global vs. fabric-scoped atomic staging)
 *   - CASESession (static vs. epoch-bound HKDF-SHA256 resumption)
 *   - AccessControl (permissive vs. monotonic CAT version floor)
 *   - ICDManager (piggybacked 36-byte epoch sync & Bounded Drift Lease)
 */

#include <cstdint>
#include <cstring>

namespace matter_ref {

static constexpr uint8_t kMaxFabrics = 5;
static constexpr uint8_t kMaxAcls = 8;
static constexpr uint64_t kDefaultLeaseMs = 300000ULL; // 300 seconds

// ============================================================================
// Minimal RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 + RFC 5869 HKDF-SHA256
// (Self-contained so ARM Cortex-M33 cross-compilation needs zero external libs)
// ============================================================================
struct Sha256 {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total_len;
    size_t buf_len;

    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void init() {
        h[0] = 0x6a09e667; h[1] = 0xbb67ae85; h[2] = 0x3c6ef372; h[3] = 0xa54ff53a;
        h[4] = 0x510e527f; h[5] = 0x9b05688c; h[6] = 0x1f83d9ab; h[7] = 0x5be0cd19;
        total_len = 0;
        buf_len = 0;
    }

    void compress(const uint8_t block[64]) {
        static constexpr uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(block[i * 4]) << 24) | (uint32_t(block[i * 4 + 1]) << 16) |
                   (uint32_t(block[i * 4 + 2]) << 8) | uint32_t(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* data, size_t len) {
        total_len += len;
        size_t i = 0;
        if (buf_len > 0) {
            while (i < len && buf_len < 64) buf[buf_len++] = data[i++];
            if (buf_len == 64) { compress(buf); buf_len = 0; }
        }
        while (i + 64 <= len) { compress(data + i); i += 64; }
        while (i < len) buf[buf_len++] = data[i++];
    }

    void finalize(uint8_t out[32]) {
        uint64_t bit_len = total_len * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0x00;
        while (buf_len != 56) update(&zero, 1);
        uint8_t len_be[8];
        for (int i = 0; i < 8; ++i) len_be[i] = static_cast<uint8_t>((bit_len >> (56 - i * 8)) & 0xFF);
        update(len_be, 8);
        for (int i = 0; i < 8; ++i) {
            out[i * 4]     = static_cast<uint8_t>((h[i] >> 24) & 0xFF);
            out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFF);
            out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFF);
            out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFF);
        }
    }
};

inline void hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t out[32]) {
    uint8_t k_pad[64];
    std::memset(k_pad, 0, sizeof(k_pad));
    if (key_len > 64) {
        Sha256 s; s.init(); s.update(key, key_len); s.finalize(k_pad);
    } else {
        std::memcpy(k_pad, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }
    uint8_t inner[32];
    Sha256 s1; s1.init(); s1.update(ipad, 64); s1.update(msg, msg_len); s1.finalize(inner);
    Sha256 s2; s2.init(); s2.update(opad, 64); s2.update(inner, 32); s2.finalize(out);
}

inline void hkdf_expand_32(const uint8_t prk[32], const uint8_t* info, size_t info_len, uint8_t out[32]) {
    uint8_t buf[128];
    size_t n = info_len < 127 ? info_len : 127;
    std::memcpy(buf, info, n);
    buf[n] = 0x01;
    hmac_sha256(prk, 32, buf, n + 1, out);
}

struct AclEntry {
    uint16_t fabric_id = 0;
    uint32_t subject_id = 0;
    uint16_t cat_version = 0;
    uint8_t privilege = 0; // 1=user, 2=admin
    bool active = false;
};

struct ResumptionTicket {
    uint16_t fabric_id = 0;
    uint32_t peer_id = 0;
    uint32_t resumption_id = 0;
    uint32_t epoch = 0; // unused in Vanilla, enforced in ChronoFabric
    uint8_t secret[32] = {0};
    bool valid = false;
};

// ============================================================================
// Vanilla Matter Multi-Admin Core (Baseline)
// ============================================================================
class VanillaMatterNode {
public:
    bool fabric_active[kMaxFabrics] = {false};
    uint16_t fabric_ids[kMaxFabrics] = {0};
    bool global_failsafe_armed = false;
    uint16_t global_failsafe_fabric = 0;
    uint8_t shared_spare_slots = 1;
    AclEntry acls[kMaxAcls];
    ResumptionTicket res_cache[kMaxFabrics];

    bool add_fabric(uint16_t fid) {
        for (uint8_t i = 0; i < kMaxFabrics; ++i) {
            if (!fabric_active[i]) { fabric_active[i] = true; fabric_ids[i] = fid; return true; }
        }
        return false;
    }

    bool arm_failsafe(uint16_t fid) {
        if (global_failsafe_armed || shared_spare_slots == 0) return false;
        global_failsafe_armed = true;
        global_failsafe_fabric = fid;
        shared_spare_slots = 0;
        return true;
    }

    // Baseline flaw F1: unscoped reset/abort touches target ACL without fabric check
    bool commit_or_reset_failsafe(uint16_t target_fid) {
        if (!global_failsafe_armed) return false;
        global_failsafe_armed = false;
        shared_spare_slots = 1;
        for (auto& a : acls) {
            if (a.active && a.fabric_id == target_fid) a.privilege = 0;
        }
        return true;
    }

    bool check_cat_access(uint16_t fid, uint32_t subj, uint16_t presented_cat_ver, uint8_t req_priv) const {
        for (const auto& a : acls) {
            // Baseline flaw F3: permissive match ignoring monotonic CAT floor
            if (a.active && a.fabric_id == fid && a.subject_id == subj && a.privilege >= req_priv) {
                (void)presented_cat_ver;
                return true;
            }
        }
        return false;
    }

    bool derive_resumption_key(uint16_t fid, uint32_t res_id, uint32_t nonce, uint8_t out_key[32]) const {
        for (const auto& r : res_cache) {
            if (r.valid && r.fabric_id == fid && r.resumption_id == res_id) {
                uint8_t info[8];
                std::memcpy(info, &res_id, 4);
                std::memcpy(info + 4, &nonce, 4);
                hkdf_expand_32(r.secret, info, sizeof(info), out_key);
                return true;
            }
        }
        return false;
    }
};

// ============================================================================
// ChronoFabric Hardened Matter Multi-Admin Core
// ============================================================================
struct EpochSyncPayload {
    uint32_t fabric_tag;     // 4 bytes
    uint32_t epoch;          // 4 bytes
    uint8_t mac_or_sig[28];  // 28 bytes compact auth tag -> total 36 bytes
};
static_assert(sizeof(EpochSyncPayload) == 36, "ChronoFabric piggyback payload must be 36 bytes");

class ChronoFabricNode {
public:
    struct FabricState {
        uint16_t fabric_id = 0;
        bool active = false;
        // (1) Fabric-Scoped Atomic Fail-Safe & Per-Fabric Quota
        bool fs_armed = false;
        uint32_t fs_tx_nonce = 0;
        uint8_t reserved_slots = 1;
        // (2) Monotonic Epoch & CAT Floor
        uint32_t epoch = 1;
        uint16_t min_cat_version = 1;
        // (3) Bounded Drift Lease State
        uint64_t last_sync_ms = 0;
        uint8_t ctrl_mac_key[32] = {0};
    };

    FabricState fabrics[kMaxFabrics];
    AclEntry acls[kMaxAcls];
    ResumptionTicket res_cache[kMaxFabrics];

    int find_fabric(uint16_t fid) const {
        for (int i = 0; i < kMaxFabrics; ++i) {
            if (fabrics[i].active && fabrics[i].fabric_id == fid) return i;
        }
        return -1;
    }

    bool add_fabric(uint16_t fid, const uint8_t ctrl_key[32], uint64_t now_ms) {
        for (int i = 0; i < kMaxFabrics; ++i) {
            if (!fabrics[i].active) {
                fabrics[i].active = true;
                fabrics[i].fabric_id = fid;
                fabrics[i].fs_armed = false;
                fabrics[i].fs_tx_nonce = 0;
                fabrics[i].reserved_slots = 1;
                fabrics[i].epoch = 1;
                fabrics[i].min_cat_version = 1;
                fabrics[i].last_sync_ms = now_ms;
                std::memcpy(fabrics[i].ctrl_mac_key, ctrl_key, 32);
                return true;
            }
        }
        return false;
    }

    // Algorithm 1: Fabric-Scoped Atomic Fail-Safe & Quota Guard
    bool arm_scoped_failsafe(uint16_t fid, uint32_t tx_nonce) {
        int idx = find_fabric(fid);
        if (idx < 0 || fabrics[idx].fs_armed || fabrics[idx].reserved_slots == 0) return false;
        fabrics[idx].fs_armed = true;
        fabrics[idx].fs_tx_nonce = tx_nonce;
        fabrics[idx].reserved_slots = 0;
        return true;
    }

    bool rollback_scoped_failsafe(uint16_t caller_fid, uint16_t target_fid, uint32_t tx_nonce) {
        if (caller_fid != target_fid) return false; // Strictly blocks cross-fabric mutation (L1)
        int idx = find_fabric(caller_fid);
        if (idx < 0 || !fabrics[idx].fs_armed || fabrics[idx].fs_tx_nonce != tx_nonce) return false;
        fabrics[idx].fs_armed = false;
        fabrics[idx].fs_tx_nonce = 0;
        fabrics[idx].reserved_slots = 1;
        return true;
    }

    // Monotonic CAT version floor check (L5)
    bool upgrade_cat_floor(uint16_t fid, uint16_t new_ver) {
        int idx = find_fabric(fid);
        if (idx < 0 || new_ver <= fabrics[idx].min_cat_version) return false;
        fabrics[idx].min_cat_version = new_ver;
        fabrics[idx].epoch += 1;
        return true;
    }

    bool check_cat_access(uint16_t fid, uint32_t subj, uint16_t presented_cat_ver, uint8_t req_priv) const {
        int idx = find_fabric(fid);
        if (idx < 0 || presented_cat_ver < fabrics[idx].min_cat_version) return false;
        for (const auto& a : acls) {
            if (a.active && a.fabric_id == fid && a.subject_id == subj &&
                a.cat_version >= fabrics[idx].min_cat_version && a.privilege >= req_priv) {
                return true;
            }
        }
        return false;
    }

    // Algorithm 2: Piggybacked 36-Byte Epoch Check-In Verification
    bool process_piggybacked_epoch_sync(uint16_t fid, const EpochSyncPayload& msg, uint64_t now_ms) {
        int idx = find_fabric(fid);
        if (idx < 0 || msg.fabric_tag != static_cast<uint32_t>(fid)) return false;
        if (msg.epoch < fabrics[idx].epoch) return false;
        uint8_t expected[32];
        uint8_t input[8];
        std::memcpy(input, &msg.fabric_tag, 4);
        std::memcpy(input + 4, &msg.epoch, 4);
        hmac_sha256(fabrics[idx].ctrl_mac_key, 32, input, sizeof(input), expected);
        uint8_t diff = 0;
        for (int i = 0; i < 28; ++i) diff |= (expected[i] ^ msg.mac_or_sig[i]);
        if (diff != 0) return false;

        if (msg.epoch > fabrics[idx].epoch) {
            fabrics[idx].epoch = msg.epoch;
            // Purge stale tickets immediately
            for (auto& r : res_cache) {
                if (r.valid && r.fabric_id == fid && r.epoch < msg.epoch) r.valid = false;
            }
        }
        fabrics[idx].last_sync_ms = now_ms;
        return true;
    }

    // Epoch-Bound CASE Resumption with Bounded Drift Lease (L3, L4)
    bool derive_resumption_key(uint16_t fid, uint32_t res_id, uint32_t ticket_epoch,
                               uint32_t nonce, uint64_t now_ms, bool is_privileged,
                               uint8_t out_key[32]) const {
        int idx = find_fabric(fid);
        if (idx < 0) return false;
        if (is_privileged && (now_ms - fabrics[idx].last_sync_ms > kDefaultLeaseMs)) {
            return false; // RequireFullCASE after Bounded Drift Lease expiry
        }
        if (ticket_epoch < fabrics[idx].epoch) return false; // Cryptographic epoch rejection
        for (const auto& r : res_cache) {
            if (r.valid && r.fabric_id == fid && r.resumption_id == res_id && r.epoch == fabrics[idx].epoch) {
                uint8_t info[12];
                std::memcpy(info, &fabrics[idx].epoch, 4);
                std::memcpy(info + 4, &res_id, 4);
                std::memcpy(info + 8, &nonce, 4);
                hkdf_expand_32(r.secret, info, sizeof(info), out_key);
                return true;
            }
        }
        return false;
    }
};

} // namespace matter_ref
