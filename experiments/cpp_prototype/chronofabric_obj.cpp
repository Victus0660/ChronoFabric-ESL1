#include "chronofabric_core.hpp"

// Compilation unit for measuring ARM Cortex-M33 static Flash/RAM footprint (ChronoFabric)
static matter_ref::ChronoFabricNode g_chrono_node;

extern "C" bool chronofabric_entry(uint16_t fid, uint32_t res_id, uint32_t ep, uint32_t nonce,
                                   uint64_t now_ms, const matter_ref::EpochSyncPayload* sync,
                                   uint8_t out_key[32]) {
    uint8_t key[32] = {0};
    g_chrono_node.add_fabric(fid, key, now_ms);
    g_chrono_node.arm_scoped_failsafe(fid, nonce);
    g_chrono_node.rollback_scoped_failsafe(fid, fid, nonce);
    g_chrono_node.upgrade_cat_floor(fid, 2);
    (void)g_chrono_node.check_cat_access(fid, 1, 2, 1);
    if (sync) {
        g_chrono_node.process_piggybacked_epoch_sync(fid, *sync, now_ms);
    }
    return g_chrono_node.derive_resumption_key(fid, res_id, ep, nonce, now_ms, true, out_key);
}
