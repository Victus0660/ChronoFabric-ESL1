#include "chronofabric_core.hpp"

// Compilation unit for measuring ARM Cortex-M33 static Flash/RAM footprint (Vanilla)
static matter_ref::VanillaMatterNode g_vanilla_node;

extern "C" bool vanilla_entry(uint16_t fid, uint32_t res_id, uint32_t nonce, uint8_t out_key[32]) {
    g_vanilla_node.add_fabric(fid);
    g_vanilla_node.arm_failsafe(fid);
    g_vanilla_node.commit_or_reset_failsafe(fid);
    (void)g_vanilla_node.check_cat_access(fid, 1, 1, 1);
    return g_vanilla_node.derive_resumption_key(fid, res_id, nonce, out_key);
}
