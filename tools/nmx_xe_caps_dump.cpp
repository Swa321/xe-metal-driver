#include "xe_caps_tgl.h"
#include <cstdio>

int main() {
    auto p = nmx_xe_profile_tgl_9a49(8ull * 1024 * 1024 * 1024);
    std::printf("{\n");
    std::printf("  \"gpu\": \"%s\",\n", p.name);
    std::printf("  \"pci_id\": \"%04x:%04x\",\n", p.vendor_id, p.device_id);
    std::printf("  \"gen\": %u, \"display_ver\": %u, \"max_eus\": %u, \"max_heads\": %u,\n",
                p.gen, p.display_ver, p.max_eus, p.max_display_heads);
    std::printf("  \"metal3_via_anv\": %s, \"metal4_frontend\": %s, \"argbuf_tier\": %u,\n",
                p.supports_metal3_via_anv ? "true" : "false",
                p.supports_metal4_frontend ? "true" : "false",
                p.argbuf_tier);
    std::printf("  \"hw_raytracing\": %s, \"hw_mesh_shaders\": %s,\n",
                p.supports_hw_raytracing ? "true" : "false",
                p.supports_hw_mesh_shaders ? "true" : "false");
    std::printf("  \"quicksync_decode\": [\"h264\",\"hevc\",\"hevc10\",\"vp9\",\"av1\"],\n");
    std::printf("  \"quicksync_encode\": [\"h264\",\"hevc\"],\n");
    std::printf("  \"ram_8gb_budget_mb\": { \"working_set\": %u, \"shader_cache\": %u, \"min_stolen\": %u, \"rec_stolen\": %u }\n",
                p.max_working_set_mb, p.shader_cache_cap_mb, p.min_stolen_mem_mb, p.recommended_stolen_mem_mb);
    std::printf("}\n");
    return 0;
}
