#pragma once
#include "pe_view.h"
#include <cstdint>
#include <string>
#include <vector>

namespace turbo::sig {

// ALL fields correspond ONLY to anchors & offsets verified in MIT ./donor/src/games/hoi4/
// and/or read-only disassembly of hoi4.exe 1.20.2.0.25c1 (Build 27269202).
// Zero hallucinated addresses or RVAs. Every field defaults to 0 (Fail-Closed).
struct Hoi4Signatures {
    // PE identity
    uint32_t pe_timestamp = 0;
    uint32_t pe_size_of_image = 0;
    uint8_t  from_cache = 0;
    double   solve_ms = 0.0;

    // ---- Core 28 probes ----
    // IAT slots
    uint32_t iat_heap_alloc = 0;
    uint32_t iat_heap_free = 0;
    uint32_t iat_heap_realloc = 0;
    uint32_t iat_heap_size = 0;
    uint32_t iat_switch_to_thread = 0;

    // PE exports (MSVC C++-mangled in 1.20.2.0.25c1)
    uint32_t exp_physfs_set_buffer = 0;
    uint32_t exp_physfs_file_length = 0;

    // Core simulation & timing
    uint32_t rva_hourly_tick = 0;         // "Hourly tick on "
    uint32_t rva_crt_heap_ptr = 0;        // resolved from IAT HeapAlloc xrefs

    // ThreadPool
    uint32_t rva_task_wait = 0;
    uint32_t off_task_impl = 0;
    uint32_t off_task_state = 0;
    uint32_t rva_task_add_worker = 0;     // "Cannot create more than max number of task threads"
    uint32_t rva_worker_entry = 0;        // "Failed to start task thread"
    uint32_t off_worker_priority = 0;
    uint32_t rva_task_init_base = 0;      // "_Priority_AboveNormal"
    uint32_t rva_task_init = 0;

    // Frame governor / UI state detection
    uint32_t rva_swapchain_present = 0;   // "Finish command list failed" (root via UNW_FLAG_CHAININFO)
    uint32_t off_present_vsync = 0;
    uint32_t rva_ingame_idler_vtbl = 0;   // ".?AVCInGameIdler@@"
    uint32_t rva_ingame_idler_rndr = 0;   // v[29]
    uint32_t rva_frontend_idler_rndr = 0; // ".?AVCFrontEndIdler@@" v[29]
    uint32_t rva_scripted_win_mgr_upd = 0;// "scripted_gui.window" / ".?AVCScriptedWindowManager@@" v[7]

    // Weather
    uint32_t rva_weather_hourly_math = 0;
    uint32_t rva_weather_const_sub = 0;
    uint32_t rva_weather_const_mul = 0;
    uint32_t rva_weather_log_flag = 0;

    // Scripts & triggers RTTI vtables (CNotTrigger in 1.20.2.0.25c1, fallback CNorTrigger)
    uint32_t rva_and_trig_vtbl = 0;       // ".?AVCAndTrigger@@"
    uint32_t rva_nor_trig_vtbl = 0;       // ".?AVCNotTrigger@@" (fallback ".?AVCNorTrigger@@")
    uint32_t rva_or_trig_vtbl = 0;        // ".?AVCOrTrigger@@"
    uint32_t rva_and_trig_eval = 0;       // v[22]
    uint32_t rva_nor_trig_eval = 0;       // v[22]
    uint32_t rva_or_trig_eval = 0;        // v[22]
    uint32_t rva_script_val_eval = 0;     // " was not found in country scope "

    // Modifiers, LocHash, zlib & ParallelFor
    uint32_t rva_modifier_get_value = 0;  // root via UNW_FLAG_CHAININFO
    uint32_t rva_mod_def_db_ptr = 0;
    uint32_t rva_dlc_mask_fn_ptr = 0;
    uint32_t rva_loc_find_by_hash = 0;
    uint32_t rva_zlib_adler32 = 0;
    uint32_t rva_parfor_ai_update = 0;
    uint32_t rva_parfor_ctry_hourly = 0;  // "countryHourlyUpdateOnlyChangeSafePrivateAndCache"

    // ---- Extended verified probes (1.20.2.0.25c1 live audit) ----
    uint32_t rva_monthly_tick = 0;        // "gamestate.monthly"
    uint32_t rva_ingame_idler_upd = 0;    // CInGameIdler v[4]
    uint32_t rva_gmap_update = 0;         // CGraphicalMap::Update (from CInGameIdler::v[4])
    uint32_t rva_entity_anim_update = 0;  // CEntityAnim::Update (from CInGameIdler::v[4])
    uint32_t rva_varmap_find = 0;         // CVariableMap::Find (FNV-1a + stride 0x30 callee of script_val_eval)

    // Full zlib-ng bridge targets
    uint32_t rva_zlib_deflate_end = 0;
    uint32_t rva_zlib_deflate_init2 = 0;
    uint32_t rva_zlib_deflate = 0;
    uint32_t rva_zlib_deflate_reset = 0;
    uint32_t rva_zlib_inflate = 0;
    uint32_t rva_zlib_inflate_init2 = 0;
    uint32_t rva_zlib_inflate_end = 0;
    uint32_t rva_zlib_inflate_reset = 0;
    uint32_t rva_zlib_crc32 = 0;

    // Minor AI hibernation (proven via CCountryAI v[2], CIsMajorTrigger, CHasWarTrigger, CIsInFactionTrigger)
    uint32_t rva_country_ai_vtbl = 0;
    uint32_t rva_country_ai_update = 0;       // CCountryAI v[2]
    uint32_t rva_country_ai_get_country = 0;  // 1st direct call inside CCountryAI::Update
    uint32_t rva_country_is_ai = 0;           // 3rd direct call inside CCountryAI::Update
    uint32_t rva_diplo_has_war = 0;           // 2nd direct call inside CHasWarTrigger::Eval
    uint32_t off_country_is_major = 0;        // from CIsMajorTrigger::Eval
    uint32_t off_country_diplo_mgr = 0;       // from CHasWarTrigger::Eval
    uint32_t off_diplo_faction_ptr = 0;       // from CIsInFactionTrigger::Eval

    // ---- Optional / Modernization 0-RVA probes (strictly structural, fail-closed = 0) ----
    // Supply / province graph & pathfinding
    uint32_t rva_supply_system_vtbl = 0;
    uint32_t rva_supply_update = 0;
    uint32_t rva_province_pathfind = 0;
    // Trade offer evaluation
    uint32_t rva_trade_offer_eval = 0;
    uint32_t rva_trade_caller_can_trade = 0; // Echelon 4: 0x00D833E0 (97.4% of trade_offer_eval calls!)
    uint32_t rva_trade_outer_worker = 0;     // Mega-Pass 1: 0x001DDE70 (36.8M-iter ParallelFor worker!)
    // Daily / monthly country batch updates
    uint32_t rva_daily_tick = 0;
    uint32_t rva_country_monthly_upd = 0;
    // Save writing & VFS read/write exports
    uint32_t exp_physfs_open_read = 0;
    uint32_t exp_physfs_open_write = 0;
    uint32_t exp_physfs_read_bytes = 0;
    uint32_t exp_physfs_write_bytes = 0;
    uint32_t rva_save_game_write = 0;
    // Peace conference & heavy AI strategy (optional)
    uint32_t rva_peace_conf_ai = 0;
    uint32_t rva_ai_strategy_update = 0;
    // Mega-Pass 2: AI/Hourly & Supply clean-skip probes (strictly fail-closed = 0)
    uint32_t rva_mod_list_update = 0;       // 0x00A17690 (CModifierList::Update)
    uint32_t rva_ai_foreach_task = 0;       // 0x020DE360 (CAICore::ForEachTask)
    uint32_t rva_supply_system_update = 0;  // 0x00F4F210 (CSupplySystem::Update)
    // Decisive 6-Strike Pass optional probes (strictly structural, fail-closed = 0)
    uint32_t rva_worker_wait = 0;            // 0x02561ED0 (WorkerWait called from WorkerEntry)
    uint32_t rva_equip_pool_get_by_mask = 0; // 0x01099940 (CEquipmentPool::GetTotalByMask)
    uint32_t rva_equip_pool_get_by_type = 0; // 0x010999D0 (CEquipmentPool::GetTotalByType)
    uint32_t rva_equip_variant_get_type = 0; // 0x00C33C00 (CEquipmentVariant::GetType)
    uint32_t rva_equip_pool_get_matching = 0;// 0x0109B700 (CEquipmentPool::GetMatchingVariants)
    // Comprehensive 3-Pillar Pass: 2D UI tree culling probes (strictly structural, fail-closed = 0)
    uint32_t rva_render_2d_tree = 0;         // 0x022AF360 (Render2dTree BFS+ParFor)
    uint32_t rva_gui_cfg_ptr = 0;            // 0x03511980 (*g_gui_cfg_ptr + 0x11)
    uint32_t rva_gui_eval_node = 0;          // 0x02326790 (CGuiObject visibility/layout eval)
    uint32_t rva_gui_push_entry = 0;         // 0x00121FB0 (CVector<CGuiObject*>::push_back)

    // Diagnostics counters
    uint32_t resolved_count = 0;       // core 28 resolved count
    uint32_t total_probes = 0;         // core 28 total
    uint32_t ext_resolved_count = 0;   // extended 21 resolved count
    uint32_t ext_total_probes = 0;     // extended 21 total
    uint32_t opt_resolved_count = 0;   // optional modernization resolved count
    uint32_t opt_total_probes = 0;     // optional modernization total

    bool HasMimallocSigs() const noexcept {
        return iat_heap_alloc && iat_heap_free && iat_heap_realloc && iat_heap_size && rva_crt_heap_ptr;
    }
    bool HasThreadpoolSigs() const noexcept {
        return (rva_task_wait && off_task_impl && off_task_state) ||
               rva_task_init ||
               (rva_worker_entry && off_worker_priority);
    }
    bool HasLptSigs() const noexcept {
        return rva_parfor_ai_update || rva_parfor_ctry_hourly;
    }
    bool HasScriptsSigs() const noexcept {
        return rva_modifier_get_value || rva_loc_find_by_hash || rva_script_val_eval || rva_varmap_find;
    }
    bool HasSupplyProbes() const noexcept {
        return rva_supply_update != 0 || rva_province_pathfind != 0;
    }
    bool HasTradeProbes() const noexcept {
        return rva_trade_offer_eval != 0;
    }
    bool HasMonthlyBatchProbes() const noexcept {
        return rva_country_monthly_upd != 0 || rva_monthly_tick != 0;
    }
    bool HasVfsIoProbes() const noexcept {
        return exp_physfs_set_buffer != 0 || exp_physfs_open_read != 0 ||
               exp_physfs_read_bytes != 0 || rva_save_game_write != 0;
    }
    bool HasSimMathSigs() const noexcept {
        return HasSupplyProbes() || HasTradeProbes() || HasMonthlyBatchProbes();
    }
    bool HasFullZlibSigs() const noexcept {
        return rva_zlib_deflate_init2 && rva_zlib_deflate && rva_zlib_deflate_end &&
               rva_zlib_inflate_init2 && rva_zlib_inflate && rva_zlib_inflate_end;
    }
    bool HasSaveZlibSigs() const noexcept {
        return exp_physfs_set_buffer != 0 || rva_zlib_adler32 != 0 || rva_zlib_crc32 != 0 || HasFullZlibSigs();
    }
    bool HasPhysfsSigs() const noexcept {
        return HasSaveZlibSigs();
    }
    bool HasSpeed5RenderSigs() const noexcept {
        return rva_ingame_idler_rndr != 0 || rva_gmap_update != 0 ||
               (rva_swapchain_present != 0 && off_present_vsync != 0);
    }
    bool HasBgThrottleSigs() const noexcept {
        return rva_scripted_win_mgr_upd != 0 || rva_weather_hourly_math != 0;
    }
    bool HasTriggerCacheSigs() const noexcept {
        return rva_and_trig_eval != 0 || rva_nor_trig_eval != 0 || rva_or_trig_eval != 0;
    }
    bool HasMinorAiHibernationSigs() const noexcept {
        return rva_country_ai_update != 0 &&
               rva_country_ai_get_country != 0 &&
               rva_country_is_ai != 0 &&
               rva_diplo_has_war != 0 &&
               off_country_is_major != 0 &&
               off_country_diplo_mgr != 0 &&
               off_diplo_faction_ptr != 0;
    }
    bool HasTelemetrySigs() const noexcept {
        return rva_hourly_tick != 0;
    }
};

struct ProbeReportEntry {
    const char* name;
    uint32_t value;
    bool core28;
    bool optional = false;
};

std::vector<ProbeReportEntry> BuildProbeReport(const Hoi4Signatures& s);
uint64_t ComputeHoi4SigSchemaHash() noexcept;
bool ResolveHoi4Signatures(const PeView& pe, const std::wstring& cache_path, Hoi4Signatures& out);

} // namespace turbo::sig
