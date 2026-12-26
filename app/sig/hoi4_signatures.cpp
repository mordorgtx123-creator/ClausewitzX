#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "hoi4_signatures.h"
#include "safe_memory.h"
#include "sig_scanner.h"
#include "../modules/simd/simd_dispatch.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <unordered_map>
#include <vector>

namespace turbo::sig {

uint64_t ComputeHoi4SigSchemaHash() noexcept {
    static constexpr char kTag[] = "hoi4_turbo_sig_schema_v10_mit_opt27_20261225";
    return simd::BatchFnv1aHash64Scalar(reinterpret_cast<const uint8_t*>(kTag), sizeof(kTag) - 1,
                                        14695981039346656037ULL);
}

std::vector<ProbeReportEntry> BuildProbeReport(const Hoi4Signatures& s) {
    return {
        // Core 28 probes
        { "iat_heap_alloc",          s.iat_heap_alloc,           true,  false },
        { "iat_heap_free",           s.iat_heap_free,            true,  false },
        { "iat_heap_realloc",        s.iat_heap_realloc,         true,  false },
        { "iat_heap_size",           s.iat_heap_size,            true,  false },
        { "iat_switch_to_thread",    s.iat_switch_to_thread,     true,  false },
        { "exp_physfs_set_buffer",   s.exp_physfs_set_buffer,    true,  false },
        { "exp_physfs_file_length",  s.exp_physfs_file_length,   true,  false },
        { "rva_hourly_tick",         s.rva_hourly_tick,          true,  false },
        { "rva_crt_heap_ptr",        s.rva_crt_heap_ptr,         true,  false },
        { "rva_task_wait",           s.rva_task_wait,            true,  false },
        { "rva_task_add_worker",     s.rva_task_add_worker,      true,  false },
        { "rva_worker_entry",        s.rva_worker_entry,         true,  false },
        { "rva_task_init_base",      s.rva_task_init_base,       true,  false },
        { "rva_task_init",           s.rva_task_init,            true,  false },
        { "rva_swapchain_present",   s.rva_swapchain_present,    true,  false },
        { "rva_ingame_idler_rndr",   s.rva_ingame_idler_rndr,    true,  false },
        { "rva_frontend_idler_rndr", s.rva_frontend_idler_rndr,  true,  false },
        { "rva_scripted_win_mgr_upd",s.rva_scripted_win_mgr_upd, true,  false },
        { "rva_weather_hourly_math", s.rva_weather_hourly_math,  true,  false },
        { "rva_and_trig_eval",       s.rva_and_trig_eval,        true,  false },
        { "rva_nor_trig_eval",       s.rva_nor_trig_eval,        true,  false },
        { "rva_or_trig_eval",        s.rva_or_trig_eval,         true,  false },
        { "rva_script_val_eval",     s.rva_script_val_eval,      true,  false },
        { "rva_modifier_get_value",  s.rva_modifier_get_value,   true,  false },
        { "rva_loc_find_by_hash",    s.rva_loc_find_by_hash,     true,  false },
        { "rva_zlib_adler32",        s.rva_zlib_adler32,         true,  false },
        { "rva_parfor_ai_update",    s.rva_parfor_ai_update,     true,  false },
        { "rva_parfor_ctry_hourly",  s.rva_parfor_ctry_hourly,   true,  false },
        // Extended verified probes (21 probes -> 49/49 total baseline)
        { "rva_monthly_tick",        s.rva_monthly_tick,         false, false },
        { "rva_ingame_idler_upd",    s.rva_ingame_idler_upd,     false, false },
        { "rva_gmap_update",         s.rva_gmap_update,          false, false },
        { "rva_entity_anim_update",  s.rva_entity_anim_update,   false, false },
        { "rva_varmap_find",         s.rva_varmap_find,          false, false },
        { "rva_zlib_deflate_end",    s.rva_zlib_deflate_end,     false, false },
        { "rva_zlib_deflate_init2",  s.rva_zlib_deflate_init2,   false, false },
        { "rva_zlib_deflate",        s.rva_zlib_deflate,         false, false },
        { "rva_zlib_deflate_reset",  s.rva_zlib_deflate_reset,   false, false },
        { "rva_zlib_inflate",        s.rva_zlib_inflate,         false, false },
        { "rva_zlib_inflate_init2",  s.rva_zlib_inflate_init2,   false, false },
        { "rva_zlib_inflate_end",    s.rva_zlib_inflate_end,     false, false },
        { "rva_zlib_inflate_reset",  s.rva_zlib_inflate_reset,   false, false },
        { "rva_zlib_crc32",          s.rva_zlib_crc32,           false, false },
        { "rva_country_ai_update",   s.rva_country_ai_update,    false, false },
        { "rva_country_ai_get_ctry", s.rva_country_ai_get_country,false,false },
        { "rva_country_is_ai",       s.rva_country_is_ai,        false, false },
        { "rva_diplo_has_war",       s.rva_diplo_has_war,        false, false },
        { "off_country_is_major",    s.off_country_is_major,     false, false },
        { "off_country_diplo_mgr",   s.off_country_diplo_mgr,    false, false },
        { "off_diplo_faction_ptr",   s.off_diplo_faction_ptr,    false, false },
        // Optional modernization probes (strictly structural, fail-closed = 0)
        { "rva_supply_system_vtbl",  s.rva_supply_system_vtbl,   false, true  },
        { "rva_supply_update",       s.rva_supply_update,        false, true  },
        { "rva_province_pathfind",   s.rva_province_pathfind,    false, true  },
        { "rva_trade_offer_eval",    s.rva_trade_offer_eval,     false, true  },
        { "rva_trade_caller_can",    s.rva_trade_caller_can_trade, false, true },
        { "rva_trade_outer_worker",  s.rva_trade_outer_worker,   false, true  },
        { "rva_daily_tick",          s.rva_daily_tick,           false, true  },
        { "rva_country_monthly_upd", s.rva_country_monthly_upd,  false, true  },
        { "exp_physfs_open_read",    s.exp_physfs_open_read,     false, true  },
        { "exp_physfs_open_write",   s.exp_physfs_open_write,    false, true  },
        { "exp_physfs_read_bytes",   s.exp_physfs_read_bytes,    false, true  },
        { "exp_physfs_write_bytes",  s.exp_physfs_write_bytes,   false, true  },
        { "rva_save_game_write",     s.rva_save_game_write,      false, true  },
        { "rva_peace_conf_ai",       s.rva_peace_conf_ai,        false, true  },
        { "rva_ai_strategy_update",  s.rva_ai_strategy_update,   false, true  },
        // Mega-Pass 2 optional probes (+3 -> 18 optional, 67 total)
        { "rva_mod_list_update",     s.rva_mod_list_update,      false, true  },
        { "rva_ai_foreach_task",     s.rva_ai_foreach_task,      false, true  },
        { "rva_supply_system_upd",   s.rva_supply_system_update, false, true  },
        // Decisive 6-Strike Pass optional probes (+5 -> 23 optional, 72 total)
        { "rva_worker_wait",         s.rva_worker_wait,          false, true  },
        { "rva_equip_get_by_mask",   s.rva_equip_pool_get_by_mask, false, true },
        { "rva_equip_get_by_type",   s.rva_equip_pool_get_by_type, false, true },
        { "rva_equip_var_get_type",  s.rva_equip_variant_get_type, false, true },
        { "rva_equip_get_matching",  s.rva_equip_pool_get_matching, false, true },
        // Comprehensive 3-Pillar Pass optional probes (+4 -> 27 optional, 76 total)
        { "rva_render_2d_tree",      s.rva_render_2d_tree,       false, true  },
        { "rva_gui_cfg_ptr",         s.rva_gui_cfg_ptr,          false, true  },
        { "rva_gui_eval_node",       s.rva_gui_eval_node,        false, true  },
        { "rva_gui_push_entry",      s.rva_gui_push_entry,       false, true  },
    };
}

namespace {

void CountProbes(Hoi4Signatures& s) {
    const auto rep = BuildProbeReport(s);
    uint32_t c_ok = 0, c_tot = 0, e_ok = 0, e_tot = 0, o_ok = 0, o_tot = 0;
    for (const auto& r : rep) {
        if (r.core28)        { ++c_tot; if (r.value) ++c_ok; }
        else if (r.optional) { ++o_tot; if (r.value) ++o_ok; }
        else                 { ++e_tot; if (r.value) ++e_ok; }
    }
    s.resolved_count = c_ok;
    s.total_probes = c_tot;
    s.ext_resolved_count = e_ok;
    s.ext_total_probes = e_tot;
    s.opt_resolved_count = o_ok;
    s.opt_total_probes = o_tot;
}

uint32_t FnSize(const PeView& pe, uint32_t fn_rva) {
    uint32_t b = 0, e = 0;
    if (!pe.LookupFunction(fn_rva, b, e) || e <= b) return 0;
    return e - b;
}

std::vector<uint32_t> CollectDirectCalls(const PeView& pe, uint32_t fn_b, uint32_t max_bytes) {
    std::vector<uint32_t> out;
    if (!fn_b || !pe.IsTextRva(fn_b, 8)) return out;
    const uint32_t avail = std::min<uint32_t>(max_bytes, pe.Text().va + pe.Text().SpanSize() - fn_b);
    const uint8_t* p = pe.RvaToPtr(fn_b, avail);
    if (!p) return out;
    for (uint32_t i = 0; i + 5 <= avail; ++i) {
        if (p[i] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, p + i + 1, 4);
            const int64_t dst = static_cast<int64_t>(fn_b + i + 5) + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 5)) {
                out.push_back(static_cast<uint32_t>(dst));
            }
        }
    }
    return out;
}

std::vector<uint32_t> FindRootCallers(const PeView& pe, uint32_t target_rva) {
    std::vector<uint32_t> callers;
    if (!target_rva || !pe.IsValid()) return callers;
    const auto& text = pe.Text();
    const uint32_t ts = text.SpanSize();
    const uint32_t tv = text.va;
    if (!text.ptr || ts < 5 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), ts)) return callers;

    const uint8_t* t = text.ptr;
    for (uint32_t i = 0; i + 5 <= ts; ++i) {
        if (t[i] != 0xE8 && t[i] != 0xE9) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        if (static_cast<int64_t>(tv + i + 5) + rel != static_cast<int64_t>(target_rva)) continue;
        uint32_t rb = 0, re = 0;
        if (pe.LookupRootFunction(tv + i, rb, re)) {
            if (std::find(callers.begin(), callers.end(), rb) == callers.end()) {
                callers.push_back(rb);
            }
        }
    }
    return callers;
}

uint32_t ResolveCrtHeapPtrLocal(const PeView& pe, uint32_t iat_heap_alloc) {
    if (!pe.IsValid() || !iat_heap_alloc) return 0;
    const auto& text = pe.Text();
    const uint32_t ts = text.SpanSize();
    const uint32_t tv = text.va;
    if (!text.ptr || ts < 16 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), ts)) return 0;

    std::map<uint32_t, uint32_t> counts;
    const uint8_t* t = text.ptr;
    for (uint32_t i = 0; i + 6 <= ts; ++i) {
        if (t[i] != 0xFF || t[i + 1] != 0x15) continue;
        int32_t disp = 0;
        std::memcpy(&disp, t + i + 2, 4);
        if (static_cast<int64_t>(tv + i + 6) + disp != static_cast<int64_t>(iat_heap_alloc)) continue;

        const uint32_t back = (i >= 24) ? (i - 24) : 0;
        for (uint32_t j = i; j >= back + 7; --j) {
            const uint32_t k = j - 7;
            if (t[k] == 0x48 && t[k + 1] == 0x8B && t[k + 2] == 0x0D) {
                int32_t d2 = 0;
                std::memcpy(&d2, t + k + 3, 4);
                const int64_t data_rva = static_cast<int64_t>(tv + k + 7) + d2;
                if (data_rva > 0 && pe.IsDataRva(static_cast<uint32_t>(data_rva), 8)) {
                    counts[static_cast<uint32_t>(data_rva)]++;
                    break;
                }
            }
        }
    }

    uint32_t best_rva = 0, best_cnt = 0;
    for (const auto& kv : counts) {
        if (kv.second > best_cnt) {
            best_cnt = kv.second;
            best_rva = kv.first;
        }
    }
    return (best_cnt >= 2) ? best_rva : 0;
}

uint32_t ResolveTaskWaitLocal(const PeView& pe, uint32_t iat_switch,
                              uint32_t& out_off_impl, uint32_t& out_off_state) {
    out_off_impl = 0;
    out_off_state = 0;
    if (!pe.IsValid() || !iat_switch) return 0;

    const auto& text = pe.Text();
    const uint32_t ts = text.SpanSize();
    const uint32_t tv = text.va;
    if (!text.ptr || ts < 16 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), ts)) return 0;

    std::vector<uint32_t> thunks;
    std::vector<uint32_t> cand_fns;
    auto add_cand = [&](uint32_t site_rva) {
        uint32_t b = 0, e = 0;
        if (pe.LookupRootFunction(site_rva, b, e) && (e - b) <= 0x400u) {
            if (std::find(cand_fns.begin(), cand_fns.end(), b) == cand_fns.end()) {
                cand_fns.push_back(b);
            }
        }
    };

    const uint8_t* t = text.ptr;
    for (uint32_t i = 0; i + 7 <= ts; ++i) {
        if (t[i] == 0x48 && t[i + 1] == 0xFF && t[i + 2] == 0x25) {
            int32_t d = 0; std::memcpy(&d, t + i + 3, 4);
            if (static_cast<int64_t>(tv + i + 7) + d == static_cast<int64_t>(iat_switch)) {
                thunks.push_back(tv + i);
            }
        } else if (t[i] == 0xFF && t[i + 1] == 0x25) {
            int32_t d = 0; std::memcpy(&d, t + i + 2, 4);
            if (static_cast<int64_t>(tv + i + 6) + d == static_cast<int64_t>(iat_switch)) {
                thunks.push_back(tv + i);
            }
        } else if (t[i] == 0xFF && t[i + 1] == 0x15) {
            int32_t d = 0; std::memcpy(&d, t + i + 2, 4);
            if (static_cast<int64_t>(tv + i + 6) + d == static_cast<int64_t>(iat_switch)) {
                add_cand(tv + i);
            }
        }
    }

    for (uint32_t tk : thunks) {
        for (uint32_t i = 0; i + 5 <= ts; ++i) {
            if (t[i] != 0xE8) continue;
            int32_t rel = 0; std::memcpy(&rel, t + i + 1, 4);
            if (static_cast<int64_t>(tv + i + 5) + rel == static_cast<int64_t>(tk)) {
                add_cand(tv + i);
            }
        }
    }

    uint32_t matched_fn = 0;
    for (uint32_t fn_b : cand_fns) {
        uint32_t b = 0, e = 0;
        if (!pe.LookupFunction(fn_b, b, e)) continue;
        const uint32_t sz = e - b;
        const uint8_t* p = pe.RvaToPtr(b, sz);
        if (!p) continue;
        bool has_pause = false;
        bool has_512 = false;
        for (uint32_t k = 0; k + 2 <= sz; ++k) {
            if (p[k] == 0xF3 && p[k + 1] == 0x90) has_pause = true;
            if (k + 4 <= sz && p[k] == 0x00 && p[k + 1] == 0x02 && p[k + 2] == 0x00 && p[k + 3] == 0x00) {
                has_512 = true;
            }
        }
        if (has_pause && has_512) {
            if (matched_fn != 0) return 0; // Ambiguous
            matched_fn = b;
        }
    }
    if (!matched_fn) return 0;

    uint32_t b = 0, e = 0;
    if (pe.LookupFunction(matched_fn, b, e)) {
        const uint32_t scan = std::min<uint32_t>(e - b, 0x40u);
        const uint8_t* p = pe.RvaToPtr(b, scan);
        if (p) {
            for (uint32_t k = 0; k + 4 <= scan; ++k) {
                if (out_off_impl == 0 && p[k] == 0x48 && p[k + 1] == 0x8B && p[k + 2] == 0x59) {
                    out_off_impl = p[k + 3];
                }
                if (out_off_state == 0 && p[k] == 0x0F && p[k + 1] == 0xB6 && p[k + 2] == 0x43) {
                    out_off_state = p[k + 3];
                }
            }
        }
    }
    return matched_fn;
}

uint32_t ResolveWorkerEntryLocal(const PeView& pe, uint32_t rva_add_worker, uint32_t& out_off_prio) {
    out_off_prio = 0;
    if (!pe.IsValid() || !rva_add_worker) return 0;
    uint32_t b = 0, e = 0;
    if (!pe.LookupFunction(rva_add_worker, b, e)) return 0;

    const uint32_t fail_str = FindUniqueStringRdata(pe, "Failed to start task thread", true);
    if (!fail_str) return 0;

    const uint32_t fsz = e - b;
    const uint8_t* fp = pe.RvaToPtr(b, fsz);
    if (!fp) return 0;

    uint32_t fail_ref = 0;
    for (uint32_t k = 0; k + 7 <= fsz; ++k) {
        if ((fp[k] == 0x48 || fp[k] == 0x4C) && fp[k + 1] == 0x8D && (fp[k + 2] & 0xC7) == 0x05) {
            int32_t d = 0; std::memcpy(&d, fp + k + 3, 4);
            if (static_cast<int64_t>(b + k + 7) + d == static_cast<int64_t>(fail_str)) {
                fail_ref = b + k;
                break;
            }
        }
    }
    if (!fail_ref) return 0;

    const uint32_t scan_start = (fail_ref > b + 0x90u) ? (fail_ref - 0x90u) : b;
    const uint32_t scan_len = fail_ref - scan_start;
    const uint8_t* p = pe.RvaToPtr(scan_start, scan_len);
    if (!p) return 0;

    uint32_t worker_fn = 0;
    for (int32_t k = static_cast<int32_t>(scan_len) - 7; k >= 0; --k) {
        if (p[k] == 0x48 && p[k + 1] == 0x8D && p[k + 2] == 0x0D) {
            int32_t disp = 0; std::memcpy(&disp, p + k + 3, 4);
            const uint32_t tgt = static_cast<uint32_t>(static_cast<int64_t>(scan_start + k + 7) + disp);
            uint32_t wb = 0, we = 0;
            if (pe.IsTextRva(tgt, 16) && pe.LookupFunction(tgt, wb, we) && wb == tgt) {
                worker_fn = tgt;
                break;
            }
        }
    }
    if (!worker_fn) return 0;

    uint32_t wb = 0, we = 0;
    if (pe.LookupFunction(worker_fn, wb, we)) {
        const uint32_t scan = std::min<uint32_t>(we - wb, 0x50u);
        const uint8_t* wp = pe.RvaToPtr(wb, scan);
        if (wp) {
            for (uint32_t k = 0; k + 3 <= scan; ++k) {
                if (wp[k] == 0x8B && wp[k + 1] == 0x4B) {
                    out_off_prio = wp[k + 2];
                    break;
                }
            }
        }
    }
    return worker_fn;
}

uint32_t ResolveSwapChainPresentLocal(const PeView& pe, uint32_t& out_off_vsync) {
    out_off_vsync = 0;
    const uint32_t fn = ResolveUniqueStringFn(pe, "Finish command list failed", true);
    if (!fn) return 0;
    const uint8_t* p = pe.RvaToPtr(fn, 0x260);
    if (!p) return fn;
    for (uint32_t i = 0; i + 4 <= 0x260; ++i) {
        if (p[i] == 0x41 && p[i + 1] == 0xFF && p[i + 2] == 0x51 && p[i + 3] == 0x40) {
            const uint32_t start = (i > 0x90) ? (i - 0x90) : 0;
            for (int32_t j = static_cast<int32_t>(i) - 4; j >= static_cast<int32_t>(start); --j) {
                if (p[j] == 0x80 && p[j + 1] == 0x7B && p[j + 3] == 0x00) {
                    out_off_vsync = p[j + 2];
                    break;
                }
            }
            break;
        }
    }
    return fn;
}

// Fixed for PGO cold-split functions via PeView::LookupRootFunction (UNW_FLAG_CHAININFO).
uint32_t ResolveModifierGetValueLocal(const PeView& pe, uint32_t& out_db, uint32_t& out_dlc) {
    out_db = 0;
    out_dlc = 0;
    static constexpr uint8_t kMovEcx100k[] = { 0xB9, 0xA0, 0x86, 0x01, 0x00 };
    const auto& text = pe.Text();
    const uint32_t ts = text.SpanSize();
    const uint32_t tv = text.va;
    if (!text.ptr || ts < 0x100 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), ts)) return 0;

    uint32_t matched_fn = 0, matched_db = 0, matched_dlc = 0;
    const uint8_t* t = text.ptr;
    for (uint32_t i = 0x60; i + 10 <= ts; ++i) {
        if (std::memcmp(t + i, kMovEcx100k, sizeof(kMovEcx100k)) != 0) continue;
        const uint32_t hit_rva = tv + i;
        uint32_t root = 0, end = 0;
        if (!pe.LookupRootFunction(hit_rva, root, end) || hit_rva < root || hit_rva - root > 0x110u) continue;
        const uint32_t span = hit_rva - root;
        const uint8_t* fn = pe.RvaToPtr(root, span);
        if (!fn) continue;
        bool has_bsearch = false, has_cmovb = false, has_stride78 = false;
        for (uint32_t k = 0; k + 4 <= span; ++k) {
            if (fn[k] == 0x49 && fn[k + 1] == 0xD1 && fn[k + 2] == 0xE9) has_bsearch = true;
            if (fn[k] == 0x48 && fn[k + 1] == 0x0F && fn[k + 2] == 0x42) has_cmovb = true;
            if ((fn[k] == 0x4C || fn[k] == 0x48) && fn[k + 1] == 0x6B && fn[k + 3] == 0x78) has_stride78 = true;
        }
        if (!has_bsearch || !has_cmovb || !has_stride78) continue;

        uint32_t db_ptr = 0, dlc_ptr = 0;
        for (uint32_t k = 0; k + 7 <= span; ++k) {
            if (fn[k] == 0x48 && fn[k + 1] == 0x8B && fn[k + 2] == 0x0D && db_ptr == 0) {
                int32_t d = 0; std::memcpy(&d, fn + k + 3, 4);
                const int64_t dr = static_cast<int64_t>(root + k + 7) + d;
                if (dr > 0 && pe.IsDataRva(static_cast<uint32_t>(dr), 8)) db_ptr = static_cast<uint32_t>(dr);
            } else if (fn[k] == 0x48 && fn[k + 1] == 0x8B && fn[k + 2] == 0x05 && dlc_ptr == 0) {
                int32_t d = 0; std::memcpy(&d, fn + k + 3, 4);
                const int64_t dr = static_cast<int64_t>(root + k + 7) + d;
                if (dr > 0 && pe.IsDataRva(static_cast<uint32_t>(dr), 8)) dlc_ptr = static_cast<uint32_t>(dr);
            }
        }
        if (!db_ptr || !dlc_ptr) continue;
        if (matched_fn != 0 && matched_fn != root) return 0; // Ambiguous
        matched_fn = root;
        matched_db = db_ptr;
        matched_dlc = dlc_ptr;
    }
    out_db = matched_db;
    out_dlc = matched_dlc;
    return matched_fn;
}

uint32_t ResolveWeatherMathLocal(const PeView& pe, Hoi4Signatures& out) {
    static constexpr uint8_t kPatWeather[] = {
        0x48, 0x69, 0xC1, 0x00, 0x9F, 0x24, 0x00,
        0x48, 0xB9, 0x00, 0xE4, 0x0B, 0x54, 0x02, 0x00, 0x00, 0x00,
        0x48, 0x99, 0x48, 0xF7, 0xF9
    };
    const uint32_t hit = FindUniquePattern(pe, kPatWeather, nullptr, sizeof(kPatWeather));
    if (!hit) return 0;
    uint32_t fb = 0, fe = 0;
    if (!pe.LookupRootFunction(hit, fb, fe)) return 0;
    const uint32_t fsz = fe - fb;
    if (fsz < 500 || fsz > 900) return 0;
    const uint8_t* p = pe.RvaToPtr(fb, fsz);
    if (!p) return 0;
    for (uint32_t k = 0; k + 8 <= fsz; ++k) {
        if (!out.rva_weather_const_sub && p[k] == 0x4C && p[k + 1] == 0x2B && p[k + 2] == 0x05) {
            int32_t d = 0; std::memcpy(&d, p + k + 3, 4);
            out.rva_weather_const_sub = static_cast<uint32_t>(static_cast<int64_t>(fb + k + 7) + d);
        }
        if (!out.rva_weather_const_mul && p[k] == 0x4C && p[k + 1] == 0x0F && p[k + 2] == 0xAF && p[k + 3] == 0x05) {
            int32_t d = 0; std::memcpy(&d, p + k + 4, 4);
            out.rva_weather_const_mul = static_cast<uint32_t>(static_cast<int64_t>(fb + k + 8) + d);
        }
        if (!out.rva_weather_log_flag && p[k] == 0x80 && p[k + 1] == 0x3D && p[k + 6] == 0x00) {
            int32_t d = 0; std::memcpy(&d, p + k + 2, 4);
            out.rva_weather_log_flag = static_cast<uint32_t>(static_cast<int64_t>(fb + k + 7) + d);
        }
    }
    return fb;
}

uint32_t ResolveLocFindByHashLocal(const PeView& pe) {
    static constexpr uint8_t kPatLocFindByHash[] = {
        0x48, 0x63, 0x41, 0x2C, 0x4C, 0x8B, 0xD2, 0x85, 0xC0, 0x75, 0x03, 0x33, 0xC0, 0xC3,
        0x4C, 0x8B, 0x41, 0x20, 0x4C, 0x8B, 0xD8, 0x49, 0xC1, 0xE3, 0x04, 0x4D, 0x03, 0xD8,
        0x48, 0x85, 0xC0, 0x7E, 0x40
    };
    return FindUniquePattern(pe, kPatLocFindByHash, nullptr, sizeof(kPatLocFindByHash));
}

uint32_t ResolveZlibAdler32Local(const PeView& pe) {
    static constexpr uint8_t kCmpModBase[] = { 0x81, 0xFA, 0xF1, 0xFF, 0x00, 0x00 };
    const auto& text = pe.Text();
    const uint32_t ts = text.SpanSize();
    const uint32_t tv = text.va;
    if (!text.ptr || ts < 0x30 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), ts)) return 0;

    const uint8_t* t = text.ptr;
    for (uint32_t i = 0x20; i + 6 <= ts; ++i) {
        if (std::memcmp(t + i, kCmpModBase, sizeof(kCmpModBase)) != 0) continue;
        if ((t[i - 0x18] == 0x41 && t[i - 0x17] == 0x89 && t[i - 0x16] == 0xC9) ||
            (t[i - 0x18] == 0x44 && t[i - 0x17] == 0x8B && t[i - 0x16] == 0xC9)) {
            return tv + i - 0x18;
        }
    }
    return 0;
}

uint32_t ResolveParForAiLoopLocal(const PeView& pe) {
    static constexpr uint8_t kPatAiLoop[] = {
        0x48, 0x63, 0xD3, 0x48, 0x8B, 0x06, 0x48, 0x8B, 0x08, 0x48, 0x8B, 0x0C, 0xD1,
        0x48, 0x8B, 0x01, 0xFF, 0x50, 0x10, 0xFF, 0xC3, 0x3B, 0xDF, 0x75, 0xE7
    };
    const uint32_t hit = FindUniquePattern(pe, kPatAiLoop, nullptr, sizeof(kPatAiLoop));
    if (!hit) return 0;
    uint32_t fb = 0, fe = 0;
    return pe.LookupRootFunction(hit, fb, fe) ? fb : 0;
}

void ResolveGraphicalMapAndAnimLocal(const PeView& pe, Hoi4Signatures& out) {
    if (!out.rva_ingame_idler_upd) return;
    uint32_t fbeg = 0, fend = 0;
    if (!pe.LookupFunction(out.rva_ingame_idler_upd, fbeg, fend) || fend <= fbeg + 32u) return;
    const uint32_t flen = fend - fbeg;
    const uint8_t* fp = pe.RvaToPtr(fbeg, flen);
    if (!fp) return;

    // 1. CGraphicalMap::Update: FF 92 30 01 00 00 followed within 38B by direct E8 call to fn size >= 0x80
    uint32_t found_gmap = 0, gmap_hits = 0;
    for (uint32_t i = 0; i + 40 <= flen; ++i) {
        if (fp[i] == 0xFF && fp[i + 1] == 0x92 && fp[i + 2] == 0x30 &&
            fp[i + 3] == 0x01 && fp[i + 4] == 0x00 && fp[i + 5] == 0x00) {
            for (uint32_t k = 6; k < 34 && i + k + 5 <= flen; ++k) {
                if (fp[i + k] == 0xE8) {
                    int32_t rel = 0;
                    std::memcpy(&rel, fp + i + k + 1, 4);
                    const int64_t dst = static_cast<int64_t>(fbeg + i + k + 5) + rel;
                    if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x80)) {
                        const uint32_t d = static_cast<uint32_t>(dst);
                        uint32_t db = 0, de = 0;
                        if (pe.LookupFunction(d, db, de) && db == d && (de - db) >= 0x80) {
                            found_gmap = d;
                            ++gmap_hits;
                        }
                        break;
                    }
                }
            }
        }
    }
    if (gmap_hits == 1 && found_gmap) {
        out.rva_gmap_update = found_gmap;
    }

    // 2. CEntityAnim::Update: FF 90 30 01 00 00 0F 28 CE 48 8B C8 E8 rel32
    static constexpr uint8_t kAnimPat[] = {
        0xFF, 0x90, 0x30, 0x01, 0x00, 0x00, 0x0F, 0x28, 0xCE, 0x48, 0x8B, 0xC8, 0xE8
    };
    uint32_t found_anim = 0, anim_hits = 0;
    for (uint32_t i = 0; i + sizeof(kAnimPat) + 4 <= flen; ++i) {
        if (std::memcmp(fp + i, kAnimPat, sizeof(kAnimPat)) == 0) {
            int32_t rel = 0;
            std::memcpy(&rel, fp + i + sizeof(kAnimPat), 4);
            const int64_t dst = static_cast<int64_t>(fbeg + i + sizeof(kAnimPat) + 4) + rel;
            if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x40)) {
                found_anim = static_cast<uint32_t>(dst);
                ++anim_hits;
            }
        }
    }
    if (anim_hits == 1 && found_anim) {
        out.rva_entity_anim_update = found_anim;
    }
}

uint32_t ResolveVarMapFindLocal(const PeView& pe, uint32_t rva_script_val_eval) {
    if (!rva_script_val_eval) return 0;
    auto matches_varmap = [&](uint32_t fn_rva) -> bool {
        uint32_t b = 0, e = 0;
        if (!pe.LookupFunction(fn_rva, b, e) || b != fn_rva) return false;
        const uint32_t sz = e - b;
        if (sz < 140 || sz > 550) return false;
        const uint8_t* p = pe.RvaToPtr(b, sz);
        if (!p) return false;
        bool has_offset = false, has_prime = false, has_stride30 = false;
        for (uint32_t k = 0; k + 4 <= sz; ++k) {
            if (p[k] == 0xC5 && p[k + 1] == 0x9D && p[k + 2] == 0x1C && p[k + 3] == 0x81) has_offset = true;
            if (p[k] == 0x93 && p[k + 1] == 0x01 && p[k + 2] == 0x00 && p[k + 3] == 0x01) has_prime = true;
            if (p[k] == 0x48 && p[k + 1] == 0x83 && p[k + 2] == 0xC3 && p[k + 3] == 0x30) has_stride30 = true;
        }
        return has_offset && has_prime && has_stride30;
    };

    uint32_t sb = 0, se = 0;
    if (!pe.LookupFunction(rva_script_val_eval, sb, se)) return 0;
    const auto hop1 = CollectDirectCalls(pe, sb, se - sb);
    uint32_t matched = 0;
    for (uint32_t b1 : hop1) {
        if (matches_varmap(b1)) {
            if (matched && matched != b1) return 0;
            matched = b1;
            continue;
        }
        const uint32_t sz1 = FnSize(pe, b1);
        if (sz1 < 60 || sz1 > 220) continue;
        const auto hop2 = CollectDirectCalls(pe, b1, sz1);
        for (uint32_t b2 : hop2) {
            if (matches_varmap(b2)) {
                if (matched && matched != b2) return 0;
                matched = b2;
            }
        }
    }
    return matched;
}

void ResolveFullZlibLocal(const PeView& pe, Hoi4Signatures& out) {
    // 1. inflate via "incorrect header check"
    out.rva_zlib_inflate = ResolveUniqueStringFn(pe, "incorrect header check", true);
    if (out.rva_zlib_inflate) {
        const uint32_t isz = FnSize(pe, out.rva_zlib_inflate);
        const auto irefs = CollectDirectCalls(pe, out.rva_zlib_inflate, std::min<uint32_t>(isz ? isz : 16384u, 16384u));
        for (uint32_t dst : irefs) {
            const uint8_t* cp = pe.RvaToPtr(dst, 16);
            if (cp &&
                cp[0] == 0x48 && cp[1] == 0x85 && cp[2] == 0xD2 &&
                cp[3] == 0x75 && cp[4] == 0x03 && cp[5] == 0x33 &&
                cp[6] == 0xC0 && cp[7] == 0xC3 && cp[8] == 0xE9) {
                out.rva_zlib_crc32 = dst;
                break;
            }
        }

        const auto inf_callers = FindRootCallers(pe, out.rva_zlib_inflate);
        for (uint32_t caller : inf_callers) {
            const uint32_t csz = FnSize(pe, caller);
            if (csz < 450 || csz > 1100) continue;
            const auto crefs = CollectDirectCalls(pe, caller, csz);
            std::unordered_map<uint32_t, uint32_t> counts;
            uint32_t first_small = 0;
            for (uint32_t d : crefs) {
                if (d == out.rva_zlib_inflate) continue;
                uint32_t db = 0, de = 0;
                if (!pe.LookupFunction(d, db, de) || db != d) continue;
                const uint32_t tsz = de - db;
                if (!first_small && tsz >= 40 && tsz <= 110) first_small = d;
                counts[d]++;
            }
            uint32_t end_fn = 0;
            for (const auto& kv : counts) {
                const uint32_t tsz = FnSize(pe, kv.first);
                if (kv.second >= 2 && tsz >= 60 && tsz <= 150) {
                    end_fn = kv.first;
                    break;
                }
            }
            if (first_small && end_fn) {
                out.rva_zlib_inflate_init2 = first_small;
                out.rva_zlib_inflate_end = end_fn;
                break;
            }
        }
    }

    if (out.rva_zlib_inflate_init2) {
        const uint32_t win_beg = out.rva_zlib_inflate_init2;
        const uint8_t* wp = pe.RvaToPtr(win_beg, 0x400);
        if (wp) {
            for (uint32_t k = 0x40; k + 0x80 <= 0x3F0; ++k) {
                if (wp[k] == 0x48 && wp[k + 1] == 0x8B && wp[k + 2] == 0xC1 &&
                    wp[k + 3] == 0x48 && wp[k + 4] == 0x85 && wp[k + 5] == 0xC9 &&
                    (wp[k + 6] == 0x74 || (wp[k + 6] == 0x0F && wp[k + 7] == 0x84))) {
                    for (uint32_t j = k + 0x40; j + 7 <= k + 0x78; ++j) {
                        if (wp[j] == 0xC7 && wp[j + 1] == 0x41 && wp[j + 2] == 0x14 &&
                            wp[j + 3] == 0x00 && wp[j + 4] == 0x80 && wp[j + 5] == 0x00 && wp[j + 6] == 0x00) {
                            out.rva_zlib_inflate_reset = win_beg + k;
                            break;
                        }
                    }
                    if (out.rva_zlib_inflate_reset) break;
                }
            }
        }
    }

    // 2. deflateEnd via unique constant, then deflateInit2 / deflate / deflateReset
    static constexpr uint8_t kPatDefEnd[] = { 0x48, 0xBA, 0x01, 0x00, 0x00, 0x88, 0x00, 0x00, 0x02, 0x20 };
    const uint32_t de_hit = FindUniquePattern(pe, kPatDefEnd, nullptr, sizeof(kPatDefEnd));
    if (de_hit) {
        uint32_t fb = 0, fe = 0;
        if (pe.LookupRootFunction(de_hit, fb, fe)) {
            out.rva_zlib_deflate_end = fb;
        }
    }

    if (out.rva_zlib_deflate_end) {
        const auto callers = FindRootCallers(pe, out.rva_zlib_deflate_end);
        for (uint32_t caller : callers) {
            const uint32_t csz = FnSize(pe, caller);
            if (csz < 450 || csz > 1100) continue;
            const auto crefs = CollectDirectCalls(pe, caller, csz);
            std::unordered_map<uint32_t, uint32_t> counts;
            uint32_t first_init = 0;
            for (uint32_t d : crefs) {
                if (d == out.rva_zlib_deflate_end) continue;
                uint32_t db = 0, de = 0;
                if (!pe.LookupFunction(d, db, de) || db != d) continue;
                const uint32_t tsz = de - db;
                if (!first_init && tsz >= 50 && tsz <= 140) first_init = d;
                counts[d]++;
            }
            uint32_t def_fn = 0;
            for (const auto& kv : counts) {
                if (kv.second < 2) continue;
                const uint32_t tsz = FnSize(pe, kv.first);
                if (tsz >= 70 && tsz <= 155) { def_fn = kv.first; break; }
            }
            if (first_init && def_fn) {
                out.rva_zlib_deflate_init2 = first_init;
                out.rva_zlib_deflate = def_fn;
                break;
            }
        }
    }

    if (out.rva_zlib_deflate_init2) {
        const uint32_t win_beg = out.rva_zlib_deflate_init2;
        const uint8_t* wp = pe.RvaToPtr(win_beg, 0x500);
        if (wp) {
            for (uint32_t k = 0x40; k + 7 <= 0x4F0; ++k) {
                if (wp[k] == 0xC7 && wp[k + 1] == 0x41 && wp[k + 2] == 0x48 &&
                    wp[k + 3] == 0x02 && wp[k + 4] == 0x00 && wp[k + 5] == 0x00 && wp[k + 6] == 0x00) {
                    uint32_t rb = 0, re = 0;
                    if (pe.LookupRootFunction(win_beg + k, rb, re) && rb != out.rva_zlib_deflate_init2) {
                        out.rva_zlib_deflate_reset = rb;
                        break;
                    }
                }
            }
        }
    }
}

void ResolveMinorAiHibernationLocal(const PeView& pe, Hoi4Signatures& out) {
    // 1. CCountryAI v[2] (Update)
    out.rva_country_ai_vtbl = ResolveRttiVtableRva(pe, ".?AVCCountryAI@@");
    if (out.rva_country_ai_vtbl) {
        uint32_t v2 = 0;
        if (ReadVtableSlotRva(pe, out.rva_country_ai_vtbl, 2, v2)) {
            const uint32_t fsz = std::min<uint32_t>(FnSize(pe, v2), 0x80u);
            const uint8_t* p = (fsz >= 0x40u) ? pe.RvaToPtr(v2, fsz) : nullptr;
            if (p) {
                const auto calls = CollectDirectCalls(pe, v2, fsz);
                // Verify structural invariant from 1.20.2.0.25c1 disassembly:
                // calls[0] = GetCountry, calls[1] = IsEnabled/Human check, calls[2] = IsAI, >= 5 calls total
                if (calls.size() >= 5) {
                    out.rva_country_ai_update = v2;
                    out.rva_country_ai_get_country = calls[0];
                    out.rva_country_is_ai = calls[2];
                }
            }
        }
    }

    // 2. CIsMajorTrigger::Eval -> movzx edx, BYTE PTR [rax+disp32] (0F B6 90 disp32)
    if (const uint32_t vt = ResolveRttiVtableRva(pe, ".?AVCIsMajorTrigger@@")) {
        uint32_t ev = 0;
        if (ReadVtableSlotRva(pe, vt, 22, ev)) {
            const uint8_t* p = pe.RvaToPtr(ev, 0x30);
            if (p) {
                for (uint32_t k = 0; k + 7 <= 0x30; ++k) {
                    if (p[k] == 0x0F && p[k + 1] == 0xB6 && p[k + 2] == 0x90) {
                        uint32_t disp = 0;
                        std::memcpy(&disp, p + k + 3, 4);
                        if (disp >= 0x100 && disp <= 0x8000) {
                            out.off_country_is_major = disp;
                            break;
                        }
                    }
                }
            }
        }
    }

    // 3. CHasWarTrigger::Eval -> mov rcx, [rax+disp32] (48 8B 88 disp32) + calls[1] = HasWar
    if (const uint32_t vt = ResolveRttiVtableRva(pe, ".?AVCHasWarTrigger@@")) {
        uint32_t ev = 0;
        if (ReadVtableSlotRva(pe, vt, 22, ev)) {
            const uint8_t* p = pe.RvaToPtr(ev, 0x38);
            if (p) {
                for (uint32_t k = 0; k + 7 <= 0x38; ++k) {
                    if (p[k] == 0x48 && p[k + 1] == 0x8B && p[k + 2] == 0x88) {
                        uint32_t disp = 0;
                        std::memcpy(&disp, p + k + 3, 4);
                        if (disp >= 0x100 && disp <= 0x8000) {
                            out.off_country_diplo_mgr = disp;
                            break;
                        }
                    }
                }
                const auto calls = CollectDirectCalls(pe, ev, 0x38);
                if (calls.size() >= 2) {
                    out.rva_diplo_has_war = calls[1];
                }
            }
        }
    }

    // 4. CIsInFactionTrigger::Eval -> cmp QWORD PTR [rdx+disp32], 0 (48 83 BA disp32 00)
    if (const uint32_t vt = ResolveRttiVtableRva(pe, ".?AVCIsInFactionTrigger@@")) {
        uint32_t ev = 0;
        if (ReadVtableSlotRva(pe, vt, 22, ev)) {
            const uint8_t* p = pe.RvaToPtr(ev, 0x38);
            if (p) {
                for (uint32_t k = 0; k + 8 <= 0x38; ++k) {
                    if (p[k] == 0x48 && p[k + 1] == 0x83 && p[k + 2] == 0xBA && p[k + 7] == 0x00) {
                        uint32_t disp = 0;
                        std::memcpy(&disp, p + k + 3, 4);
                        if (disp >= 0x40 && disp <= 0x4000) {
                            out.off_diplo_faction_ptr = disp;
                            break;
                        }
                    }
                }
            }
        }
    }
}

// Optional modernization 0-RVA probes (strictly structural RTTI / unique string /
// PE export discovery; zero hardcoded RVAs, fail-closed to 0 when absent or ambiguous).
void ResolveOptionalModernizationProbesLocal(const PeView& pe, Hoi4Signatures& out) {
    // 1. Supply system / province graph & pathfinding
    out.rva_supply_system_vtbl = ResolveRttiVtableRva(pe, ".?AVCSupplySystem@@");
    if (!out.rva_supply_system_vtbl) {
        out.rva_supply_system_vtbl = ResolveRttiVtableRva(pe, ".?AVCSupplySystemManager@@");
    }
    out.rva_supply_update = ResolveUniqueStringFn(pe, "supply_cache_consumers", true);
    if (!out.rva_supply_update) {
        out.rva_supply_update = ResolveUniqueStringFn(pe, "pConsumer->GetReceivedSupply()", false);
    }
    if (!out.rva_supply_update) {
        out.rva_supply_update = ResolveUniqueStringFn(pe, "gamestate.supply", true);
    }
    if (!out.rva_supply_update) {
        out.rva_supply_update = ResolveUniqueStringFn(pe, "CSupplySystem::Update", false);
    }
    out.rva_province_pathfind = ResolveUniqueStringFn(pe, "Advancement arrow pathfinding - the impossible happened!", true);
    if (!out.rva_province_pathfind) {
        out.rva_province_pathfind = ResolveUniqueStringFn(pe, "Using pathfinding UI cache in synchronized code!", true);
    }
    if (!out.rva_province_pathfind) {
        out.rva_province_pathfind = ResolveUniqueStringFn(pe, "CProvincePathFinder", false);
    }
    if (!out.rva_province_pathfind) {
        if (const uint32_t pf_vt = ResolveRttiVtableRva(pe, ".?AVCProvincePathFinder@@")) {
            uint32_t slot = 0;
            if (ReadVtableSlotRva(pe, pf_vt, 1, slot) && FnSize(pe, slot) >= 0x80u) {
                out.rva_province_pathfind = slot;
            }
        }
    }

    // 2. Trade offer evaluation
    out.rva_trade_offer_eval = ResolveUniqueStringFn(pe, "Trying to get cached trade influence before it exists. Investigate how this can even happen.", true);
    if (!out.rva_trade_offer_eval) {
        out.rva_trade_offer_eval = ResolveUniqueStringFn(pe, "gamestate.trade", true);
    }
    if (!out.rva_trade_offer_eval) {
        out.rva_trade_offer_eval = ResolveUniqueStringFn(pe, "CTradeManager::Update", false);
    }
    // Echelon 4: structural 0-RVA probe for CanTrade caller of rva_trade_offer_eval (0x00D833E0, 97.4% of calls!)
    // Matches exact byte prefix: 40 53 48 83 EC 20 48 83 B9 F8 02 00 00 00 48 8B D9 ... and calls rva_trade_offer_eval.
    if (out.rva_trade_offer_eval && pe.Text().ptr && pe.Text().SpanSize() > 0xA6u) {
        static constexpr uint8_t kPat[] = {
            0x40, 0x53, 0x48, 0x83, 0xEC, 0x20,
            0x48, 0x83, 0xB9, 0xF8, 0x02, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0xD9
        };
        const uint8_t* const text_ptr = pe.Text().ptr;
        const uint32_t text_va = pe.Text().va;
        const uint32_t text_sz = pe.Text().SpanSize();
        for (uint32_t off = 0; off + 0xA6u <= text_sz; ++off) {
            if (text_ptr[off] != 0x40u || text_ptr[off + 1] != 0x53u) continue;
            if (std::memcmp(text_ptr + off, kPat, sizeof(kPat)) != 0) continue;
            const uint32_t cand = text_va + off;
            const uint8_t* p = text_ptr + off;
            bool calls_trade = false;
            for (uint32_t k = 0x50; k + 5 <= 0x90; ++k) {
                if (p[k] == 0xE8) {
                    int32_t rel = 0;
                    std::memcpy(&rel, p + k + 1, 4);
                    if (static_cast<uint32_t>(static_cast<int64_t>(cand + k + 5) + rel) == out.rva_trade_offer_eval) {
                        calls_trade = true;
                        break;
                    }
                }
            }
            if (calls_trade && p[0x83] == 0x48 && p[0x84] == 0x83 && p[0x85] == 0xBB &&
                p[0x8D] == 0x48 && p[0x8E] == 0x83 && p[0x8F] == 0xBB) {
                out.rva_trade_caller_can_trade = cand;
                break;
            }
        }
    }
    // Mega-Pass 1: structural 0-RVA probe for outer ParallelFor trade worker (0x001DDE70)
    // calling rva_trade_caller_can_trade ~36.8M times/38d. Strictly unique (hits == 1).
    if (out.rva_trade_caller_can_trade) {
        const auto callers = FindRootCallers(pe, out.rva_trade_caller_can_trade);
        static constexpr uint8_t kMid[] = { 0x0F, 0x29, 0x74, 0x24, 0x60, 0x48, 0x8B, 0xFA, 0x4C, 0x8B, 0xF9 };
        static constexpr uint8_t kLockAdd[] = { 0xF0, 0x44, 0x01, 0x20 };
        static constexpr uint8_t kLockCas[] = { 0xF0, 0x0F, 0xB1, 0x0B };
        uint32_t found = 0, hits = 0;
        for (uint32_t fn : callers) {
            const uint32_t fsz = FnSize(pe, fn);
            if (fsz < 0x2C0u || fsz > 0x480u) continue;
            const uint8_t* p = pe.RvaToPtr(fn, fsz);
            if (!p) continue;
            if (p[0] != 0x48 || p[1] != 0x89 || p[2] != 0x4C || p[3] != 0x24 || p[4] != 0x08) continue;
            if (std::memcmp(p + 0x18, kMid, sizeof(kMid)) != 0) continue;
            bool has_add = false, has_cas = false;
            for (uint32_t k = 0x200u; k + 4u <= fsz && k <= 0x320u; ++k) {
                if (!has_add && std::memcmp(p + k, kLockAdd, 4) == 0) has_add = true;
                if (!has_cas && std::memcmp(p + k, kLockCas, 4) == 0) has_cas = true;
            }
            if (has_add && has_cas) {
                found = fn;
                ++hits;
            }
        }
        if (hits == 1u) out.rva_trade_outer_worker = found;
    }

    // 3. Daily / monthly country batch updates
    out.rva_daily_tick = ResolveUniqueStringFn(pe, "Daily tick on ", false);
    if (!out.rva_daily_tick) {
        out.rva_daily_tick = ResolveUniqueStringFn(pe, "gamestate.daily", true);
    }
    // Structural scan inside monthly_tick for unique loop call `4A/48 8B 0C .. E8 rel32` -> CCountry::MonthlyUpdate
    if (out.rva_monthly_tick) {
        uint32_t mb = 0, me = 0;
        if (pe.LookupFunction(out.rva_monthly_tick, mb, me) && me > mb + 0x20u) {
            const uint32_t mlen = std::min<uint32_t>(me - mb, 0x200u);
            const uint8_t* mp = pe.RvaToPtr(mb, mlen);
            if (mp) {
                uint32_t found = 0, hits = 0;
                for (uint32_t i = 0; i + 10 <= mlen; ++i) {
                    if ((mp[i] == 0x4A || mp[i] == 0x48) && mp[i + 1] == 0x8B && mp[i + 2] == 0x0C &&
                        mp[i + 4] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, mp + i + 5, 4);
                        const int64_t dst = static_cast<int64_t>(mb + i + 9) + rel;
                        if (dst > 0 && pe.IsTextRva(static_cast<uint32_t>(dst), 0x400u)) {
                            const uint32_t d = static_cast<uint32_t>(dst);
                            uint32_t db = 0, de = 0;
                            if (pe.LookupFunction(d, db, de) && db == d && (de - db) >= 0x400u) {
                                found = d;
                                ++hits;
                            }
                        }
                    }
                }
                if (hits == 1u) out.rva_country_monthly_upd = found;
            }
        }
    }
    if (!out.rva_country_monthly_upd) {
        out.rva_country_monthly_upd = ResolveUniqueStringFn(pe, "countryMonthlyUpdate", false);
    }
    if (!out.rva_country_monthly_upd) {
        out.rva_country_monthly_upd = ResolveUniqueStringFn(pe, "CCountry::MonthlyUpdate", false);
    }

    // 4. VFS & Save I/O exports / anchors
    out.exp_physfs_open_read  = pe.ResolveExportRva("PHYSFS_openRead");
    out.exp_physfs_open_write = pe.ResolveExportRva("PHYSFS_openWrite");
    out.exp_physfs_read_bytes = pe.ResolveExportRva("PHYSFS_readBytes");
    if (!out.exp_physfs_read_bytes) {
        out.exp_physfs_read_bytes = pe.ResolveExportRva("PHYSFS_read");
    }
    out.exp_physfs_write_bytes = pe.ResolveExportRva("PHYSFS_writeBytes");
    if (!out.exp_physfs_write_bytes) {
        out.exp_physfs_write_bytes = pe.ResolveExportRva("PHYSFS_write");
    }
    if (out.exp_physfs_open_write) {
        out.rva_save_game_write = FindUniqueCallXrefCallerFn(pe, out.exp_physfs_open_write);
    }
    if (!out.rva_save_game_write) {
        out.rva_save_game_write = ResolveUniqueStringFn(pe, "Saving unknown chunk:", true);
    }
    if (!out.rva_save_game_write) {
        out.rva_save_game_write = ResolveUniqueStringFn(pe, "Saving game to ", false);
    }
    if (!out.rva_save_game_write) {
        out.rva_save_game_write = ResolveUniqueStringFn(pe, "gamestate.save", true);
    }

    // 5. Peace conference & heavy AI strategy (optional)
    if (const uint32_t pc_vt = ResolveRttiVtableRva(pe, ".?AVCPeaceConference@@")) {
        uint32_t slot = 0;
        if (ReadVtableSlotRva(pe, pc_vt, 4, slot) && FnSize(pe, slot) >= 0x400u) {
            out.rva_peace_conf_ai = slot;
        }
    }
    if (!out.rva_peace_conf_ai) {
        out.rva_peace_conf_ai = ResolveUniqueStringFn(pe, "Unhandled peace action type in CPeaceConference::CalcPossibleActionForState", true);
    }
    if (!out.rva_peace_conf_ai) {
        out.rva_peace_conf_ai = ResolveUniqueStringFn(pe, "peace_conference.ai", true);
    }
    if (const uint32_t as_vt = ResolveRttiVtableRva(pe, ".?AVCAIStrategyStore@@")) {
        uint32_t slot = 0;
        if (ReadVtableSlotRva(pe, as_vt, 1, slot) && FnSize(pe, slot) >= 0x80u) {
            out.rva_ai_strategy_update = slot;
        }
    }
    if (!out.rva_ai_strategy_update) {
        out.rva_ai_strategy_update = ResolveUniqueStringFn(pe, "ai_strategy_", true);
    }
    if (!out.rva_ai_strategy_update) {
        out.rva_ai_strategy_update = ResolveUniqueStringFn(pe, "ai_strategy.update", true);
    }

    // 6. Mega-Pass 2: AI/Hourly & Supply live targets (strictly structural, unique 1/1)
    if (pe.Text().ptr && pe.Text().SpanSize() > 0x60u) {
        static constexpr uint8_t kModListPat[] = {
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x68, 0x18,
            0x48, 0x89, 0x70, 0x20, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
            0x41, 0x57, 0x48, 0x81, 0xEC, 0x30, 0x01, 0x00, 0x00
        };
        static constexpr uint8_t kModListBody[] = { 0x8B, 0x45, 0x34, 0x39, 0x45, 0x40 };
        const uint8_t* tp = pe.Text().ptr;
        const uint32_t ts = pe.Text().SpanSize();
        const uint32_t tv = pe.Text().va;
        uint32_t found = 0, hits = 0;
        for (uint32_t off = 0; off + 0x58u <= ts; ++off) {
            if (tp[off] != 0x48u || tp[off + 1] != 0x8Bu) continue;
            if (std::memcmp(tp + off, kModListPat, sizeof(kModListPat)) != 0) continue;
            if (std::memcmp(tp + off + 0x52u, kModListBody, sizeof(kModListBody)) != 0) continue;
            found = tv + off;
            ++hits;
        }
        if (hits == 1u) out.rva_mod_list_update = found;
    }

    if (out.rva_country_ai_update) {
        const uint8_t* p0 = pe.RvaToPtr(out.rva_country_ai_update + 0x50u, 5u);
        if (p0 && p0[0] == 0xE8u) {
            int32_t r1 = 0;
            std::memcpy(&r1, p0 + 1, 4);
            const int64_t h1 = static_cast<int64_t>(out.rva_country_ai_update + 0x55u) + r1;
            if (h1 > 0 && pe.IsTextRva(static_cast<uint32_t>(h1), 0x40u)) {
                const uint8_t* p1 = pe.RvaToPtr(static_cast<uint32_t>(h1) + 0x32u, 5u);
                if (p1 && p1[0] == 0xE8u) {
                    int32_t r2 = 0;
                    std::memcpy(&r2, p1 + 1, 4);
                    const int64_t h2 = h1 + 0x37 + r2;
                    static constexpr uint8_t kForEachPat[] = {
                        0x48, 0x89, 0x5C, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10,
                        0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x56, 0x57,
                        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                        0x48, 0x83, 0xEC, 0x60
                    };
                    if (h2 > 0 && pe.IsTextRva(static_cast<uint32_t>(h2), 0x190u)) {
                        const uint8_t* p2 = pe.RvaToPtr(static_cast<uint32_t>(h2), sizeof(kForEachPat));
                        if (p2 && std::memcmp(p2, kForEachPat, sizeof(kForEachPat)) == 0) {
                            out.rva_ai_foreach_task = static_cast<uint32_t>(h2);
                        }
                    }
                }
            }
        }
    }

    if (pe.Text().ptr && pe.Text().SpanSize() > 0x40u) {
        static constexpr uint8_t kSupPat[] = {
            0x48, 0x8B, 0xC4, 0x88, 0x50, 0x10, 0x48, 0x89, 0x48, 0x08,
            0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
            0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24, 0x98, 0x48, 0x81, 0xEC,
            0x68, 0x01, 0x00, 0x00
        };
        static constexpr uint8_t kSupChk[] = { 0x80, 0xB9, 0x80, 0x01, 0x00, 0x00, 0x00 };
        const uint32_t hit = FindUniquePattern(pe, kSupPat, nullptr, sizeof(kSupPat));
        if (hit) {
            const uint8_t* cp = pe.RvaToPtr(hit + 0x2Du, sizeof(kSupChk));
            if (cp && std::memcmp(cp, kSupChk, sizeof(kSupChk)) == 0) {
                out.rva_supply_system_update = hit;
            }
        }
    }

    // 7. Decisive 6-Strike Pass optional probes (strictly structural, fail-closed = 0)
    // 7a. WorkerWait resolved directly from core probe rva_worker_entry
    if (out.rva_worker_entry) {
        const uint8_t* wp = pe.RvaToPtr(out.rva_worker_entry, 0x180u);
        if (wp) {
            static constexpr uint8_t kCallPat[] = { 0x48, 0x03, 0x0C, 0x16, 0xE8 };
            static constexpr uint8_t kWwProlog[] = {
                0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0xE8
            };
            static constexpr uint8_t kWwCmp2[] = { 0x80, 0xBB, 0x98, 0x00, 0x00, 0x00, 0x02 };
            static constexpr uint8_t kWwMov1[] = { 0xC6, 0x83, 0x98, 0x00, 0x00, 0x00, 0x01 };
            uint32_t found = 0, hits = 0;
            for (uint32_t i = 0; i + sizeof(kCallPat) + 4u <= 0x180u; ++i) {
                if (std::memcmp(wp + i, kCallPat, sizeof(kCallPat)) != 0) continue;
                int32_t rel = 0;
                std::memcpy(&rel, wp + i + 5u, 4);
                const int64_t tgt = static_cast<int64_t>(out.rva_worker_entry + i + 9u) + rel;
                if (tgt <= 0 || !pe.IsTextRva(static_cast<uint32_t>(tgt), 0x40u)) continue;
                const uint32_t trva = static_cast<uint32_t>(tgt);
                const uint8_t* tp = pe.RvaToPtr(trva, 0x40u);
                if (!tp || std::memcmp(tp, kWwProlog, sizeof(kWwProlog)) != 0) continue;
                bool has_cmp2 = false, has_mov1 = false;
                for (uint32_t k = 0; k + sizeof(kWwCmp2) <= 0x40u; ++k) {
                    if (!has_cmp2 && std::memcmp(tp + k, kWwCmp2, sizeof(kWwCmp2)) == 0) has_cmp2 = true;
                    if (!has_mov1 && std::memcmp(tp + k, kWwMov1, sizeof(kWwMov1)) == 0) has_mov1 = true;
                }
                if (has_cmp2 && has_mov1) {
                    found = trva;
                    ++hits;
                }
            }
            if (hits == 1u) out.rva_worker_wait = found;
        }
    }

    // 7b. CEquipmentPool::GetTotalByMask (0x01099940)
    {
        static constexpr uint8_t kMaskPat[] = {
            0x48, 0x83, 0xEC, 0x08, 0x45, 0x33, 0xC9, 0x4C, 0x8B, 0xD9, 0x4C,
            0x89, 0x0A, 0x4C, 0x63, 0x51, 0x2C, 0x4D, 0x85, 0xD2, 0x7E
        };
        static constexpr uint8_t kMaskChk[] = { 0x4C, 0x85, 0x80, 0x10, 0x04, 0x00, 0x00 };
        const uint32_t hit = FindUniquePattern(pe, kMaskPat, nullptr, sizeof(kMaskPat));
        if (hit) {
            const uint8_t* cp = pe.RvaToPtr(hit + 0x48u, sizeof(kMaskChk));
            if (cp && std::memcmp(cp, kMaskChk, sizeof(kMaskChk)) == 0) {
                out.rva_equip_pool_get_by_mask = hit;
            }
        }
    }

    // 7c. CEquipmentPool::GetTotalByType (0x010999D0) + CEquipmentVariant::GetType (0x00C33C00)
    {
        static constexpr uint8_t kTypePat[] = {
            0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x20,
            0x33, 0xFF, 0x41, 0x8B, 0xD8, 0x48, 0x89, 0x3A, 0x48, 0x8B, 0xF2
        };
        const uint32_t hit = FindUniquePattern(pe, kTypePat, nullptr, sizeof(kTypePat));
        if (hit) {
            const uint8_t* tp = pe.RvaToPtr(hit, 0x60u);
            if (tp) {
                static constexpr uint8_t kCallVarPat[] = { 0x48, 0x8B, 0x0C, 0x07, 0xE8 };
                uint32_t var_fn = 0;
                for (uint32_t k = 0x38u; k + sizeof(kCallVarPat) + 4u <= 0x60u; ++k) {
                    if (std::memcmp(tp + k, kCallVarPat, sizeof(kCallVarPat)) == 0) {
                        int32_t rel = 0;
                        std::memcpy(&rel, tp + k + 5u, 4);
                        const int64_t tgt = static_cast<int64_t>(hit + k + 9u) + rel;
                        if (tgt > 0 && pe.IsTextRva(static_cast<uint32_t>(tgt), 0x20u)) {
                            var_fn = static_cast<uint32_t>(tgt);
                        }
                        break;
                    }
                }
                if (var_fn) {
                    out.rva_equip_pool_get_by_type = hit;
                    out.rva_equip_variant_get_type = var_fn;
                }
            }
        }
    }

    // 7d. CEquipmentPool::GetMatchingVariants (0x0109B700)
    {
        static constexpr uint8_t kMatchPat[] = {
            0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x40, 0x48,
            0x8B, 0x82, 0x40, 0x05, 0x00, 0x00, 0x45, 0x33, 0xE4, 0x4D, 0x8B, 0xF0
        };
        static constexpr uint8_t kMatchChk[] = { 0x44, 0x8B, 0x90, 0x80, 0x04, 0x00, 0x00 };
        const uint32_t hit = FindUniquePattern(pe, kMatchPat, nullptr, sizeof(kMatchPat));
        if (hit) {
            const uint8_t* cp = pe.RvaToPtr(hit + 0x1Du, sizeof(kMatchChk));
            if (cp && std::memcmp(cp, kMatchChk, sizeof(kMatchChk)) == 0) {
                out.rva_equip_pool_get_matching = hit;
            }
        }
    }

    // 8. Clean-room 2D UI tree culling probes (strictly unique + structural, fail-closed = 0)
    {
        static constexpr uint8_t kR2dCallerPat[] = {
            0x48, 0x83, 0xEC, 0x48, 0x48, 0x8B, 0x41, 0x40,
            0x48, 0x8D, 0x91, 0x28, 0x01, 0x00, 0x00,
            0xF3, 0x0F, 0x10, 0x05
        };
        const uint32_t caller = FindUniquePattern(pe, kR2dCallerPat, nullptr, sizeof(kR2dCallerPat));
        if (caller) {
            const uint8_t* cb = pe.RvaToPtr(caller, 0x60u);
            if (cb && cb[0x55u] == 0xE8u) {
                int32_t rel = 0;
                std::memcpy(&rel, cb + 0x56u, 4);
                const int64_t r2d_i = static_cast<int64_t>(caller + 0x5Au) + rel;
                if (r2d_i > 0 && pe.IsTextRva(static_cast<uint32_t>(r2d_i), 0x440u)) {
                    const uint32_t r2d = static_cast<uint32_t>(r2d_i);
                    const uint8_t* rb = pe.RvaToPtr(r2d, 0x440u);
                    uint32_t cfg_ptr = 0u, eval_node = 0u, push_entry = 0u;
                    if (rb) {
                        // Scan +0x38..+0x68 for `mov rax, [rip+disp32]` followed by `movzx r12d, [rax+0x11]`
                        bool has_cfg_flag = false;
                        for (uint32_t k = 0x50u; k + 4u <= 0x68u; ++k) {
                            if (rb[k] == 0x44u && rb[k + 1u] == 0x0Fu && rb[k + 2u] == 0xB6u &&
                                rb[k + 3u] == 0x60u && rb[k + 4u] == 0x11u) {
                                has_cfg_flag = true;
                                break;
                            }
                        }
                        if (has_cfg_flag) {
                            for (uint32_t k = 0x38u; k + 7u <= 0x58u; ++k) {
                                if (rb[k] == 0x48u && rb[k + 1u] == 0x8Bu && rb[k + 2u] == 0x05u) {
                                    int32_t disp = 0;
                                    std::memcpy(&disp, rb + k + 3u, 4);
                                    const int64_t dst = static_cast<int64_t>(r2d + k + 7u) + disp;
                                    if (dst > 0 && pe.IsDataRva(static_cast<uint32_t>(dst), 8u)) {
                                        cfg_ptr = static_cast<uint32_t>(dst);
                                        break;
                                    }
                                }
                            }
                        }
                        // Scan +0xD0..+0xF0 for `E8` -> fn_eval_node and verify its 3 exact early-out checks
                        static constexpr uint8_t kChk138[] = { 0x80, 0xB9, 0x38, 0x01, 0x00, 0x00, 0x00 };
                        static constexpr uint8_t kChkDc[]  = { 0x83, 0xB9, 0xDC, 0x00, 0x00, 0x00, 0x00 };
                        static constexpr uint8_t kMov154[] = { 0x0F, 0xB6, 0x81, 0x54, 0x01, 0x00, 0x00 };
                        for (uint32_t k = 0xD0u; k + 5u <= 0xF0u; ++k) {
                            if (rb[k] != 0xE8u) continue;
                            int32_t erel = 0;
                            std::memcpy(&erel, rb + k + 1u, 4);
                            const int64_t ev_i = static_cast<int64_t>(r2d + k + 5u) + erel;
                            if (ev_i <= 0 || !pe.IsTextRva(static_cast<uint32_t>(ev_i), 0x50u)) continue;
                            const uint8_t* eb = pe.RvaToPtr(static_cast<uint32_t>(ev_i), 0x50u);
                            if (!eb) continue;
                            bool h138 = false, hdc = false, h154 = false;
                            for (uint32_t j = 0; j + 7u <= 0x48u; ++j) {
                                if (!h138 && std::memcmp(eb + j, kChk138, 7) == 0) h138 = true;
                                if (!hdc  && std::memcmp(eb + j, kChkDc,  7) == 0) hdc  = true;
                                if (!h154 && std::memcmp(eb + j, kMov154, 7) == 0) h154 = true;
                            }
                            if (h138 && hdc && h154) {
                                eval_node = static_cast<uint32_t>(ev_i);
                                break;
                            }
                        }
                        // Scan +0x410..+0x430 for `E8` -> walk_2d, then walk_2d+0x15..+0x35 for push_entry
                        for (uint32_t k = 0x410u; k + 5u <= 0x430u; ++k) {
                            if (rb[k] != 0xE8u) continue;
                            int32_t wrel = 0;
                            std::memcpy(&wrel, rb + k + 1u, 4);
                            const int64_t wk_i = static_cast<int64_t>(r2d + k + 5u) + wrel;
                            if (wk_i <= 0 || !pe.IsTextRva(static_cast<uint32_t>(wk_i), 0x40u)) continue;
                            const uint8_t* wb = pe.RvaToPtr(static_cast<uint32_t>(wk_i), 0x40u);
                            if (!wb) continue;
                            if (wb[0x27u] == 0xE8u) {
                                int32_t prel = 0;
                                std::memcpy(&prel, wb + 0x28u, 4);
                                const int64_t pe_i = wk_i + 0x2C + prel;
                                if (pe_i > 0 && pe.IsTextRva(static_cast<uint32_t>(pe_i), 0x20u)) {
                                    push_entry = static_cast<uint32_t>(pe_i);
                                    break;
                                }
                            }
                        }
                        if (cfg_ptr && eval_node && push_entry) {
                            out.rva_render_2d_tree = r2d;
                            out.rva_gui_cfg_ptr    = cfg_ptr;
                            out.rva_gui_eval_node  = eval_node;
                            out.rva_gui_push_entry = push_entry;
                        }
                    }
                }
            }
        }
    }
}

} // namespace

bool ResolveHoi4Signatures(const PeView& pe, const std::wstring& cache_path, Hoi4Signatures& out) {
    out = Hoi4Signatures{};
    if (!pe.IsValid()) return false;

    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    const uint64_t schema_hash = ComputeHoi4SigSchemaHash();
    if (!cache_path.empty() &&
        LoadSigCache(cache_path, pe.Identity(), schema_hash, &out, sizeof(Hoi4Signatures))) {
        QueryPerformanceCounter(&t1);
        out.from_cache = 1;
        out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
        return true;
    }

    out.pe_timestamp = pe.Identity().timestamp;
    out.pe_size_of_image = pe.Identity().size_of_image;

    // 1. IAT slots
    out.iat_heap_alloc       = pe.ResolveIatSlotRva("kernel32.dll", "HeapAlloc");
    out.iat_heap_free        = pe.ResolveIatSlotRva("kernel32.dll", "HeapFree");
    out.iat_heap_realloc     = pe.ResolveIatSlotRva("kernel32.dll", "HeapReAlloc");
    out.iat_heap_size        = pe.ResolveIatSlotRva("kernel32.dll", "HeapSize");
    out.iat_switch_to_thread = pe.ResolveIatSlotRva("kernel32.dll", "SwitchToThread");
    out.rva_crt_heap_ptr     = ResolveCrtHeapPtrLocal(pe, out.iat_heap_alloc);

    // 2. PE exports (supports exact C and unique MSVC C++-mangled exports)
    out.exp_physfs_set_buffer  = pe.ResolveExportRva("PHYSFS_setBuffer");
    out.exp_physfs_file_length = pe.ResolveExportRva("PHYSFS_fileLength");

    // 3. Unique string anchors & threadpool resolvers
    out.rva_hourly_tick        = ResolveUniqueStringFn(pe, "Hourly tick on ", false);
    out.rva_monthly_tick       = ResolveUniqueStringFn(pe, "gamestate.monthly", true);
    out.rva_task_wait          = ResolveTaskWaitLocal(pe, out.iat_switch_to_thread, out.off_task_impl, out.off_task_state);
    out.rva_task_add_worker    = ResolveUniqueStringFn(pe, "Cannot create more than max number of task threads", false);
    out.rva_worker_entry       = ResolveWorkerEntryLocal(pe, out.rva_task_add_worker, out.off_worker_priority);
    out.rva_task_init_base     = ResolveUniqueStringFn(pe, "_Priority_AboveNormal", false);
    out.rva_task_init          = out.rva_task_init_base ? FindUniqueCallXrefCallerFn(pe, out.rva_task_init_base) : 0;
    out.rva_script_val_eval    = ResolveUniqueStringFn(pe, " was not found in country scope ", false);
    out.rva_parfor_ctry_hourly = ResolveUniqueStringFn(pe, "countryHourlyUpdateOnlyChangeSafePrivateAndCache", false);
    out.rva_swapchain_present  = ResolveSwapChainPresentLocal(pe, out.off_present_vsync);

    // 4. RTTI vtables
    out.rva_ingame_idler_vtbl = ResolveRttiVtableRva(pe, ".?AVCInGameIdler@@");
    if (out.rva_ingame_idler_vtbl) {
        ReadVtableSlotRva(pe, out.rva_ingame_idler_vtbl, 4, out.rva_ingame_idler_upd);
        ReadVtableSlotRva(pe, out.rva_ingame_idler_vtbl, 29, out.rva_ingame_idler_rndr);
    }
    const uint32_t fe_vt = ResolveRttiVtableRva(pe, ".?AVCFrontEndIdler@@");
    if (fe_vt) {
        ReadVtableSlotRva(pe, fe_vt, 29, out.rva_frontend_idler_rndr);
    }
    const uint32_t sgui_vt = ResolveRttiVtableRva(pe, ".?AVCScriptedWindowManager@@");
    const uint32_t sgui_str = ResolveUniqueStringFn(pe, "scripted_gui.window", false);
    uint32_t sgui_v7 = 0;
    if (sgui_vt) ReadVtableSlotRva(pe, sgui_vt, 7, sgui_v7);
    if (sgui_str && (!sgui_v7 || sgui_str == sgui_v7)) {
        out.rva_scripted_win_mgr_upd = sgui_str;
    }

    out.rva_and_trig_vtbl = ResolveRttiVtableRva(pe, ".?AVCAndTrigger@@");
    out.rva_nor_trig_vtbl = ResolveRttiVtableRva(pe, ".?AVCNotTrigger@@");
    if (!out.rva_nor_trig_vtbl) {
        out.rva_nor_trig_vtbl = ResolveRttiVtableRva(pe, ".?AVCNorTrigger@@");
    }
    out.rva_or_trig_vtbl  = ResolveRttiVtableRva(pe, ".?AVCOrTrigger@@");
    if (out.rva_and_trig_vtbl) ReadVtableSlotRva(pe, out.rva_and_trig_vtbl, 22, out.rva_and_trig_eval);
    if (out.rva_nor_trig_vtbl) ReadVtableSlotRva(pe, out.rva_nor_trig_vtbl, 22, out.rva_nor_trig_eval);
    if (out.rva_or_trig_vtbl)  ReadVtableSlotRva(pe, out.rva_or_trig_vtbl, 22, out.rva_or_trig_eval);

    // 5. Verified code patterns
    out.rva_weather_hourly_math = ResolveWeatherMathLocal(pe, out);
    out.rva_modifier_get_value  = ResolveModifierGetValueLocal(pe, out.rva_mod_def_db_ptr, out.rva_dlc_mask_fn_ptr);
    out.rva_loc_find_by_hash    = ResolveLocFindByHashLocal(pe);
    out.rva_zlib_adler32        = ResolveZlibAdler32Local(pe);
    out.rva_parfor_ai_update    = ResolveParForAiLoopLocal(pe);

    // 6. Extended 1.20.2.0.25c1 verified targets
    ResolveGraphicalMapAndAnimLocal(pe, out);
    out.rva_varmap_find = ResolveVarMapFindLocal(pe, out.rva_script_val_eval);
    ResolveFullZlibLocal(pe, out);
    ResolveMinorAiHibernationLocal(pe, out);

    // 7. Optional modernization 0-RVA probes (strictly fail-closed)
    ResolveOptionalModernizationProbesLocal(pe, out);

    CountProbes(out);
    out.from_cache = 0;

    QueryPerformanceCounter(&t1);
    out.solve_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);

    if (!cache_path.empty() && out.resolved_count > 0) {
        SaveSigCache(cache_path, pe.Identity(), schema_hash, &out, sizeof(Hoi4Signatures));
    }
    return out.resolved_count > 0;
}

} // namespace turbo::sig
