// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace turbo::modules::directory_path_filter {

// Match Paradox/HOI4 runtime folders & files strictly at the top level of
// the scanned root (plus volatile temp/save suffixes anywhere), so ordinary
// mod files like common\decisions\cache_decisions.txt or
// gfx\interface\settings_button.dds are never falsely excluded.
inline constexpr std::array<std::wstring_view, 27> kTopLevelSegments{
    L"save games", L"logs", L"crashes", L"shadercache", L"cache",
    L"dumps", L"screenshots", L"pdx_settings", L"settings",
    L"dlc_load", L"mods_registry", L"launcher-v2", L"continue_game",
    L"userdir", L"dlc_signature", L"pops_filestorage", L"telemetry",
    L"game_data", L"session_persistence", L"career_profile",
    L"exceptions", L"history_dump", L"account", L"playsets_backup",
    L"playlists", L"keybind_profiles", L"imgui"
};

inline constexpr std::array<std::wstring_view, 8> kTopLevelPrefixes{
    L"pdx_settings.", L"settings.", L"dlc_load.", L"mods_registry.",
    L"launcher-v2.", L"continue_game.", L"userdir.", L"dlc_signature"
};

inline constexpr std::array<std::wstring_view, 4> kVolatileSuffixes{
    L".hoi4", L".tmp", L".temp", L"_temp"
};

constexpr bool starts_with(std::wstring_view s, std::wstring_view p) noexcept {
    return s.size() >= p.size() && s.substr(0u, p.size()) == p;
}

constexpr bool ends_with(std::wstring_view s, std::wstring_view p) noexcept {
    return s.size() >= p.size() && s.substr(s.size() - p.size(), p.size()) == p;
}

constexpr bool is_dynamic(std::wstring_view path) noexcept {
    if (path.empty()) return false;
    const std::size_t sep = path.find(L'\\');
    const std::wstring_view first = (sep == std::wstring_view::npos) ? path : path.substr(0u, sep);
    for (const auto seg : kTopLevelSegments) {
        if (first == seg) return true;
    }
    if (first == L"temp" && sep != std::wstring_view::npos) return true;
    for (const auto pref : kTopLevelPrefixes) {
        if (starts_with(first, pref)) return true;
    }
    for (const auto suf : kVolatileSuffixes) {
        if (ends_with(path, suf)) return true;
    }
    return false;
}

constexpr bool ambiguous_component(std::wstring_view seg) noexcept {
    if (seg.empty() || seg.back() == L'.' || seg.back() == L' ') return true;
    std::size_t stem_end = seg.size();
    for (std::size_t i = 0; i < seg.size(); ++i) {
        const wchar_t c = seg[i];
        if (c == L'.' && i < stem_end) stem_end = i;
        if (c < L' ' || c == L'~' || c == L':' || c == L'?' || c == L'*' ||
            c == L'|' || c == L'<' || c == L'>' || c == L'"') return true;
    }
    while (stem_end > 0u && seg[stem_end - 1u] == L' ') --stem_end;
    const auto stem = seg.substr(0u, stem_end);
    if (stem == L"con" || stem == L"prn" || stem == L"aux" || stem == L"nul" ||
        stem == L"conin$" || stem == L"conout$") return true;
    if (stem.size() != 4u || (stem.substr(0, 3) != L"com" && stem.substr(0, 3) != L"lpt")) return false;
    const auto d = stem[3];
    return (d >= L'0' && d <= L'9') || d == L'\u00b9' || d == L'\u00b2' || d == L'\u00b3';
}

static_assert(is_dynamic(L"save games\\slot.hoi4"));
static_assert(is_dynamic(L"gfx\\save games\\slot.hoi4"));
static_assert(is_dynamic(L"logs\\error.log"));
static_assert(is_dynamic(L"dlc_load.json"));
static_assert(is_dynamic(L"launcher-v2.sqlite-wal"));
static_assert(is_dynamic(L"pdx_settings.txt"));
static_assert(!is_dynamic(L"gfx\\interface\\icons.dds"));
static_assert(!is_dynamic(L"gfx\\interface\\settings_button.dds"));
static_assert(!is_dynamic(L"common\\decisions\\cache_decisions.txt"));
static_assert(!is_dynamic(L"events\\account_events.txt"));
static_assert(!is_dynamic(L"common\\scripted_effects\\logs_helper.txt"));
static_assert(ambiguous_component(L"nul.txt") && !ambiguous_component(L"null.txt"));

} // namespace turbo::modules::directory_path_filter
