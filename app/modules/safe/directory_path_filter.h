// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace turbo::modules::directory_path_filter {

// Preserve the established lowercase-substring rules exactly. One immutable
// compile-time automaton replaces 31 scans per path, with no heap or I/O.
inline constexpr std::array<std::wstring_view, 31> patterns{
    L"save games", L"logs", L"crashes", L"shadercache", L"cache",
    L"dumps", L"screenshots", L"pdx_settings", L"settings",
    L"dlc_load", L"mods_registry", L"launcher-v2", L"continue_game",
    L"userdir", L"dlc_signature", L"pops_filestorage", L"telemetry",
    L"game_data", L"session_persistence", L"career_profile",
    L"exceptions", L"history_dump", L"account", L"playsets_backup",
    L"playlists", L"keybind_profiles", L"imgui", L".hoi4", L".tmp",
    L"_temp", L"temp\\"
};
inline constexpr std::size_t letters = 33;
constexpr unsigned symbol(wchar_t c) noexcept {
    if (c >= L'a' && c <= L'z') return static_cast<unsigned>(c - L'a');
    switch (c) {
        case L' ': return 26; case L'.': return 27; case L'\\': return 28;
        case L'_': return 29; case L'-': return 30; case L'2': return 31;
        case L'4': return 32; default: return letters;
    }
}
inline constexpr std::size_t max_states = [] {
    std::size_t n = 1u;
    for (auto s : patterns) n += s.size();
    return n;
}();
static_assert(max_states < 65535u);
struct Matcher {
    std::array<std::array<std::uint16_t, letters>, max_states> next{};
    std::array<bool, max_states> accept{};
};
consteval Matcher make_matcher() {
    Matcher m{};
    std::array<std::uint16_t, max_states> fail{}, queue{};
    std::uint16_t count = 1u;
    for (auto p : patterns) {
        std::uint16_t node = 0u;
        for (auto c : p) {
            const unsigned col = symbol(c);
            if (m.next[node][col] == 0u) m.next[node][col] = count++;
            node = m.next[node][col];
        }
        m.accept[node] = true;
    }
    std::size_t begin = 0u, end = 0u;
    for (auto v : m.next[0]) if (v != 0u) queue[end++] = v;
    while (begin != end) {
        const auto node = queue[begin++];
        for (unsigned col = 0; col < letters; ++col) {
            auto& target = m.next[node][col];
            const auto back = m.next[fail[node]][col];
            if (target == 0u) { target = back; continue; }
            fail[target] = back;
            m.accept[target] = m.accept[target] || m.accept[back];
            queue[end++] = target;
        }
    }
    return m;
}
inline constexpr auto matcher = make_matcher();
static_assert(sizeof(matcher) < 24u * 1024u);

constexpr bool is_dynamic(std::wstring_view path) noexcept {
    std::uint16_t node = 0;
    for (auto c : path) {
        const unsigned col = symbol(c);
        node = col < letters ? matcher.next[node][col] : 0u;
        if (matcher.accept[node]) return true;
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
    if (stem.size() != 4u || (stem.substr(0,3) != L"com" && stem.substr(0,3) != L"lpt")) return false;
    const auto d = stem[3];
    return (d >= L'0' && d <= L'9') || d == L'\u00b9' || d == L'\u00b2' || d == L'\u00b3';
}
static_assert(is_dynamic(L"gfx\\save games\\slot.hoi4"));
static_assert(!is_dynamic(L"gfx\\interface\\icons.dds"));
static_assert(ambiguous_component(L"nul.txt") && !ambiguous_component(L"null.txt"));
} // namespace turbo::modules::directory_path_filter
