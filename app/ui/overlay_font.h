// SPDX-License-Identifier: MIT
#pragma once
struct ImFont;
struct ImFontAtlas;
namespace turbo::ui {
enum class OverlayFontFace { None, Segoe, Arial, Tahoma, Emergency };
struct OverlayFontResult { ImFont* font{}; OverlayFontFace face{OverlayFontFace::None}; };
// Call once on a new, empty atlas before frame/render initialization.
OverlayFontResult BuildOverlayFont(ImFontAtlas& atlas, bool emergency_only=false);
const char* OverlayFontName(OverlayFontFace face) noexcept;
bool TestOverlayFontAtlas(bool force_emergency);
}
