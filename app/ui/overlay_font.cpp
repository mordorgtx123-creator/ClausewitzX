// SPDX-License-Identifier: MIT
#include "overlay_font.h"
#include "../third_party/imgui/imgui.h"
#include "../third_party/imgui/imgui_internal.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

namespace turbo::ui {
namespace {
constexpr unsigned kGlyphs=67; // 64 letters, uppercase/lowercase Yo, em dash
constexpr ImWchar codepoint(unsigned i) noexcept {
    return static_cast<ImWchar>(i<64 ? 0x410+i : i==64 ? 0x401 : i==65 ? 0x451 : 0x2014);
}
bool covers(ImFont* font) noexcept {
    if (!font) return false;
    for (unsigned i=0;i<kGlyphs;++i)
        if (!font->FindGlyphNoFallback(codepoint(i))) return false;
    return true;
}
const ImWchar* display_ranges(ImFontAtlas& a) {
    // All ranges must outlive the atlas, including its later texture rebuilds.
    static const std::array<ImWchar,13> ranges = [&a] {
        std::array<ImWchar,13> r{}; unsigned n=0;
        const ImWchar* p=a.GetGlyphRangesCyrillic();
        while (*p && n+2<r.size()) {
            if (*p>0x2014 && (n<2 || r[n-2]<0x2014)) { r[n++]=0x2014; r[n++]=0x2014; }
            r[n++]=*p++; r[n++]=*p++;
        }
        return r;
    }();
    return ranges.data();
}
// Original 5x7 pixel outlines used only when no operating-system font can be
// read. A lowercase face is included rather than replacing prose with capitals.
constexpr uint8_t upper[33][7]={
 {14,17,17,31,17,17,17},{31,16,16,30,17,17,30},{30,17,17,30,17,17,30},{31,16,16,16,16,16,16},
 {6,10,10,10,17,31,17},{31,16,16,30,16,16,31},{21,21,14,4,14,21,21},{14,17,1,6,1,17,14},
 {17,17,19,21,25,17,17},{10,4,17,19,21,25,17},{17,18,20,24,20,18,17},{7,9,9,9,17,17,17},
 {17,27,21,21,17,17,17},{17,17,17,31,17,17,17},{14,17,17,17,17,17,14},{31,17,17,17,17,17,17},
 {30,17,17,30,16,16,16},{14,17,16,16,16,17,14},{31,4,4,4,4,4,4},{17,17,17,15,1,17,14},
 {4,14,21,21,21,14,4},{17,17,10,4,10,17,17},{17,17,17,17,17,31,1},{17,17,17,15,1,1,1},
 {21,21,21,21,21,21,31},{21,21,21,21,21,31,1},{24,8,8,14,9,9,14},{17,17,17,29,21,21,29},
 {16,16,16,30,17,17,30},{14,17,1,7,1,17,14},{18,21,21,29,21,21,18},{15,17,17,15,5,9,17},
 {10,0,31,16,30,16,31}};
constexpr uint8_t lower[33][7]={
 {0,0,14,1,15,17,15},{3,12,16,30,17,17,14},{0,0,30,17,30,17,30},{0,0,31,16,16,16,16},
 {0,0,6,10,10,31,17},{0,0,14,17,31,16,14},{0,0,21,14,4,14,21},{0,0,14,1,6,1,14},
 {0,0,17,19,21,25,17},{10,4,17,19,21,25,17},{0,0,17,18,28,18,17},{0,0,7,9,9,9,17},
 {0,0,17,27,21,17,17},{0,0,17,17,31,17,17},{0,0,14,17,17,17,14},{0,0,31,17,17,17,17},
 {0,0,30,17,17,30,16},{0,0,14,17,16,17,14},{0,0,31,4,4,4,4},{0,0,17,17,15,1,14},
 {4,4,14,21,21,14,4},{0,0,17,10,4,10,17},{0,0,17,17,17,31,1},{0,0,17,17,15,1,1},
 {0,0,21,21,21,21,31},{0,0,21,21,21,31,1},{0,0,24,8,14,9,14},{0,0,17,17,29,21,29},
 {0,0,16,16,30,17,30},{0,0,14,17,7,1,14},{0,0,18,21,29,21,18},{0,0,15,17,15,9,17},
 {10,0,14,17,31,16,14}};
const uint8_t* bitmap(unsigned i) noexcept {
    static constexpr uint8_t dash[]{0,0,0,31,0,0,0};
    return i<32 ? upper[i] : i<64 ? lower[i-32] : i==64 ? upper[32] : i==65 ? lower[32] : dash;
}
// ImGui may discard the CPU texture and rebuild it later (for example during
// graphics-resource recovery). Custom rectangles keep their metadata, not
// their pixels. Paint them after EVERY native atlas build, including RGBA rebuilds.
bool build_emergency_pixels(ImFontAtlas* atlas) {
    if (!atlas) return false;
    struct Restore { ImFontAtlas* atlas; const ImFontBuilderIO* original;
        ~Restore() { atlas->FontBuilderIO=original; }
    };
    {
        Restore restore{atlas,atlas->FontBuilderIO};
        atlas->FontBuilderIO=nullptr; // delegate once to the configured stock ImGui builder
        if (!atlas->Build()) return false;
    }
    auto* a8=atlas->TexPixelsAlpha8;
    auto* rgba=atlas->TexPixelsRGBA32;
    const int width=atlas->TexWidth, height=atlas->TexHeight;
    if ((!a8 && !rgba) || width<=0 || height<=0 || atlas->Fonts.empty()) return false;
    std::array<bool,kGlyphs> painted{};
    for (const ImFontAtlasCustomRect& r:atlas->CustomRects) {
        const unsigned c=r.GlyphID;
        const unsigned i=(c>=0x410 && c<=0x44f)?c-0x410:
            c==0x401?64u:c==0x451?65u:c==0x2014?66u:kGlyphs;
        if (i>=kGlyphs || r.Font!=atlas->Fonts[0] || r.Width!=10 || r.Height!=14) continue;
        if (!r.IsPacked() || r.X+10>width || r.Y+14>height) return false;
        const auto* rows=bitmap(i);
        for (int y=0;y<14;++y) for (int x=0;x<10;++x) {
            const unsigned v=(rows[y/2] & (16u>>(x/2))) ? 255u : 0u;
            const size_t j=static_cast<size_t>(r.Y+y)*width+r.X+x;
            if (a8) a8[j]=static_cast<unsigned char>(v);
            if (rgba) rgba[j]=IM_COL32(255,255,255,v);
        }
        painted[i]=true;
    }
    for (bool ok:painted) if (!ok) return false;
    return true;
}
const ImFontBuilderIO kEmergencyBuilder{build_emergency_pixels};
OverlayFontResult emergency(ImFontAtlas& atlas) {
    if (atlas.FontBuilderIO) return {}; // don't replace an unrelated custom builder
    auto* f=atlas.AddFontDefault();
    if (!f) return {};
    for (unsigned i=0;i<kGlyphs;++i)
        if (atlas.AddCustomRectFontGlyph(f,codepoint(i),10,14,11,ImVec2(0,0))<0) return {};
    atlas.FontBuilderIO=&kEmergencyBuilder;
    if (!atlas.Build() || !covers(f)) return {};
    return {f,OverlayFontFace::Emergency};
}
std::filesystem::path windows_fonts() {
    std::wstring path(32768,L'\0');
    const UINT n=GetWindowsDirectoryW(path.data(),static_cast<UINT>(path.size()));
    if (!n || n>=path.size()) return {};
    path.resize(n);
    return std::filesystem::path(path)/L"Fonts";
}
ImFont* file_face(ImFontAtlas& atlas,const std::filesystem::path& filename) {
    // Windows filesystem::path opens a wide path. Transfer only ImGui-owned
    // storage. No ANSI code-page or control-panel locale participates.
    std::ifstream in(filename,std::ios::binary|std::ios::ate);
    if (!in) return nullptr;
    const auto len=static_cast<std::streamoff>(in.tellg());
    if (len<1024 || len>16*1024*1024) return nullptr;
    in.seekg(0);
    void* bytes=ImGui::MemAlloc(static_cast<size_t>(len));
    if (!bytes) return nullptr;
    if (!in.read(static_cast<char*>(bytes),len)) { ImGui::MemFree(bytes); return nullptr; }
    ImFontConfig cfg; cfg.FontDataOwnedByAtlas=true;
    auto* face=atlas.AddFontFromMemoryTTF(bytes,static_cast<int>(len),16.0f,&cfg,display_ranges(atlas));
    if (!face) return nullptr;
    if (!atlas.Build() || !covers(face)) return nullptr;
    return face;
}
bool all_glyphs_rasterized(ImFontAtlas& atlas, ImFont& font, bool emergency_face, bool rgba) {
    unsigned char* pixels=nullptr; int w{},h{},bpp{};
    // Fetch pixels first: this operation can rebuild the atlas and invalidate
    // previously returned glyph pointers after ClearTexData().
    if (rgba) atlas.GetTexDataAsRGBA32(&pixels,&w,&h,&bpp);
    else atlas.GetTexDataAsAlpha8(&pixels,&w,&h,&bpp);
    if (!pixels || w<=0 || h<=0 || bpp!=(rgba?4:1)) return false;
    for (unsigned i=0;i<kGlyphs;++i) {
        const auto* glyph=font.FindGlyphNoFallback(codepoint(i));
        if (!glyph || !glyph->Visible) return false;
        const int x0=static_cast<int>(glyph->U0*w+.5f),x1=static_cast<int>(glyph->U1*w+.5f);
        const int y0=static_cast<int>(glyph->V0*h+.5f),y1=static_cast<int>(glyph->V1*h+.5f);
        if (x0<0 || y0<0 || x1>w || y1>h || x1<=x0 || y1<=y0) return false;
        if (emergency_face && (x1-x0!=10 || y1-y0!=14)) return false;
        bool ink=false;
        for (int y=y0; y<y1; ++y) for (int x=x0; x<x1; ++x) {
            const size_t j=static_cast<size_t>(y)*w+x;
            const unsigned alpha=rgba ? (reinterpret_cast<const ImU32*>(pixels)[j] >> IM_COL32_A_SHIFT) & 255u : pixels[j];
            ink=ink || alpha!=0;
            if (emergency_face) {
                const bool expected=(bitmap(i)[(y-y0)/2] & (16u>>((x-x0)/2)))!=0;
                if (alpha!=(expected?255u:0u)) return false;
            }
        }
        if (!ink) return false;
    }
    return true;
}
}
const char* OverlayFontName(OverlayFontFace f) noexcept {
    switch(f) { case OverlayFontFace::Segoe:return "Segoe UI"; case OverlayFontFace::Arial:return "Arial";
    case OverlayFontFace::Tahoma:return "Tahoma"; case OverlayFontFace::Emergency:return "built-in 5x7 Cyrillic"; default:return "unavailable"; }
}
OverlayFontResult BuildOverlayFont(ImFontAtlas& atlas,bool emergency_only) {
    if (atlas.Locked || !atlas.Fonts.empty()) return {}; // never clear another client's fonts
    if (atlas.FontBuilderIO==&kEmergencyBuilder) atlas.FontBuilderIO=nullptr; // owned empty atlas, reused after Clear()
    if (!emergency_only) {
        const auto root=windows_fonts();
        struct Choice { const wchar_t* name; OverlayFontFace face; };
        static constexpr Choice choices[]={{L"segoeui.ttf",OverlayFontFace::Segoe},{L"arial.ttf",OverlayFontFace::Arial},{L"tahoma.ttf",OverlayFontFace::Tahoma}};
        if (!root.empty()) for (auto c:choices) {
            if (auto* f=file_face(atlas,root/c.name)) return {f,c.face};
            atlas.Clear();
        }
    }
    return emergency(atlas);
}
bool TestOverlayFontAtlas(bool forced) {
    ImFontAtlas latin;
    auto* base=latin.AddFontDefault();
    if (!base || !latin.Build() || base->FindGlyphNoFallback(0x416) ||
        !base->FallbackGlyph || base->FallbackGlyph->Codepoint != static_cast<unsigned>('?')) return false;
    ImFontAtlas atlas;
    const auto selected=BuildOverlayFont(atlas,forced);
    if (!selected.font || (selected.face==OverlayFontFace::Emergency)!=forced) return false;
    if (!all_glyphs_rasterized(atlas,*selected.font,forced,false)) return false;
    atlas.ClearTexData();
    if (!all_glyphs_rasterized(atlas,*selected.font,forced,true)) return false;
    // UTF-8 bytes independent of the host code page, including both Yo forms.
    constexpr auto* label=u8"Русский: Ёж, ёж";
    const char* text=reinterpret_cast<const char*>(label);
    unsigned chars=0;
    while (*text) { unsigned cp=0; const int n=ImTextCharFromUtf8(&cp,text,nullptr);
        if(n<=0 || cp==0xfffd || cp=='?' || !selected.font->FindGlyphNoFallback(static_cast<ImWchar>(cp))) return false;
        text+=n; ++chars;
    }
    return chars==15;
}
}
