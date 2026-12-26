#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include "dx11_hook.h"
#include "dx11_extra_state.h"
#include "ui_overlay.h"
#include "overlay_font.h"
#include "overlay_pointer.h"
#include "tuning_panel.h"
#include "../core/perf_counters.h"
#include "../core/logger.h"
#include "../core/xray_diag.h"
#include "../modules/hook_manager.h"
#include "../modules/modules_registry.h"
#include "../modules/render/mod_dx11_state_cache.h"
#include "../third_party/imgui/imgui.h"
#include "../third_party/imgui/backends/imgui_impl_win32.h"
#include "../third_party/imgui/backends/imgui_impl_dx11.h"
#include <atomic>
#include <mutex>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace turbo::ui {

namespace {

using FnPresent = HRESULT(STDMETHODCALLTYPE*)(IDXGISwapChain*, UINT, UINT);
using FnResizeBuffers = HRESULT(STDMETHODCALLTYPE*)(IDXGISwapChain*, UINT, UINT, UINT, DXGI_FORMAT, UINT);

FnPresent g_orig_present = nullptr;
FnResizeBuffers g_orig_resize = nullptr;
void* g_target_present = nullptr;
void* g_target_resize = nullptr;
std::mutex g_dx11_hook_mu;

IDXGISwapChain* g_overlay_chain = nullptr; // identity only, owned by host
ID3D11Device* g_device = nullptr;
ID3D11DeviceContext* g_context = nullptr;
ID3D11RenderTargetView* g_rtv = nullptr;
HWND g_hwnd = nullptr;
WNDPROC g_orig_wndproc = nullptr;
bool g_swapchain_windowed = true;
bool g_swapchain_allow_tearing = false;

std::atomic<bool> g_imgui_ready{false};
std::atomic<bool> g_overlay_visible{false};
OverlayPointer g_overlay_pointer;
LARGE_INTEGER g_qpc_freq{};
LARGE_INTEGER g_prev_present{};

void LoadCyrillicFont() {
    ImGuiIO& io=ImGui::GetIO();
    const auto selected=BuildOverlayFont(*io.Fonts);
    if (selected.font) {
        io.FontDefault=selected.font;
        log::Info(std::string("ImGui font atlas: verified Russian alphabet + punctuation: ")+OverlayFontName(selected.face));
    } else log::Warn("ImGui failed to build a Cyrillic font atlas.");
}

void CreateRenderTarget(IDXGISwapChain* sc) {
    if (g_rtv) {
        g_rtv->Release();
        g_rtv = nullptr;
    }
    ID3D11Texture2D* back_buf = nullptr;
    if (SUCCEEDED(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&back_buf))) && back_buf) {
        g_device->CreateRenderTargetView(back_buf, nullptr, &g_rtv);
        back_buf->Release();
    }
}

constexpr bool IsUserInputMessage(UINT msg) noexcept {
    switch (msg) {
        case WM_ACTIVATEAPP: case WM_ACTIVATE: case WM_SETFOCUS: case WM_KILLFOCUS:
        case WM_SIZE: case WM_DISPLAYCHANGE: case WM_DPICHANGED:
        case WM_LBUTTONUP: case WM_RBUTTONUP: case WM_MBUTTONUP:
        case WM_LBUTTONDBLCLK: case WM_RBUTTONDBLCLK: case WM_MBUTTONDBLCLK:
        case WM_XBUTTONDOWN: case WM_XBUTTONUP: case WM_XBUTTONDBLCLK:
        case WM_KEYUP: case WM_SYSKEYUP: case WM_CHAR:
        case WM_MOUSEMOVE:
        case WM_MOUSEWHEEL:
        case WM_MOUSEHWHEEL:
        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_MBUTTONDOWN:
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN:
            return true;
        default:
            return false;
    }
}

static_assert(IsUserInputMessage(WM_KILLFOCUS) && IsUserInputMessage(WM_SIZE) &&
              IsUserInputMessage(WM_ACTIVATEAPP) && IsUserInputMessage(WM_DISPLAYCHANGE) &&
              IsUserInputMessage(WM_KEYDOWN) && IsUserInputMessage(WM_KEYUP) &&
              IsUserInputMessage(WM_XBUTTONUP) && !IsUserInputMessage(WM_PAINT));

// Standard messages already delivered to this window. Button handling belongs
// to this overlay only: unlike the stock Win32 button path it never borrows
// the game's HWND capture. No message is sent or synthesized.
int GuiMouseButton(UINT msg,WPARAM wp,bool& down) noexcept {
    switch(msg) {
        case WM_LBUTTONDOWN:case WM_LBUTTONDBLCLK:down=true;return 0;
        case WM_LBUTTONUP:down=false;return 0;
        case WM_RBUTTONDOWN:case WM_RBUTTONDBLCLK:down=true;return 1;
        case WM_RBUTTONUP:down=false;return 1;
        case WM_MBUTTONDOWN:case WM_MBUTTONDBLCLK:down=true;return 2;
        case WM_MBUTTONUP:down=false;return 2;
        case WM_XBUTTONDOWN:case WM_XBUTTONDBLCLK:case WM_XBUTTONUP:
            down=msg!=WM_XBUTTONUP;return HIWORD(wp)==XBUTTON1?3:4;
        default:down=false;return -1;
    }
}
std::atomic<void(*)() noexcept> g_clean_exit_cb{nullptr};

LRESULT CALLBACK HookedWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DESTROY && hwnd == g_hwnd) {
        if (auto cb = g_clean_exit_cb.load(std::memory_order_acquire)) cb();
    }
    if (IsUserInputMessage(msg)) {
        // Instantly wakes Speed-5 idle 3D render decouple (0 ms latency).
        modules::NotifyUserInput();
    }

    const uint32_t hotkey = GetOverlayHotkey();
    if (msg == WM_KEYDOWN && (wp == hotkey || wp == VK_F8) && ((lp & (1LL << 30)) == 0)) {
        ToggleOverlayVisible();
        return 0;
    }
    if (msg == WM_KEYDOWN && wp == VK_ESCAPE && IsOverlayVisible()) {
        SetOverlayVisible(false);
        return 0;
    }

    if (IsOverlayVisible() && g_imgui_ready.load(std::memory_order_acquire)) {
        auto& io=ImGui::GetIO();
        bool down=false;
        const int button=GuiMouseButton(msg,wp,down);
        bool gui_received=true;
        if(button>=0) gui_received=g_overlay_pointer.Button(io,static_cast<unsigned>(button),down);
        else {
            if(msg==WM_MOUSELEAVE || msg==WM_NCMOUSELEAVE || msg==WM_KILLFOCUS ||
               msg==WM_CANCELMODE || msg==WM_CAPTURECHANGED)g_overlay_pointer.CancelIfHeld();
            ImGui_ImplWin32_WndProcHandler(hwnd,msg,wp,lp);
        }
        if (gui_received && io.WantCaptureMouse &&
            (msg >= WM_MOUSEFIRST && msg <= WM_MOUSELAST)) {
            return 0;
        }
        if (io.WantCaptureKeyboard &&
            (msg == WM_KEYDOWN || msg == WM_KEYUP || msg == WM_CHAR)) {
            return 0;
        }
    }
    return CallWindowProcW(g_orig_wndproc, hwnd, msg, wp, lp);
}

void EnsureImGuiInitialized(IDXGISwapChain* sc) {
    if (g_imgui_ready.load(std::memory_order_acquire)) return;
    if (FAILED(sc->GetDevice(__uuidof(ID3D11Device), reinterpret_cast<void**>(&g_device))) || !g_device) {
        return;
    }
    g_device->GetImmediateContext(&g_context);

    DXGI_SWAP_CHAIN_DESC sd{};
    if (SUCCEEDED(sc->GetDesc(&sd))) {
        g_swapchain_windowed = (sd.Windowed != FALSE);
        g_swapchain_allow_tearing = ((sd.Flags & 0x800u /* DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING */) != 0u);
    }
    g_overlay_chain=sc;
    g_hwnd = sd.OutputWindow;

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr; // Never write imgui.ini into game directory!
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    ImGui::StyleColorsDark();
    LoadCyrillicFont();

    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_device, g_context);
    CreateRenderTarget(sc);

    if (g_hwnd && !g_orig_wndproc) {
        g_orig_wndproc = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(g_hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&HookedWndProc)));
    }
    QueryPerformanceFrequency(&g_qpc_freq);
    QueryPerformanceCounter(&g_prev_present);
    g_imgui_ready.store(true, std::memory_order_release);
    xray::MarkDx11Swapchain();
    log::Info("DX11 Dear ImGui overlay initialized.");
}

void SyncMaximumFrameLatency(ID3D11Device* dev, bool want_low_latency) noexcept {
    if (!dev) return;
    static bool s_saved_valid = false;
    static UINT s_saved_latency = 0u;
    static bool s_low_active = false;
    if (want_low_latency == s_low_active && (s_saved_valid || !want_low_latency)) return;
    static const GUID kIIDDxgiDev1 = {
        0x77db970fu, 0x6276u, 0x48bau, {0xbau, 0x28u, 0x07u, 0x01u, 0x43u, 0xb4u, 0x39u, 0x2cu}
    };
    IDXGIDevice1* dxgi_dev1 = nullptr;
    if (FAILED(dev->QueryInterface(kIIDDxgiDev1, reinterpret_cast<void**>(&dxgi_dev1))) || !dxgi_dev1) return;
    if (!s_saved_valid) {
        UINT cur_lat = 0u;
        if (SUCCEEDED(dxgi_dev1->GetMaximumFrameLatency(&cur_lat)) && cur_lat > 0u) {
            s_saved_latency = cur_lat;
            s_saved_valid = true;
        }
    }
    if (want_low_latency && !s_low_active) {
        if (SUCCEEDED(dxgi_dev1->SetMaximumFrameLatency(2u))) {
            s_low_active = true;
            log::Info("[DX11] IDXGIDevice1::SetMaximumFrameLatency(2) applied.");
        }
    } else if (!want_low_latency && s_low_active && s_saved_valid) {
        if (SUCCEEDED(dxgi_dev1->SetMaximumFrameLatency(s_saved_latency))) {
            s_low_active = false;
            log::Info("[DX11] IDXGIDevice1::SetMaximumFrameLatency restored.");
        }
    }
    dxgi_dev1->Release();
}

HRESULT STDMETHODCALLTYPE DetourPresent(IDXGISwapChain* sc, UINT sync_interval, UINT flags) {
    constexpr UINT kDxgiPresentTest = 0x00000001u;
    // Never count DXGI_PRESENT_TEST probes as frames, draw UI, or alter VSync/pacing.
    if ((flags & kDxgiPresentTest) != 0u) {
        return g_orig_present(sc, sync_interval, flags);
    }
    // Immediate-context DX11 state caching is gated by IsDx11StateCacheEnabled() below
    // (never attached in vanilla_bypass). Our overlay draw preserves RTV/DSV and
    // auxiliary shader stages losslessly.
    // Flip-Model swapchain override is omitted because hoi4.exe creates its swapchain
    // before InstallDx11Hook() runs asynchronously.
    EnsureImGuiInitialized(sc);
    if(sc!=g_overlay_chain)return g_orig_present(sc,sync_interval,flags);
    SyncMaximumFrameLatency(g_device, modules::IsDx11StateCacheEnabled());
    xray::MarkFirstPresent();
    double frame_ms = 0.0;
    if (g_imgui_ready.load(std::memory_order_acquire)) {
        LARGE_INTEGER now{};
        QueryPerformanceCounter(&now);
        if (g_qpc_freq.QuadPart > 0 && g_prev_present.QuadPart > 0) {
            frame_ms = static_cast<double>(now.QuadPart - g_prev_present.QuadPart) * 1000.0 /
                       static_cast<double>(g_qpc_freq.QuadPart);
            if (IsOverlayVisible() || ShouldRenderHud() || modules::TelemetryCsvActive())
                modules::NotifyPresentFrame(frame_ms);
        }
        g_prev_present = now;

        // Auto-show/hide in main menu logic
        UpdateAutoShowState();

        // F8 Idle Audit: when BOTH F8 menu and corner HUD are closed, skip
        // CreateRenderTarget, ImGui NewFrame/Render, and ALL state saves/draws
        // -> guaranteed 0 draw-calls and ~0.00 ms/frame overhead.
        const bool want_ui = IsOverlayVisible() || ShouldRenderHud();
        if (want_ui) {
            if(!g_rtv && g_device)CreateRenderTarget(sc);
            g_overlay_pointer.Service(ImGui::GetCurrentContext());
            ImGui_ImplDX11_NewFrame();
            ImGui_ImplWin32_NewFrame();
            ImGui::NewFrame();

            RenderOverlayUi(IsOverlayVisible());

            ImGui::Render();
            auto* draw=ImGui::GetDrawData();
            if (g_rtv && draw && draw->TotalVtxCount>0 && draw->CmdListsCount>0) {
                modules::ScopedDx11OverlayBypass bypass_dx11;
                constexpr UINT n=D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT;
                ID3D11RenderTargetView* saved[n]{};
                ID3D11DepthStencilView* depth=nullptr;
                g_context->OMGetRenderTargets(n,saved,&depth);
                UINT bound=n; while(bound && !saved[bound-1]) --bound;
                const bool changed=bound!=1 || saved[0]!=g_rtv || depth!=nullptr;
                if(changed)g_context->OMSetRenderTargets(1,&g_rtv,nullptr);
                {
                    ScopedGuiAuxStages<ID3D11DeviceContext,ID3D11ClassInstance,ID3D11GeometryShader,
                        ID3D11HullShader,ID3D11DomainShader,ID3D11ComputeShader> preserve(*g_context);
                    ImGui_ImplDX11_RenderDrawData(draw);
                }
                if(changed)g_context->OMSetRenderTargets(bound,saved,depth);
                for(auto* view:saved) if(view)view->Release();
                if(depth)depth->Release();
            }
        }
    }
    if (g_context && modules::IsDx11StateCacheEnabled()) {
        modules::EnsureDx11StateCacheInstalled(g_context);
    }
    UINT eff_sync = sync_interval;
    UINT eff_flags = flags;
    constexpr UINT kDxgiPresentAllowTearing = 0x00000200u;
    constexpr HRESULT kDxgiErrorInvalidCall = static_cast<HRESULT>(0x887A0001L);
    const bool boot_loading = modules::IsTelemetryHourlyHooked() &&
                              !modules::IsInMainMenu() &&
                              (modules::GetHourlyTickCount() == 0u);
    const bool active_speed5 = (!modules::IsInMainMenu() && modules::IsSpeed5Active());
    if (modules::IsDx11SmartVsyncEnabled() && sync_interval > 0u &&
        (flags & kDxgiPresentTest) == 0u && (boot_loading || active_speed5)) {
        eff_sync = 0u;
        if (g_swapchain_windowed && g_swapchain_allow_tearing) {
            eff_flags |= kDxgiPresentAllowTearing;
        }
    }
    const bool measure_present = modules::IsDx11StateCacheCounting();
    LARGE_INTEGER p0{}, p1{};
    if (measure_present) QueryPerformanceCounter(&p0);
    HRESULT hr = g_orig_present(sc, eff_sync, eff_flags);
    if (eff_sync != sync_interval && hr == kDxgiErrorInvalidCall) {
        modules::SetDx11SmartVsyncEnabled(false);
        log::Warn("[DX11] Smart VSync returned DXGI_ERROR_INVALID_CALL; disabled fail-closed and retried native Present.");
        eff_sync = sync_interval;
        eff_flags = flags;
        hr = g_orig_present(sc, sync_interval, flags);
    }
    double present_ms = 0.0;
    if (measure_present && g_qpc_freq.QuadPart > 0) {
        QueryPerformanceCounter(&p1);
        present_ms = static_cast<double>(p1.QuadPart - p0.QuadPart) * 1000.0 /
                     static_cast<double>(g_qpc_freq.QuadPart);
    }
    modules::OnDx11PresentFrame(frame_ms, present_ms, sync_interval, eff_sync);
    return hr;
}

HRESULT STDMETHODCALLTYPE DetourResizeBuffers(IDXGISwapChain* sc, UINT buf_count, UINT w, UINT h,
                                              DXGI_FORMAT fmt, UINT sc_flags) {
    if(sc!=g_overlay_chain)return g_orig_resize(sc,buf_count,w,h,fmt,sc_flags);
    modules::NotifyUserInput();
    if (g_rtv) {
        g_rtv->Release();
        g_rtv = nullptr;
    }
    const HRESULT hr = g_orig_resize(sc, buf_count, w, h, fmt, sc_flags);
    DXGI_SWAP_CHAIN_DESC sd{};
    if (SUCCEEDED(hr) && SUCCEEDED(sc->GetDesc(&sd))) {
        g_swapchain_windowed = (sd.Windowed != FALSE);
        g_swapchain_allow_tearing = ((sd.Flags & 0x800u) != 0u);
    }
    if (g_device) {
        CreateRenderTarget(sc);
    }
    return hr;
}

} // namespace

bool InstallEarlyDx11DeviceHook() {
    // Pass 4: Disabled — deferred contexts had 0 draws/frame in Pass 3; immediate-context
    // state cache attaches directly on swapchain init with zero early CreateDevice overhead.
    return true;
}

bool InstallDx11Hook() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"ClausewitzXDummyDX11";
    RegisterClassExW(&wc);

    HWND dummy = CreateWindowExW(0, wc.lpszClassName, L"", WS_OVERLAPPEDWINDOW,
                                 0, 0, 64, 64, nullptr, nullptr, wc.hInstance, nullptr);
    if (!dummy) return false;

    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 1;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = dummy;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;

    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    IDXGISwapChain* sc = nullptr;
    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* ctx = nullptr;

    const HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, &fl, 1,
        D3D11_SDK_VERSION, &sd, &sc, &dev, nullptr, &ctx);

    if (FAILED(hr) || !sc) {
        DestroyWindow(dummy);
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        log::Warn("DX11 dummy swapchain creation failed; overlay disabled.");
        return false;
    }

    void** vtbl = *reinterpret_cast<void***>(sc);
    void** dev_vtbl = *reinterpret_cast<void***>(dev);
    g_target_present = vtbl[8];
    g_target_resize  = vtbl[13];
    void* candidate_def_ctx = dev_vtbl ? dev_vtbl[27] : nullptr;

    sc->Release();
    ctx->Release();
    dev->Release();
    DestroyWindow(dummy);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);

    std::lock_guard<std::mutex> lk(g_dx11_hook_mu);
    bool ok =
        hooks::CreateAndQueueHook(g_target_present, reinterpret_cast<void*>(&DetourPresent),
                                  reinterpret_cast<void**>(&g_orig_present)) &&
        hooks::CreateAndQueueHook(g_target_resize, reinterpret_cast<void*>(&DetourResizeBuffers),
                                  reinterpret_cast<void**>(&g_orig_resize));
    (void)candidate_def_ctx;
    ok = ok && hooks::ApplyQueuedHooks();
    if (ok) {
        log::Info("DX11 Present/ResizeBuffers hooks installed (immediate-context state cache only).");
    }
    return ok;
}

void ShutdownDx11Hook() {
    StopOverlayPanels();
    perf::SetSource(perf::Source::Live,false);
    if (g_hwnd && g_orig_wndproc) {
        SetWindowLongPtrW(g_hwnd, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(g_orig_wndproc));
        g_orig_wndproc = nullptr;
    }
    if (g_imgui_ready.load(std::memory_order_acquire)) {
        g_imgui_ready.store(false, std::memory_order_release);
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
    }
    if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
    modules::ShutdownDx11StateCache();
    if (g_context) { g_context->Release(); g_context = nullptr; }
    g_overlay_chain=nullptr;
    if (g_device) { g_device->Release(); g_device = nullptr; }
    if (g_target_present) hooks::DisableHook(g_target_present);
    if (g_target_resize)  hooks::DisableHook(g_target_resize);
}

void SetOverlayVisible(bool visible) {
    if(!visible) { InvalidateOverlayRateWindow();g_overlay_pointer.Cancel(); }
    g_overlay_visible.store(visible, std::memory_order_relaxed);
    modules::SetOverlayVisibleSignal(visible);
}
bool IsOverlayVisible() noexcept { return g_overlay_visible.load(std::memory_order_relaxed); }
void ToggleOverlayVisible() noexcept {
    const bool next = !IsOverlayVisible();
    SetOverlayVisible(next);
}

void SetCleanExitCallback(void(*cb)() noexcept) noexcept {
    g_clean_exit_cb.store(cb, std::memory_order_release);
}

} // namespace turbo::ui
