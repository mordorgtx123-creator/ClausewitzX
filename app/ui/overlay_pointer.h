// SPDX-License-Identifier: MIT
#pragma once
#include "../third_party/imgui/imgui_internal.h"
#include <atomic>

namespace turbo::ui {
// Only this overlay's ImGui context is affected. Mouse ownership is local:
// there is no HWND, system capture, synthetic window message or OS input here.
class OverlayPointer {
    std::atomic<unsigned> held_{0};
    std::atomic<bool> cancel_{false};
public:
    bool Button(ImGuiIO& io,unsigned button,bool pressed) noexcept {
        if(button>=5 || cancel_.load(std::memory_order_acquire))return false;
        const unsigned bit=1u<<button;
        const auto before=pressed?held_.fetch_or(bit,std::memory_order_relaxed):
                                  held_.fetch_and(~bit,std::memory_order_relaxed);
        if(!pressed && !(before&bit))return false; // release from outside this UI observation
        io.AddMouseButtonEvent(static_cast<int>(button),pressed);
        return true;
    }
    void Cancel() noexcept {
        cancel_.store(true,std::memory_order_release);
        held_.store(0,std::memory_order_relaxed);
    }
    void CancelIfHeld() noexcept {if(held_.load(std::memory_order_relaxed))Cancel();}
    // Called on the normal GUI frame thread before NewFrame, even when hidden.
    void Service(ImGuiContext* ctx) noexcept {
        if(!ctx || !cancel_.load(std::memory_order_acquire))return;
        auto& io=ctx->IO;
        // A queued down/wheel could replay on reopen even after ClearInputMouse.
        // Leave keyboard, text and focus events in their original order.
        auto& events=ctx->InputEventsQueue;int write=0;
        for(int i=0;i<events.Size;++i) {
            const auto t=events[i].Type;
            if(t==ImGuiInputEventType_MouseButton || t==ImGuiInputEventType_MousePos || t==ImGuiInputEventType_MouseWheel)continue;
            if(write!=i)events[write]=events[i];
            ++write;
        }
        events.resize(write);
        io.ClearInputMouse();
        io.MousePosPrev=io.MousePos;io.MouseDelta=ImVec2(0,0);io.WantCaptureMouse=io.WantCaptureMouseUnlessPopupClose=false;
        for(int i=0;i<5;++i){
            io.MouseDownOwned[i]=io.MouseDownOwnedUnlessPopupClose[i]=io.MouseClicked[i]=io.MouseDoubleClicked[i]=io.MouseReleased[i]=false;
            io.MouseClickedCount[i]=io.MouseClickedLastCount[i]=0;io.MouseClickedTime[i]=-DBL_MAX;io.MouseDragMaxDistanceSqr[i]=0;
        }
        if(ctx->ActiveId && ctx->ActiveIdSource==ImGuiInputSource_Mouse)ImGui::ClearActiveID();
        if(ctx->DragDropActive && ctx->DragDropMouseButton>=0)ImGui::ClearDragDrop();
        ctx->MovingWindow=nullptr;
        cancel_.store(false,std::memory_order_release);
    }
};

#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
inline bool TestOverlayPointerReset() {
    auto* previous=ImGui::GetCurrentContext();
    auto* owned=ImGui::CreateContext();
    if(!owned)return false;
    ImGui::SetCurrentContext(owned);
    struct Restore { ImGuiContext* owned;ImGuiContext* previous;
        ~Restore(){ImGui::DestroyContext(owned);ImGui::SetCurrentContext(previous);}
    } restore{owned,previous};
    auto& io=ImGui::GetIO();io.IniFilename=io.LogFilename=nullptr;io.DisplaySize={320,200};io.DeltaTime=1.0f/60;
    io.Fonts->AddFontDefault();if(!io.Fonts->Build())return false;
    bool active=false;OverlayPointer pointer;
    auto frame=[&]{
        ImGui::NewFrame();ImGui::SetNextWindowPos({0,0});ImGui::SetNextWindowSize({250,140});
        ImGui::Begin("##pointer-fixture",nullptr,ImGuiWindowFlags_NoDecoration|ImGuiWindowFlags_NoSavedSettings);
        ImGui::SetCursorScreenPos({20,20});const bool clicked=ImGui::Button("Button",{140,45});active=ImGui::IsItemActive();
        ImGui::End();ImGui::Render();return clicked;
    };
    (void)frame();io.AddMousePosEvent(40,35);(void)frame();
    if(!pointer.Button(io,0,true))return false;
    (void)frame();if(!active || !io.MouseDown[0])return false; // a real active widget
    if(!pointer.Button(io,1,true))return false; // queued; must not replay
    io.AddMouseWheelEvent(0,1);io.AddKeyEvent(ImGuiKey_A,true);pointer.Cancel();
    if(pointer.Button(io,0,false))return false; // actual release while hidden
    pointer.Service(owned);
    if(owned->ActiveId || io.MouseDown[0] || io.MouseDown[1] || io.MouseWheel || owned->InputEventsQueue.Size!=1 ||
       owned->InputEventsQueue[0].Type!=ImGuiInputEventType_Key || owned->InputEventsQueue[0].Key.Key!=ImGuiKey_A)return false;
    if(frame() || active || io.MouseDown[0] || io.MouseDown[1] || !ImGui::IsKeyDown(ImGuiKey_A))return false;
    io.AddKeyEvent(ImGuiKey_A,false);io.AddMousePosEvent(40,35);(void)frame();
    if(!pointer.Button(io,0,true))return false;
    (void)frame();if(!active || !pointer.Button(io,0,false) || !frame())return false; // normal click after reopen
    // Losing the client area ends an owned drag; an unrelated release remains unconsumed.
    if(!pointer.Button(io,4,true))return false;
    pointer.CancelIfHeld();pointer.Service(owned);
    return !pointer.Button(io,4,false) && !io.MouseDown[4];
}
#endif
}
