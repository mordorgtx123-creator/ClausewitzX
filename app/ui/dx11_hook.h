#pragma once
#include <cstdint>

namespace turbo::ui {

bool InstallEarlyDx11DeviceHook();
bool InstallDx11Hook();
void ShutdownDx11Hook();

void SetOverlayVisible(bool visible);
bool IsOverlayVisible() noexcept;
void ToggleOverlayVisible() noexcept;

} // namespace turbo::ui
