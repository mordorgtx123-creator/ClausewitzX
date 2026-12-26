// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>

namespace turbo::sig { struct Hoi4Signatures; }

namespace turbo::modules {

// Strictly opt-in read-only Step 0 diagnostic collector (active ONLY under
// preset==custom && allow_experimental==true && sub_telemetry_step0_diag==true).
bool InitStep0Diag(uintptr_t hoi4_base, const sig::Hoi4Signatures& sigs);
bool IsStep0DiagActive() noexcept;
void DumpStep0DiagReport(const char* reason);
void ShutdownStep0Diag();

} // namespace turbo::modules
