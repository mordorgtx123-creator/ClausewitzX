#pragma once
#include <cstddef>
#include <cstdint>

namespace turbo::sig {

struct X64Insn {
    uint8_t len = 0;
    bool has_rip_rel = false;
    uint8_t disp_off = 0;
    uint8_t disp_size = 0;
    int32_t disp32 = 0;
    bool is_rel32_call = false;
    bool is_rel32_jmp = false;
    bool is_rel32_jcc = false;
    int32_t rel32 = 0;
};

// Clean minimal MIT x86-64 length + RIP-relative/rel32 instruction decoder.
X64Insn DecodeX64Insn(const uint8_t* code, size_t max_len) noexcept;

// Computes an instruction-boundary-aligned length >= min_bytes (0 on failure).
size_t ComputeSafePrologueLen(const uint8_t* code, size_t max_len, size_t min_bytes = 5) noexcept;

} // namespace turbo::sig
