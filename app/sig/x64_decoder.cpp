#include "x64_decoder.h"
#include <cstring>

namespace turbo::sig {

namespace {

bool ReadDisp(const uint8_t* p, size_t max_len, size_t off, uint8_t sz, int32_t& out) noexcept {
    if (off + sz > max_len) return false;
    out = 0;
    if (sz == 1) out = static_cast<int8_t>(p[off]);
    else if (sz == 4) std::memcpy(&out, p + off, 4);
    return true;
}

uint8_t ImmSizeForMap0(uint8_t op, bool op_66, bool rex_w) noexcept {
    switch (op) {
        case 0x04: case 0x0C: case 0x14: case 0x1C: case 0x24: case 0x2C:
        case 0x34: case 0x3C: case 0x6A: case 0x6B: case 0x80: case 0x82:
        case 0x83: case 0xA8: case 0xC0: case 0xC1: case 0xC6: case 0xCD:
        case 0xE4: case 0xE5: case 0xE6: case 0xE7: case 0xEB:
            return 1;
        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75:
        case 0x76: case 0x77: case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F:
        case 0xE0: case 0xE1: case 0xE2: case 0xE3:
            return 1;
        case 0xC2: case 0xCA:
            return 2;
        case 0xC8:
            return 3;
        case 0x05: case 0x0D: case 0x15: case 0x1D: case 0x25: case 0x2D:
        case 0x35: case 0x3D: case 0x68: case 0x69: case 0x81: case 0xA9:
        case 0xC7: case 0xE8: case 0xE9:
            return op_66 && !rex_w ? 2 : 4;
        default:
            if (op >= 0xB0 && op <= 0xB7) return 1;
            if (op >= 0xB8 && op <= 0xBF) return rex_w ? 8 : (op_66 ? 2 : 4);
            return 0;
    }
}

bool Map0HasModRm(uint8_t op) noexcept {
    if (op <= 0x3B) return (op & 0x07) <= 3;
    if (op >= 0x62 && op <= 0x63) return true;
    if (op == 0x69 || op == 0x6B) return true;
    if (op >= 0x80 && op <= 0x8F) return true;
    if (op >= 0xC0 && op <= 0xC1) return true;
    if (op >= 0xC4 && op <= 0xC7) return true;
    if (op >= 0xD0 && op <= 0xD3) return true;
    if (op >= 0xD8 && op <= 0xDF) return true;
    if (op == 0xF6 || op == 0xF7 || op == 0xFE || op == 0xFF) return true;
    return false;
}

} // namespace

X64Insn DecodeX64Insn(const uint8_t* p, size_t max_len) noexcept {
    X64Insn out{};
    if (!p || max_len == 0) return out;

    size_t pos = 0;
    bool op_66 = false;
    uint8_t rex = 0;

    // Legacy prefixes
    while (pos < max_len) {
        const uint8_t b = p[pos];
        if (b == 0x66) { op_66 = true; ++pos; }
        else if (b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x67 ||
                 b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E ||
                 b == 0x64 || b == 0x65) { ++pos; }
        else break;
    }

    // REX prefix
    if (pos < max_len && (p[pos] & 0xF0) == 0x40) {
        rex = p[pos++];
    }
    if (pos >= max_len) return out;
    const bool rex_w = (rex & 0x08) != 0;

    uint8_t op = p[pos++];
    bool has_modrm = false;
    uint8_t imm_sz = 0;
    bool map_0f = false;
    uint8_t op2 = 0;

    if (op == 0x0F) {
        if (pos >= max_len) return out;
        map_0f = true;
        op2 = p[pos++];
        if (op2 == 0x38 || op2 == 0x3A) {
            if (pos >= max_len) return out;
            ++pos;
            has_modrm = true;
            if (op2 == 0x3A) imm_sz = 1;
        } else if (op2 >= 0x80 && op2 <= 0x8F) {
            imm_sz = 4;
            if (pos + 4 > max_len) return out;
            out.is_rel32_jcc = true;
            std::memcpy(&out.rel32, p + pos, 4);
        } else if (op2 == 0x05 || op2 == 0x07 || op2 == 0x08 || op2 == 0x09 ||
                   op2 == 0x0B || op2 == 0x31 || op2 == 0x32 || op2 == 0x77 ||
                   (op2 >= 0xA0 && op2 <= 0xA2) || (op2 >= 0xA8 && op2 <= 0xAA) ||
                   (op2 >= 0xC8 && op2 <= 0xCF)) {
            has_modrm = false;
        } else {
            has_modrm = true;
            if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
                op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) {
                imm_sz = 1;
            }
        }
    } else if (op == 0xC5) { // 2-byte VEX
        if (pos + 1 >= max_len) return out;
        pos += 2;
        has_modrm = true;
    } else if (op == 0xC4) { // 3-byte VEX
        if (pos + 2 >= max_len) return out;
        const uint8_t m = p[pos] & 0x1F;
        pos += 3;
        has_modrm = true;
        if (m == 3) imm_sz = 1;
    } else {
        has_modrm = Map0HasModRm(op);
        imm_sz = ImmSizeForMap0(op, op_66, rex_w);
    }

    if (has_modrm) {
        if (pos >= max_len) return out;
        const uint8_t modrm = p[pos++];
        const uint8_t mod = (modrm >> 6) & 3;
        const uint8_t reg = (modrm >> 3) & 7;
        const uint8_t rm = modrm & 7;

        if (!map_0f && (op == 0xF6 || op == 0xF7) && (reg == 0 || reg == 1)) {
            imm_sz = (op == 0xF6) ? 1 : (op_66 && !rex_w ? 2 : 4);
        }

        if (mod != 3 && rm == 4) { // SIB
            if (pos >= max_len) return out;
            const uint8_t sib = p[pos++];
            if (mod == 0 && (sib & 7) == 5) {
                out.disp_off = static_cast<uint8_t>(pos);
                out.disp_size = 4;
                if (!ReadDisp(p, max_len, pos, 4, out.disp32)) return out;
                pos += 4;
            }
        }

        if (mod == 0 && rm == 5) {
            out.has_rip_rel = true;
            out.disp_off = static_cast<uint8_t>(pos);
            out.disp_size = 4;
            if (!ReadDisp(p, max_len, pos, 4, out.disp32)) return out;
            pos += 4;
        } else if (mod == 1) {
            out.disp_off = static_cast<uint8_t>(pos);
            out.disp_size = 1;
            if (!ReadDisp(p, max_len, pos, 1, out.disp32)) return out;
            pos += 1;
        } else if (mod == 2) {
            out.disp_off = static_cast<uint8_t>(pos);
            out.disp_size = 4;
            if (!ReadDisp(p, max_len, pos, 4, out.disp32)) return out;
            pos += 4;
        }
    }

    if (!map_0f && (op == 0xE8 || op == 0xE9) && imm_sz == 4) {
        if (pos + 4 > max_len) return out;
        out.is_rel32_call = (op == 0xE8);
        out.is_rel32_jmp  = (op == 0xE9);
        std::memcpy(&out.rel32, p + pos, 4);
    }

    if (pos + imm_sz > max_len || pos + imm_sz > 15) return out;
    pos += imm_sz;
    out.len = static_cast<uint8_t>(pos);
    return out;
}

size_t ComputeSafePrologueLen(const uint8_t* code, size_t max_len, size_t min_bytes) noexcept {
    if (!code || max_len < min_bytes) return 0;
    size_t pos = 0;
    while (pos < min_bytes && pos < max_len) {
        const X64Insn ins = DecodeX64Insn(code + pos, max_len - pos);
        if (ins.len == 0) return 0;
        pos += ins.len;
    }
    return (pos >= min_bytes) ? pos : 0;
}

} // namespace turbo::sig
