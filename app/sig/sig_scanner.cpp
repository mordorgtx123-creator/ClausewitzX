#include "sig_scanner.h"
#include "safe_memory.h"
#include "x64_decoder.h"
#include "../core/storage.h"
#include "../modules/simd/simd_dispatch.h"
#include <cstring>

namespace turbo::sig {

uint32_t FindUniquePattern(const PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len) {
    if (!pe.IsValid() || !pat || len == 0) return 0;
    const auto& text = pe.Text();
    const uint32_t span = text.SpanSize();
    if (!text.ptr || len > span || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), span)) {
        return 0;
    }

    const size_t first = simd::FindMaskedPattern(text.ptr, span, pat, mask, len);
    if (first == static_cast<size_t>(-1)) return 0;

    // Enforce uniqueness (fail-closed if ambiguous >1 hit)
    if (first + 1 + len <= span) {
        const size_t second = simd::FindMaskedPattern(
            text.ptr + first + 1, span - (first + 1), pat, mask, len);
        if (second != static_cast<size_t>(-1)) {
            return 0;
        }
    }
    return text.va + static_cast<uint32_t>(first);
}

uint32_t FindUniqueStringRdata(const PeView& pe, const char* str, bool require_nul) {
    if (!pe.IsValid() || !str || !str[0]) return 0;
    const auto& rd = pe.Rdata();
    const uint32_t span = rd.SpanSize();
    if (!rd.ptr || span == 0 || !IsReadableRange(reinterpret_cast<uintptr_t>(rd.ptr), span)) {
        return 0;
    }

    const size_t slen = std::strlen(str) + (require_nul ? 1 : 0);
    if (slen > span) return 0;

    const auto* needle = reinterpret_cast<const uint8_t*>(str);
    const size_t first = simd::FindMaskedPattern(rd.ptr, span, needle, nullptr, slen);
    if (first == static_cast<size_t>(-1)) return 0;

    if (first + 1 + slen <= span) {
        const size_t second = simd::FindMaskedPattern(
            rd.ptr + first + 1, span - (first + 1), needle, nullptr, slen);
        if (second != static_cast<size_t>(-1)) return 0;
    }
    return rd.va + static_cast<uint32_t>(first);
}

uint32_t FindUniqueRipDataXrefFn(const PeView& pe, uint32_t target_rva) {
    if (!pe.IsValid() || target_rva == 0) return 0;
    const auto& text = pe.Text();
    const uint32_t span = text.SpanSize();
    if (!text.ptr || span < 7 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), span)) {
        return 0;
    }

    uint32_t matched_fn = 0;
    const uint8_t* t = text.ptr;
    for (uint32_t i = 0; i + 7 <= span; ++i) {
        // Common RIP-rel LEA/MOV patterns: (REX)? 8D/8B [mod=00, rm=101] disp32
        const uint8_t b0 = t[i];
        const bool is_rex = (b0 & 0xF0) == 0x40;
        const size_t op_off = is_rex ? 1 : 0;
        if (i + op_off + 6 > span) continue;
        const uint8_t op = t[i + op_off];
        if (op != 0x8D && op != 0x8B) continue;
        const uint8_t modrm = t[i + op_off + 1];
        if ((modrm & 0xC7) != 0x05) continue;

        int32_t disp = 0;
        std::memcpy(&disp, t + i + op_off + 2, 4);
        const uint32_t insn_len = static_cast<uint32_t>(op_off + 6);
        const int64_t tgt = static_cast<int64_t>(text.va + i + insn_len) + disp;
        if (tgt == static_cast<int64_t>(target_rva)) {
            uint32_t fb = 0, fe = 0;
            if (pe.LookupRootFunction(text.va + i, fb, fe)) {
                if (matched_fn == 0) matched_fn = fb;
                else if (matched_fn != fb) return 0; // Ambiguous
            }
        }
    }
    return matched_fn;
}

uint32_t FindUniqueCallXrefCallerFn(const PeView& pe, uint32_t target_rva) {
    if (!pe.IsValid() || target_rva == 0) return 0;
    const auto& text = pe.Text();
    const uint32_t span = text.SpanSize();
    if (!text.ptr || span < 5 || !IsReadableRange(reinterpret_cast<uintptr_t>(text.ptr), span)) {
        return 0;
    }

    uint32_t matched_fn = 0;
    const uint8_t* t = text.ptr;
    for (uint32_t i = 0; i + 5 <= span; ++i) {
        if (t[i] != 0xE8) continue;
        int32_t rel = 0;
        std::memcpy(&rel, t + i + 1, 4);
        const int64_t dst = static_cast<int64_t>(text.va + i + 5) + rel;
        if (dst == static_cast<int64_t>(target_rva)) {
            uint32_t fb = 0, fe = 0;
            if (pe.LookupFunction(text.va + i, fb, fe)) {
                if (matched_fn == 0) matched_fn = fb;
                else if (matched_fn != fb) return 0;
            }
        }
    }
    return matched_fn;
}

uint32_t ResolveUniqueStringFn(const PeView& pe, const char* str, bool require_nul) {
    const uint32_t srva = FindUniqueStringRdata(pe, str, require_nul);
    if (!srva) return 0;
    return FindUniqueRipDataXrefFn(pe, srva);
}

uint32_t ResolveRttiVtableRva(const PeView& pe, const char* mangled_name) {
    if (!pe.IsValid() || !mangled_name || !mangled_name[0]) return 0;
    const auto& data = pe.Data();
    const auto& rdata = pe.Rdata();
    if (!data.ptr || !rdata.ptr) return 0;
    const uint32_t dspan = data.SpanSize();
    const uint32_t rspan = rdata.SpanSize();
    if (!IsReadableRange(reinterpret_cast<uintptr_t>(data.ptr), dspan) ||
        !IsReadableRange(reinterpret_cast<uintptr_t>(rdata.ptr), rspan)) {
        return 0;
    }

    const size_t nlen = std::strlen(mangled_name);
    if (nlen + 16 > dspan) return 0;

    // 1. Locate TypeDescriptor in .data (mangled name sits at +0x10)
    const size_t hit = simd::FindMaskedPattern(
        data.ptr, dspan, reinterpret_cast<const uint8_t*>(mangled_name), nullptr, nlen);
    if (hit == static_cast<size_t>(-1) || hit < 0x10) return 0;
    const uint32_t td_rva = data.va + static_cast<uint32_t>(hit - 0x10);

    // 2. Locate MSVC x64 RTTI CompleteObjectLocator in .rdata:
    //    signature==1, offset==0, cdOffset==0, pTypeDescriptor==td_rva, pClassDescriptor, pSelf==col_rva
    uint32_t col_rva = 0;
    for (uint32_t off = 0; off + 24 <= rspan; off += 4) {
        uint32_t sig = 0, voff = 0, td = 0, self = 0;
        std::memcpy(&sig, rdata.ptr + off, 4);
        if (sig != 1) continue;
        std::memcpy(&voff, rdata.ptr + off + 4, 4);
        if (voff != 0) continue;
        std::memcpy(&td, rdata.ptr + off + 12, 4);
        if (td != td_rva) continue;
        std::memcpy(&self, rdata.ptr + off + 20, 4);
        if (self == rdata.va + off) {
            col_rva = self;
            break;
        }
    }
    if (!col_rva) return 0;

    // 3. Locate pointer to COL in .rdata; vtable begins at col_ptr_slot + 8
    const uint64_t col_va_runtime = pe.Base() + col_rva;
    const uint64_t col_va_pref = pe.ImageBase() + col_rva;
    for (uint32_t off = 0; off + 16 <= rspan; off += 8) {
        uint64_t q = 0;
        std::memcpy(&q, rdata.ptr + off, 8);
        if (q == col_va_runtime || q == col_va_pref) {
            return rdata.va + off + 8;
        }
    }
    return 0;
}

bool ReadVtableSlotRva(const PeView& pe, uint32_t vtable_rva, uint32_t slot_index, uint32_t& out_fn_rva) {
    out_fn_rva = 0;
    if (!vtable_rva) return false;
    return pe.ReadPtrRva(vtable_rva + slot_index * 8u, out_fn_rva) && pe.IsTextRva(out_fn_rva, 5);
}

bool SaveSigCache(const std::wstring& path, const PeIdentity& id, uint64_t schema_hash,
                  const void* payload, uint32_t payload_size) {
    if (!payload || payload_size == 0) return false;
    SigCacheHeader hdr{};
    hdr.timestamp = id.timestamp;
    hdr.size_of_image = id.size_of_image;
    hdr.schema_hash = schema_hash;
    std::memcpy(hdr.sha256, id.sha256.data(), 32);
    std::strncpy(hdr.file_version, id.file_version.c_str(), sizeof(hdr.file_version) - 1);
    hdr.payload_size = payload_size;

    std::vector<uint8_t> buf(sizeof(hdr) + payload_size);
    std::memcpy(buf.data(), &hdr, sizeof(hdr));
    std::memcpy(buf.data() + sizeof(hdr), payload, payload_size);
    return storage::WriteFileAtomicW(path, buf.data(), buf.size());
}

bool LoadSigCache(const std::wstring& path, const PeIdentity& id, uint64_t schema_hash,
                  void* out_payload, uint32_t expected_payload_size) {
    if (!out_payload || expected_payload_size == 0) return false;
    std::string raw;
    if (!storage::ReadFileBytesW(path, raw)) return false;
    if (raw.size() != sizeof(SigCacheHeader) + expected_payload_size) return false;

    SigCacheHeader hdr{};
    std::memcpy(&hdr, raw.data(), sizeof(hdr));
    if (hdr.magic != 0x34494F54u || hdr.version != 3) return false;
    if (hdr.timestamp != id.timestamp || hdr.size_of_image != id.size_of_image) return false;
    if (hdr.schema_hash != schema_hash) return false;
    if (hdr.payload_size != expected_payload_size) return false;
    if (std::memcmp(hdr.sha256, id.sha256.data(), 32) != 0) return false;
    if (std::strncmp(hdr.file_version, id.file_version.c_str(), sizeof(hdr.file_version) - 1) != 0) return false;

    std::memcpy(out_payload, raw.data() + sizeof(hdr), expected_payload_size);
    return true;
}

} // namespace turbo::sig
