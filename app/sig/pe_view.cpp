#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include "pe_view.h"
#include "safe_memory.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace turbo::sig {

namespace {

int CompareCi(const char* a, const char* b) {
    if (!a || !b) return (a == b) ? 0 : (a ? 1 : -1);
    while (*a && *b) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + 32);
        if (ca != cb) return static_cast<unsigned char>(ca) - static_cast<unsigned char>(cb);
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

std::string BytesToHex(const std::array<uint8_t, 32>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2] = kHex[(bytes[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[bytes[i] & 0xF];
    }
    return out;
}

} // namespace

bool PeView::ComputeBufferSha256(const void* data, size_t len,
                                 std::array<uint8_t, 32>& out_hash, std::string& out_hex) {
    out_hash.fill(0);
    out_hex.clear();
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        if (BCryptHashData(hash, const_cast<PUCHAR>(static_cast<const uint8_t*>(data)),
                           static_cast<ULONG>(len), 0) >= 0 &&
            BCryptFinishHash(hash, out_hash.data(), 32, 0) >= 0) {
            out_hex = BytesToHex(out_hash);
            ok = true;
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

bool PeView::ComputeFileSha256(const std::wstring& path,
                               std::array<uint8_t, 32>& out_hash, std::string& out_hex) {
    out_hash.fill(0);
    out_hex.clear();
    HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        CloseHandle(hf);
        return false;
    }
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        std::vector<uint8_t> buf(1 << 20);
        ok = true;
        for (;;) {
            DWORD nread = 0;
            if (!ReadFile(hf, buf.data(), static_cast<DWORD>(buf.size()), &nread, nullptr)) {
                ok = false;
                break;
            }
            if (nread == 0) break;
            if (BCryptHashData(hash, buf.data(), nread, 0) < 0) {
                ok = false;
                break;
            }
        }
        if (ok && BCryptFinishHash(hash, out_hash.data(), 32, 0) >= 0) {
            out_hex = BytesToHex(out_hash);
        } else {
            ok = false;
        }
        BCryptDestroyHash(hash);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(hf);
    return ok;
}

std::string PeView::QueryFileVersion(const std::wstring& path) {
    DWORD dummy = 0;
    const DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0) return {};
    std::vector<uint8_t> data(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, data.data())) return {};
    VS_FIXEDFILEINFO* ffi = nullptr;
    UINT ffi_len = 0;
    if (!VerQueryValueW(data.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffi_len) || !ffi) {
        return {};
    }
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  HIWORD(ffi->dwFileVersionMS), LOWORD(ffi->dwFileVersionMS),
                  HIWORD(ffi->dwFileVersionLS), LOWORD(ffi->dwFileVersionLS));
    return buf;
}

bool PeView::InitFromModule(uintptr_t module_base, const std::wstring& exe_path) {
    valid_ = false;
    base_ = module_base;
    sections_.clear();
    pdata_fns_.clear();
    if (!module_base) return false;

    IMAGE_DOS_HEADER dos{};
    if (!SafeReadValue(module_base, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }

    IMAGE_NT_HEADERS64 nt{};
    if (!SafeReadValue(module_base + static_cast<size_t>(dos.e_lfanew), nt) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    image_base_ = nt.OptionalHeader.ImageBase;
    identity_.timestamp = nt.FileHeader.TimeDateStamp;
    identity_.size_of_image = nt.OptionalHeader.SizeOfImage;
    identity_.checksum = nt.OptionalHeader.CheckSum;

    const auto& imp = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    import_dir_rva_ = imp.VirtualAddress;
    import_dir_sz_ = imp.Size;
    const auto& exp = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    export_dir_rva_ = exp.VirtualAddress;
    export_dir_sz_ = exp.Size;

    const uintptr_t sec_base = module_base + static_cast<size_t>(dos.e_lfanew) +
                               sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                               nt.FileHeader.SizeOfOptionalHeader;
    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!SafeReadValue(sec_base + static_cast<size_t>(i) * sizeof(IMAGE_SECTION_HEADER), sh)) break;
        PeSection sec{};
        std::memcpy(sec.name, sh.Name, 8);
        sec.name[8] = '\0';
        sec.va = sh.VirtualAddress;
        sec.vsize = sh.Misc.VirtualSize;
        sec.raw_size = sh.SizeOfRawData;
        sec.characteristics = sh.Characteristics;
        sec.ptr = reinterpret_cast<const uint8_t*>(module_base + sec.va);
        sections_.push_back(sec);

        if (std::strcmp(sec.name, ".text") == 0) text_ = sec;
        else if (std::strcmp(sec.name, ".rdata") == 0) rdata_ = sec;
        else if (std::strcmp(sec.name, ".data") == 0) data_ = sec;
        else if (std::strcmp(sec.name, ".pdata") == 0) pdata_ = sec;
    }

    if (pdata_.ptr && pdata_.SpanSize() >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const size_t cnt = pdata_.SpanSize() / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        pdata_fns_.reserve(cnt);
        for (size_t i = 0; i < cnt; ++i) {
            IMAGE_RUNTIME_FUNCTION_ENTRY rf{};
            if (!SafeReadValue(reinterpret_cast<uintptr_t>(pdata_.ptr) + i * sizeof(rf), rf)) break;
            if (rf.BeginAddress == 0 && rf.EndAddress == 0) break;
            if (rf.EndAddress > rf.BeginAddress) {
                pdata_fns_.push_back(RuntimeFunctionEntry{rf.BeginAddress, rf.EndAddress, rf.UnwindData});
            }
        }
        std::sort(pdata_fns_.begin(), pdata_fns_.end(),
                  [](const RuntimeFunctionEntry& a, const RuntimeFunctionEntry& b) {
                      return a.begin_rva < b.begin_rva;
                  });
    }

    if (!exe_path.empty()) {
        identity_.file_version = QueryFileVersion(exe_path);
        ComputeFileSha256(exe_path, identity_.sha256, identity_.sha256_hex);
    }

    valid_ = (identity_.size_of_image > 0 && text_.ptr != nullptr);
    return valid_;
}

const uint8_t* PeView::RvaToPtr(uint32_t rva, size_t len) const noexcept {
    if (!valid_ || rva >= identity_.size_of_image || len > identity_.size_of_image - rva) {
        return nullptr;
    }
    return reinterpret_cast<const uint8_t*>(base_ + rva);
}

bool PeView::ReadU32(uint32_t rva, uint32_t& out) const noexcept {
    const uint8_t* p = RvaToPtr(rva, 4);
    return p && SafeReadValue(reinterpret_cast<uintptr_t>(p), out);
}

bool PeView::ReadU64(uint32_t rva, uint64_t& out) const noexcept {
    const uint8_t* p = RvaToPtr(rva, 8);
    return p && SafeReadValue(reinterpret_cast<uintptr_t>(p), out);
}

bool PeView::ReadPtrRva(uint32_t rva, uint32_t& out_rva) const noexcept {
    uint64_t val = 0;
    if (!ReadU64(rva, val)) return false;
    if (val >= base_ && val < base_ + identity_.size_of_image) {
        out_rva = static_cast<uint32_t>(val - base_);
        return true;
    }
    if (val >= image_base_ && val < image_base_ + identity_.size_of_image) {
        out_rva = static_cast<uint32_t>(val - image_base_);
        return true;
    }
    return false;
}

uint32_t PeView::ResolveIatSlotRva(const char* dll_name_ci, const char* func_name) const {
    if (!valid_ || !import_dir_rva_ || !dll_name_ci || !func_name) return 0;
    uint32_t desc_rva = import_dir_rva_;
    for (int guard = 0; guard < 1024; ++guard) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        if (!SafeReadValue(base_ + desc_rva, desc)) break;
        if (desc.Name == 0 && desc.FirstThunk == 0) break;
        char dll_buf[128]{};
        if (desc.Name < identity_.size_of_image &&
            SafeReadMemory(reinterpret_cast<const void*>(base_ + desc.Name), dll_buf, sizeof(dll_buf) - 1)) {
            if (CompareCi(dll_buf, dll_name_ci) == 0) {
                const uint32_t oft_rva = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;
                for (uint32_t i = 0; i < 4096; ++i) {
                    uint64_t thunk = 0;
                    if (!ReadU64(oft_rva + i * 8, thunk) || thunk == 0) break;
                    if (thunk & IMAGE_ORDINAL_FLAG64) continue;
                    const uint32_t name_rva = static_cast<uint32_t>(thunk + 2);
                    char fn_buf[128]{};
                    if (name_rva < identity_.size_of_image &&
                        SafeReadMemory(reinterpret_cast<const void*>(base_ + name_rva), fn_buf, sizeof(fn_buf) - 1)) {
                        if (std::strcmp(fn_buf, func_name) == 0) {
                            return desc.FirstThunk + i * 8;
                        }
                    }
                }
            }
        }
        desc_rva += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
    return 0;
}

uint32_t PeView::ResolveExportRva(const char* func_name) const {
    if (!valid_ || !export_dir_rva_ || !func_name || !func_name[0]) return 0;
    IMAGE_EXPORT_DIRECTORY exp{};
    if (!SafeReadValue(base_ + export_dir_rva_, exp)) return 0;
    const size_t nlen = std::strlen(func_name);
    uint32_t mangled_match = 0;
    uint32_t mangled_count = 0;

    for (uint32_t i = 0; i < exp.NumberOfNames && i < 65536; ++i) {
        uint32_t name_rva = 0;
        if (!ReadU32(exp.AddressOfNames + i * 4, name_rva)) continue;
        char buf[256]{};
        if (name_rva < identity_.size_of_image &&
            SafeReadMemory(reinterpret_cast<const void*>(base_ + name_rva), buf, sizeof(buf) - 1)) {
            if (std::strcmp(buf, func_name) == 0) {
                uint16_t ord = 0;
                if (!SafeReadValue(base_ + exp.AddressOfNameOrdinals + i * 2, ord)) return 0;
                uint32_t fn_rva = 0;
                if (!ReadU32(exp.AddressOfFunctions + ord * 4, fn_rva)) return 0;
                return fn_rva;
            }
            // Fallback: unique MSVC C++-mangled export "?<func_name>@..."
            if (buf[0] == '?' && std::strncmp(buf + 1, func_name, nlen) == 0 && buf[1 + nlen] == '@') {
                uint16_t ord = 0;
                uint32_t fn_rva = 0;
                if (SafeReadValue(base_ + exp.AddressOfNameOrdinals + i * 2, ord) &&
                    ReadU32(exp.AddressOfFunctions + ord * 4, fn_rva) && fn_rva != 0) {
                    mangled_match = fn_rva;
                    ++mangled_count;
                }
            }
        }
    }
    return (mangled_count == 1) ? mangled_match : 0;
}

bool PeView::LookupFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const noexcept {
    if (pdata_fns_.empty()) return false;
    auto it = std::upper_bound(pdata_fns_.begin(), pdata_fns_.end(), rva,
                               [](uint32_t k, const RuntimeFunctionEntry& e) { return k < e.begin_rva; });
    if (it == pdata_fns_.begin()) return false;
    --it;
    if (rva >= it->begin_rva && rva < it->end_rva) {
        out_begin = it->begin_rva;
        out_end = it->end_rva;
        return true;
    }
    return false;
}

bool PeView::LookupRootFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const noexcept {
    if (pdata_fns_.empty()) return false;
    auto find_entry = [&](uint32_t target_rva, RuntimeFunctionEntry& out_e) noexcept -> bool {
        auto it = std::upper_bound(pdata_fns_.begin(), pdata_fns_.end(), target_rva,
                                   [](uint32_t k, const RuntimeFunctionEntry& e) { return k < e.begin_rva; });
        if (it == pdata_fns_.begin()) return false;
        --it;
        if (target_rva >= it->begin_rva && target_rva < it->end_rva) {
            out_e = *it;
            return true;
        }
        return false;
    };

    RuntimeFunctionEntry cur{};
    if (!find_entry(rva, cur)) return false;

    for (int hop = 0; hop < 16; ++hop) {
        if (cur.unwind_rva == 0) break;
        const uint8_t* uh = RvaToPtr(cur.unwind_rva, 4);
        if (!uh) break;
        uint8_t hdr[4]{};
        if (!SafeReadMemory(uh, hdr, 4)) break;
        const uint8_t flags = static_cast<uint8_t>(hdr[0] >> 3);
        if ((flags & 0x04u) == 0) { // UNW_FLAG_CHAININFO == 0x04
            out_begin = cur.begin_rva;
            out_end = cur.end_rva;
            return true;
        }
        const uint32_t count_of_codes = hdr[2];
        const uint32_t chain_off = 4u + ((count_of_codes + 1u) & ~1u) * 2u;
        IMAGE_RUNTIME_FUNCTION_ENTRY parent{};
        const uint8_t* cp = RvaToPtr(cur.unwind_rva + chain_off, sizeof(parent));
        if (!cp || !SafeReadValue(reinterpret_cast<uintptr_t>(cp), parent)) break;
        if (parent.EndAddress <= parent.BeginAddress) break;
        cur.begin_rva = parent.BeginAddress;
        cur.end_rva = parent.EndAddress;
        cur.unwind_rva = parent.UnwindData;
    }

    out_begin = cur.begin_rva;
    out_end = cur.end_rva;
    return out_end > out_begin;
}

} // namespace turbo::sig
