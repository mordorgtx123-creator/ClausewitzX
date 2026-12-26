#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace turbo::sig {

struct PeSection {
    char name[9]{};
    uint32_t va = 0;
    uint32_t vsize = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;
    const uint8_t* ptr = nullptr;

    uint32_t SpanSize() const noexcept { return vsize ? vsize : raw_size; }
    bool ContainsRva(uint32_t rva, size_t len = 1) const noexcept {
        if (!ptr || rva < va) return false;
        const uint32_t off = rva - va;
        const uint32_t span = SpanSize();
        return off <= span && len <= static_cast<size_t>(span - off);
    }
};

struct RuntimeFunctionEntry {
    uint32_t begin_rva = 0;
    uint32_t end_rva = 0;
    uint32_t unwind_rva = 0;
};

struct PeIdentity {
    uint32_t timestamp = 0;
    uint32_t size_of_image = 0;
    uint32_t checksum = 0;
    std::string file_version;
    std::array<uint8_t, 32> sha256{};
    std::string sha256_hex;
};

class PeView {
public:
    bool InitFromModule(uintptr_t module_base, const std::wstring& exe_path = L"");

    bool IsValid() const noexcept { return valid_; }
    uintptr_t Base() const noexcept { return base_; }
    uint64_t ImageBase() const noexcept { return image_base_; }
    const PeIdentity& Identity() const noexcept { return identity_; }

    const PeSection& Text() const noexcept { return text_; }
    const PeSection& Rdata() const noexcept { return rdata_; }
    const PeSection& Data() const noexcept { return data_; }

    bool IsTextRva(uint32_t rva, size_t len = 1) const noexcept { return text_.ContainsRva(rva, len); }
    bool IsRdataRva(uint32_t rva, size_t len = 1) const noexcept { return rdata_.ContainsRva(rva, len); }
    bool IsDataRva(uint32_t rva, size_t len = 1) const noexcept { return data_.ContainsRva(rva, len); }

    const uint8_t* RvaToPtr(uint32_t rva, size_t len = 1) const noexcept;
    bool ReadU32(uint32_t rva, uint32_t& out) const noexcept;
    bool ReadU64(uint32_t rva, uint64_t& out) const noexcept;
    bool ReadPtrRva(uint32_t rva, uint32_t& out_rva) const noexcept;

    uint32_t ResolveIatSlotRva(const char* dll_name_ci, const char* func_name) const;
    uint32_t ResolveExportRva(const char* func_name) const;
    bool LookupFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const noexcept;
    bool LookupRootFunction(uint32_t rva, uint32_t& out_begin, uint32_t& out_end) const noexcept;

    // Static helpers for FileVersion & SHA-256 on disk files
    static std::string QueryFileVersion(const std::wstring& path);
    static bool ComputeFileSha256(const std::wstring& path, std::array<uint8_t, 32>& out_hash, std::string& out_hex);
    static bool ComputeBufferSha256(const void* data, size_t len, std::array<uint8_t, 32>& out_hash, std::string& out_hex);

private:
    bool valid_ = false;
    uintptr_t base_ = 0;
    uint64_t image_base_ = 0;
    uint32_t import_dir_rva_ = 0;
    uint32_t import_dir_sz_ = 0;
    uint32_t export_dir_rva_ = 0;
    uint32_t export_dir_sz_ = 0;
    PeIdentity identity_;
    PeSection text_;
    PeSection rdata_;
    PeSection data_;
    PeSection pdata_;
    std::vector<PeSection> sections_;
    std::vector<RuntimeFunctionEntry> pdata_fns_;
};

} // namespace turbo::sig
