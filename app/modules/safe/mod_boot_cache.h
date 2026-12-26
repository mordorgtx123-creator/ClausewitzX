// SPDX-License-Identifier: MIT
// Pass 4 Strike 1: Persistent Boot Cache (Checksum MD5 pair + Naval Distance archive).
// Strictly clean-room MIT, ZERO hardcoded RVAs, ZERO allocator mixing with hoi4.exe.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace turbo::sig {
class PeView;
}
namespace turbo {
struct RuntimeConfig;
struct ModuleDescriptor;
}

namespace turbo::modules {

struct ChecksumCacheRecord {
    uint32_t magic{0x54424331u};   // 'TBC1'
    uint32_t version{1u};
    uint64_t env_lo{0};
    uint64_t env_hi{0};
    double   orig_calc_ms{0.0};
    uint8_t  md5_pair[216]{};      // Exact unfinalized [CChecksum+0x08 .. +0xE0)
    char     hex32[33]{};
    uint8_t  pad[7]{};
    uint64_t record_hash{0};
};
static_assert(sizeof(ChecksumCacheRecord) == 296u);

struct NavalCacheHeader {
    uint32_t magic{0x54424E31u};   // 'TBN1'
    uint32_t version{1u};
    uint64_t map_lo{0};
    uint64_t map_hi{0};
    uint32_t csum_len{0};
    uint32_t pad{0};
    uint64_t data_len{0};
    double   orig_build_ms{0.0};
    uint64_t header_hash{0};
};
static_assert(sizeof(NavalCacheHeader) == 56u);

uint64_t ComputeChecksumCacheRecordHash(const ChecksumCacheRecord& rec) noexcept;
uint64_t ComputeNavalCacheHeaderHash(const NavalCacheHeader& hdr) noexcept;
bool IsValidHex32(const char* s) noexcept;

bool SaveChecksumCacheFile(const std::wstring& path, const ChecksumCacheRecord& rec) noexcept;
bool LoadChecksumCacheFile(const std::wstring& path, uint64_t expect_env_lo,
                           uint64_t expect_env_hi, ChecksumCacheRecord& out_rec) noexcept;

bool SaveNavalCacheFile(const std::wstring& archive_path, uint64_t map_lo, uint64_t map_hi,
                        const std::wstring& native_csum_path, const std::wstring& native_data_path,
                        double orig_build_ms) noexcept;
bool RestoreNavalCacheFile(const std::wstring& archive_path, uint64_t expect_map_lo, uint64_t expect_map_hi,
                           const std::wstring& native_csum_path, const std::wstring& native_data_path,
                           double& out_orig_build_ms, bool& out_already_current) noexcept;

#if !defined(TURBO_PURE_UNIT_TESTS) || !TURBO_PURE_UNIT_TESTS
bool InitBootCacheHooks(uintptr_t hoi4_base, const sig::PeView& pe,
                        bool want_checksum_cache, bool want_naval_cache) noexcept;
void SetBootCacheEnabled(bool enable_checksum, bool enable_naval) noexcept;
void ShutdownBootCacheHooks() noexcept;
#endif

bool RunBootCacheSelfTest() noexcept;

} // namespace turbo::modules
