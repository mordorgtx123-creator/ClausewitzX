#pragma once
#include "pe_view.h"
#include <cstdint>
#include <string>
#include <vector>

namespace turbo::sig {

// Scans a byte slice using a byte pattern + mask (1=exact, 0=wildcard).
// Returns unique match offset relative to base_rva (0 if not found or ambiguous >1 match).
uint32_t FindUniquePattern(const PeView& pe,
                           const uint8_t* pat,
                           const uint8_t* mask,
                           size_t len);

// Finds a unique NUL-terminated (or substring) ASCII string in .rdata and returns its RVA (0 if missing/ambiguous).
uint32_t FindUniqueStringRdata(const PeView& pe, const char* str, bool require_nul = true);

// Finds the unique function in .text referencing target_rva via RIP-relative LEA/MOV (0 if missing/ambiguous).
uint32_t FindUniqueRipDataXrefFn(const PeView& pe, uint32_t target_rva);

// Finds the unique function in .text directly calling target_rva via rel32 CALL (0 if missing/ambiguous).
uint32_t FindUniqueCallXrefCallerFn(const PeView& pe, uint32_t target_rva);

// Finds the unique function containing a unique string reference.
uint32_t ResolveUniqueStringFn(const PeView& pe, const char* str, bool require_nul = true);

// Resolves MSVC x64 RTTI vtable RVA by mangled TypeDescriptor name (e.g. ".?AVCInGameIdler@@").
uint32_t ResolveRttiVtableRva(const PeView& pe, const char* mangled_name);

// Reads vtable slot pointer as RVA.
bool ReadVtableSlotRva(const PeView& pe, uint32_t vtable_rva, uint32_t slot_index, uint32_t& out_fn_rva);

// Binary signature cache keyed strictly on TimeDateStamp + SizeOfImage + FileVersion + SHA-256 + schema_hash.
struct SigCacheHeader {
    uint32_t magic = 0x34494F54u; // "TOI4"
    uint32_t version = 3;
    uint32_t timestamp = 0;
    uint32_t size_of_image = 0;
    uint64_t schema_hash = 0;
    uint8_t sha256[32]{};
    char file_version[32]{};
    uint32_t payload_size = 0;
    uint32_t reserved = 0;
};

bool SaveSigCache(const std::wstring& path, const PeIdentity& id, uint64_t schema_hash,
                  const void* payload, uint32_t payload_size);

bool LoadSigCache(const std::wstring& path, const PeIdentity& id, uint64_t schema_hash,
                  void* out_payload, uint32_t expected_payload_size);

} // namespace turbo::sig
