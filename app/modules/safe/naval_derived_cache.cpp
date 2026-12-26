// SPDX-License-Identifier: MIT
#include "naval_derived_cache.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#endif

namespace turbo::modules::naval {
namespace {
constexpr std::array<std::uint8_t, 8> kMagic{'T','N','V','L','D','0','2',0};
struct Header {
    std::array<std::uint8_t, 8> magic{};
    Inputs inputs{};
    Digest payload{};
    std::uint64_t size{};
};
static_assert(sizeof(Header) == 144);
bool Present(const Digest& x) noexcept {
    return std::any_of(x.begin(), x.end(), [](auto b) { return b != 0; });
}
bool Complete(const Expected* x) noexcept {
    return x && Present(x->inputs.build_content) && Present(x->inputs.ordered_layers_content)
             && Present(x->inputs.map_content) && Present(x->derived_payload);
}
// This store is local to a dedicated private directory; reject names that can
// address a device, stream, UNC share, parent traversal or an unrelated cwd.
bool LocalBase(const std::wstring& s) noexcept {
    const auto alpha=[](wchar_t c){return (c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z');};
    if(s.size()<4 || s.size()>32650 || !alpha(s[0]) || s[1]!=L':' ||
       (s[2]!=L'\\'&&s[2]!=L'/') || s.find(L'\0')!=s.npos || s.find(L':',2)!=s.npos) return false;
    size_t i=3;
    while(i<s.size()) {
        auto j=s.find_first_of(L"\\/",i); if(j==s.npos)j=s.size();
        if(j==i || (j-i==1 && s[i]==L'.') || (j-i==2 && s[i]==L'.' && s[i+1]==L'.') ||
           s[j-1]==L'.' || s[j-1]==L' ') return false;
        if(j==s.size()) return true;
        i=j+1;
    }
    return false;
}
#ifdef _WIN32
struct File {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit File(HANDLE v) : h(v) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    bool regular() const noexcept {
        BY_HANDLE_FILE_INFORMATION b{};
        return h != INVALID_HANDLE_VALUE && GetFileType(h) == FILE_TYPE_DISK &&
               GetFileInformationByHandle(h,&b) && b.nNumberOfLinks == 1 &&
               !(b.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));
    }
};
bool Sha(std::span<const std::uint8_t> bytes, Digest& out) noexcept {
    if (bytes.size() > std::numeric_limits<ULONG>::max()) return false;
    BCRYPT_ALG_HANDLE alg{}; BCRYPT_HASH_HANDLE hash{};
    if (BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0) < 0) return false;
    const bool ok = BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0) >= 0 &&
          BCryptHashData(hash,const_cast<PUCHAR>(bytes.data()),static_cast<ULONG>(bytes.size()),0) >= 0 &&
          BCryptFinishHash(hash,out.data(),static_cast<ULONG>(out.size()),0) >= 0;
    if(hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}
std::wstring Slot(const std::wstring& base, std::size_t i) {
    return base + L".nav2." + static_cast<wchar_t>(L'0' + i);
}
bool Exact(HANDLE f, void* dst, std::size_t n) noexcept {
    DWORD got = 0;
    return ReadFile(f,dst,static_cast<DWORD>(n),&got,nullptr) && got == n;
}
bool Put(HANDLE f, const void* src, std::size_t n) noexcept {
    DWORD put = 0;
    return WriteFile(f,src,static_cast<DWORD>(n),&put,nullptr) && put == n;
}
enum class Probe { missing, other, match, bad_payload, unreadable };
Probe Read(const std::wstring& path, const Expected& expected, std::vector<std::uint8_t>* data) {
    File f(CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ | FILE_SHARE_DELETE,nullptr,
                       OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(f.h==INVALID_HANDLE_VALUE) {
        const auto e=GetLastError();
        return e==ERROR_FILE_NOT_FOUND || e==ERROR_PATH_NOT_FOUND ? Probe::missing : Probe::unreadable;
    }
    Header h{}; LARGE_INTEGER size{};
    if(!f.regular() || !GetFileSizeEx(f.h,&size) || !Exact(f.h,&h,sizeof h) || h.magic!=kMagic ||
       h.size==0 || h.size>kMaxPayload || size.QuadPart!=static_cast<LONGLONG>(sizeof h+h.size))
        return Probe::unreadable;
    if(!(h.inputs==expected.inputs) || h.payload!=expected.derived_payload) return Probe::other;
    if(data) {
        std::vector<std::uint8_t> tmp(static_cast<std::size_t>(h.size));
        Digest actual{};
        if(!Exact(f.h,tmp.data(),tmp.size()) || !Sha(tmp,actual)) return Probe::unreadable;
        if(actual!=expected.derived_payload) return Probe::bad_payload;
        data->swap(tmp);
    }
    return Probe::match;
}
// One exclusive stage for all four entries. An existing stage (including a
// crash residue) means a miss/no write: never infer ownership from file bytes.
bool Publish(const std::wstring& base,const std::wstring& target,const Header& hdr,bool replace,
             std::span<const std::uint8_t> data) {
    const auto slash=base.find_last_of(L"\\/");
    if (slash==std::wstring::npos || target.size()>32700) return false;
    const auto dir=base.substr(0,slash+1);
    ULARGE_INTEGER free{};
    if(!GetDiskFreeSpaceExW(dir.c_str(),&free,nullptr,nullptr) ||
       free.QuadPart < 256ull*1024*1024+sizeof hdr+data.size()) return false;
    const std::wstring stage=base+L".nav2.part";
    const std::size_t namelen=target.size()*sizeof(wchar_t);
    const auto infolen=std::max(sizeof(FILE_RENAME_INFO),offsetof(FILE_RENAME_INFO,FileName)+namelen+sizeof(wchar_t));
    std::vector<std::uintptr_t> mem((infolen+sizeof(std::uintptr_t)-1)/sizeof(std::uintptr_t));
    auto* ri=reinterpret_cast<FILE_RENAME_INFO*>(mem.data());
    ri->ReplaceIfExists=replace?TRUE:FALSE; ri->RootDirectory=nullptr; ri->FileNameLength=static_cast<DWORD>(namelen);
    std::memcpy(ri->FileName,target.c_str(),namelen+sizeof(wchar_t));
    File f(CreateFileW(stage.c_str(),GENERIC_READ|GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
    if(!f.regular()) return false;
    const bool ok=Put(f.h,&hdr,sizeof hdr) && Put(f.h,data.data(),data.size()) && FlushFileBuffers(f.h) &&
            SetFileInformationByHandle(f.h,FileRenameInfo,ri,static_cast<DWORD>(infolen));
    if(!ok) {
        FILE_DISPOSITION_INFO del{TRUE};
        (void)SetFileInformationByHandle(f.h,FileDispositionInfo,&del,sizeof del);
    }
    return ok;
}
#endif
}
Status Load(const std::wstring& base,const Expected* proof,std::vector<std::uint8_t>& out) noexcept {
    out.clear();
    if(!Complete(proof)) return Status::no_proof;
    if(!LocalBase(base)) return Status::invalid;
#ifdef _WIN32
    try {
        for(std::size_t i=0;i<kSlots;++i)
            if(Read(Slot(base,i),*proof,&out)==Probe::match) return Status::hit;
    } catch(...) {return Status::io_error;}
#else
    (void)base;
#endif
    return Status::miss;
}
Status Store(const std::wstring& base,const Expected* proof,double ms,std::span<const std::uint8_t> data) noexcept {
    if(!std::isfinite(ms) || ms<0) return Status::invalid;
    if(ms<kMinBuildMs) return Status::cheap_native;
    if(!Complete(proof)) return Status::no_proof;
    if(!LocalBase(base)) return Status::invalid;
    if(data.empty()) return Status::invalid;
    if(data.size()>kMaxPayload) return Status::too_large;
#ifdef _WIN32
    try {
        Digest actual{};
        if(!Sha(data,actual) || actual!=proof->derived_payload) return Status::invalid;
        std::size_t free_slot=kSlots, repair_slot=kSlots;
        bool replace=false;
        for(std::size_t i=0;i<kSlots;++i) {
            std::vector<std::uint8_t> old;
            const auto v=Read(Slot(base,i),*proof,&old);
            if(v==Probe::match) return Status::unchanged;
            if(v==Probe::missing && free_slot==kSlots) free_slot=i;
            if(v==Probe::bad_payload && repair_slot==kSlots) repair_slot=i;
        }
        if(repair_slot!=kSlots) {free_slot=repair_slot;replace=true;}
        // Under pressure evict only one of our four *recognized* entries.
        // Foreign/reparse/unreadable files are never removed to make room.
        if(free_slot==kSlots) {
            const std::size_t home=actual[0]%kSlots;
            for(std::size_t n=0;n<kSlots;++n) {
                const auto i=(home+n)%kSlots;
                const auto p=Read(Slot(base,i),*proof,nullptr);
                if(p==Probe::other || p==Probe::match) {free_slot=i;replace=true;break;}
            }
        }
        if(free_slot==kSlots) return Status::io_error;
        const Header h{kMagic,proof->inputs,actual,data.size()};
        return Publish(base,Slot(base,free_slot),h,replace,data) ? Status::stored : Status::io_error;
    } catch(...) {return Status::io_error;}
#else
    (void)base; return Status::io_error;
#endif
}
bool SelfTest(const std::wstring& dir) noexcept {
#ifndef _WIN32
    (void)dir; return false;
#else
    try {
        const auto base=dir+L"\\scratch";
        if(!LocalBase(base)) return false;
        const auto vacant=[](const std::wstring& p) noexcept {
            if(GetFileAttributesW(p.c_str())!=INVALID_FILE_ATTRIBUTES) return false;
            return GetLastError()==ERROR_FILE_NOT_FOUND; // never clean up pre-existing/uncertain paths
        };
        for(std::size_t i=0;i<kSlots;++i) if(!vacant(Slot(base,i))) return false;
        if(!vacant(base+L".nav2.part")) return false;
        struct Clean {
            const std::wstring& base;
            ~Clean() {
                try { for(std::size_t i=0;i<kSlots;++i) DeleteFileW(Slot(base,i).c_str());
                      DeleteFileW((base+L".nav2.part").c_str()); } catch(...) {}
            }
        } clean{base};  // dir was exclusively created by this run.
        std::vector<std::uint8_t> in(1024u*1024u,0xa7u),out{1u};
        Expected a{}; a.inputs.build_content.fill(1); a.inputs.ordered_layers_content.fill(2);
        a.inputs.map_content.fill(3); if(!Sha(in,a.derived_payload)) return false;
        const std::wstring nulbase=base+std::wstring(1,L'\0')+L"ignored";
        if(Load(L"relative",&a,out)!=Status::invalid || Store(nulbase,&a,2500.,in)!=Status::invalid) return false;
        // The large source is really present, but cheap/legacy/incomplete starts do no disk writes.
        if (Store(base,&a,34.0,in)!=Status::cheap_native ||
            Store(base,nullptr,2300.0,in)!=Status::no_proof ||
            Load(base,nullptr,out)!=Status::no_proof || !out.empty()) return false;
        for(std::size_t i=0;i<kSlots;++i)
            if(GetFileAttributesW(Slot(base,i).c_str())!=INVALID_FILE_ATTRIBUTES) return false;
        if(GetFileAttributesW((base+L".nav2.part").c_str())!=INVALID_FILE_ATTRIBUTES) return false;
        if(Store(base,&a,2500.,in)!=Status::stored || Load(base,&a,out)!=Status::hit || out!=in ||
           Store(base,&a,2500.,in)!=Status::unchanged) return false;
        Expected b=a; b.inputs.ordered_layers_content[7]^=1; // changed, reordered or replaced layer
        if(Load(base,&b,out)!=Status::miss || !out.empty() || Store(base,&b,2500.,in)!=Status::stored ||
           Load(base,&a,out)!=Status::hit || Load(base,&b,out)!=Status::hit) return false;
        auto stale=a; stale.inputs.build_content[31]^=1;
        if(Load(base,&stale,out)!=Status::miss) return false;
        stale=a;stale.inputs.map_content[31]^=1;
        if(Load(base,&stale,out)!=Status::miss) return false;
        stale=a; stale.derived_payload[0]^=1;
        if(Load(base,&stale,out)!=Status::miss || Store(base,&stale,2500.,in)!=Status::invalid) return false;
        stale=a; stale.inputs.map_content={};
        if(Load(base,&stale,out)!=Status::no_proof || Store(base,&stale,2500.,in)!=Status::no_proof) return false;
        const auto p=Slot(base,0);
        { File f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
          LARGE_INTEGER off{};off.QuadPart=sizeof(Header)+3;
          const unsigned char changed=0x5c;
          if(!f.regular() || !SetFilePointerEx(f.h,off,nullptr,FILE_BEGIN) || !Put(f.h,&changed,1)) return false; }
        if(Load(base,&a,out)!=Status::miss || !out.empty() || Load(base,&b,out)!=Status::hit ||
           Store(base,&a,2500.,in)!=Status::stored || Load(base,&a,out)!=Status::hit || out!=in) return false;
        { File f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT,nullptr));
          LARGE_INTEGER end{}; const unsigned char x=0;
          if(!f.regular() || !SetFilePointerEx(f.h,end,nullptr,FILE_END) || !Put(f.h,&x,1)) return false; }
        if(Load(base,&a,out)!=Status::miss || !out.empty()) return false;
        if(!DeleteFileW(p.c_str())) return false;
        for(unsigned n=4;n<11;++n) { auto c=a; c.inputs.map_content[0]=static_cast<std::uint8_t>(n);
            if(Store(base,&c,2000.,in)!=Status::stored || Load(base,&c,out)!=Status::hit || out!=in) return false; }
        std::uint64_t total=0;
        for(std::size_t i=0;i<kSlots;++i) {
            WIN32_FILE_ATTRIBUTE_DATA st{};
            if(!GetFileAttributesExW(Slot(base,i).c_str(),GetFileExInfoStandard,&st)) return false;
            total+=(static_cast<std::uint64_t>(st.nFileSizeHigh)<<32)|st.nFileSizeLow;
        }
        return total==kSlots*(sizeof(Header)+in.size()) &&
               GetFileAttributesW((base+L".nav2.part").c_str())==INVALID_FILE_ATTRIBUTES;
    } catch(...) {return false;}
#endif
}
} // namespace turbo::modules::naval
