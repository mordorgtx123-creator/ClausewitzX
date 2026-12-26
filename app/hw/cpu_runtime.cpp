// SPDX-License-Identifier: MIT
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "cpu_policy.h"
#include <algorithm>
#include <bit>
#include <cstring>
#include <atomic>
#include <string_view>
#include <vector>
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif

namespace turbo::hw {
namespace {
void Id(unsigned leaf,unsigned (&v)[4]) noexcept {
#if defined(_MSC_VER)
    int x[4];__cpuidex(x,static_cast<int>(leaf),0);std::memcpy(v,x,sizeof(x));
#else
    __cpuid_count(leaf,0,v[0],v[1],v[2],v[3]);
#endif
}
void ReadCpuBits(CpuObservation& o) noexcept {
    unsigned v[4]{};Id(0,v);const unsigned max=v[0];
    const bool amd=v[1]==0x68747541u&&v[3]==0x69746e65u&&v[2]==0x444d4163u;
    if(max>=1){Id(1,v);o.has_pclmul=(v[2]&(1u<<1))!=0;}
    Id(0x80000000u,v);
    if(amd&&v[0]>=0x80000004u) {
        char brand[49]{};for(unsigned i=0;i<3;++i){Id(0x80000002u+i,v);std::memcpy(brand+16*i,v,16);}
        o.topology.amd_x3d=std::string_view(brand).find("X3D")!=std::string_view::npos;
    }
}
struct Part{std::uint32_t id;WORD group;std::uint64_t mask;BYTE eff;};
bool Topology(CpuObservation& o) {
    DWORD size=0;GetLogicalProcessorInformationEx(RelationAll,nullptr,&size);
    std::vector<std::byte> buf;
    bool ok=false;
    for(unsigned attempt=0;attempt<4&&size&&size<=16u*1024u*1024u;++attempt){
        buf.resize(size);if(GetLogicalProcessorInformationEx(RelationAll,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),&size)){ok=true;break;}
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER)return false;
    }
    if(!ok||size>buf.size())return false;
    using R=SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX;
    std::vector<Part> cores,domains,nodes;std::vector<DWORD> node_ids;
    std::uint32_t phys=0,logical=0,domain_count=0;BYTE max_eff=0;bool smt=false;
    for(std::size_t pos=0;pos<size;){
        constexpr std::size_t head=offsetof(R,Processor);
        if(size-pos<head)return false;
        R rec{};std::memcpy(&rec,buf.data()+pos,head);
        if(rec.Size<head||rec.Size>size-pos)return false;
        std::memcpy(&rec,buf.data()+pos,std::min<std::size_t>(rec.Size,sizeof(rec)));
        auto parts=[&](std::size_t off,std::size_t n,std::uint32_t id,BYTE eff,
                       std::vector<Part>& target,bool count)->bool{
            if(!n||off>rec.Size||n>(rec.Size-off)/sizeof(GROUP_AFFINITY))return false;
            for(std::size_t i=0;i<n;++i){GROUP_AFFINITY g{};
                std::memcpy(&g,buf.data()+pos+off+i*sizeof(g),sizeof(g));
                if(g.Mask){target.push_back({id,g.Group,static_cast<std::uint64_t>(g.Mask),eff});
                    if(count)logical+=std::popcount(static_cast<std::uint64_t>(g.Mask));}
            }return true;
        };
        if(rec.Relationship==RelationProcessorCore){
            const auto& c=rec.Processor;
            if(!parts(head+offsetof(PROCESSOR_RELATIONSHIP,GroupMask),c.GroupCount,phys,c.EfficiencyClass,cores,true))return false;
            ++phys;max_eff=std::max(max_eff,c.EfficiencyClass);smt|=(c.Flags&LTP_PC_SMT)!=0;
        }else if(rec.Relationship==RelationCache){
            const auto& c=rec.Cache;const auto kb=c.CacheSize/1024u;
            if(c.Type==CacheUnified||c.Type==CacheData){
                if(c.Level==1)o.l1d_kb=std::max<std::uint32_t>(o.l1d_kb,kb);
                else if(c.Level==2)o.l2_kb=std::max<std::uint32_t>(o.l2_kb,kb);
                else if(c.Level==3){
                    o.topology.l3_kb=std::max<std::uint32_t>(o.topology.l3_kb,kb);
                    // Legacy Windows reports zero in the reserved GroupCount slot.
                    if(!parts(head+offsetof(CACHE_RELATIONSHIP,GroupMask),std::max<WORD>(1,c.GroupCount),domain_count,0,domains,false))return false;
                    ++domain_count;
                }
            }
        }else if(rec.Relationship==RelationNumaNode || static_cast<unsigned>(rec.Relationship)==6u){
            const auto& n=rec.NumaNode;
            if(std::find(node_ids.begin(),node_ids.end(),n.NodeNumber)==node_ids.end())node_ids.push_back(n.NodeNumber);
            if(!parts(head+offsetof(NUMA_NODE_RELATIONSHIP,GroupMask),std::max<WORD>(1,n.GroupCount),n.NodeNumber,0,nodes,false))return false;
        }
        pos+=rec.Size;
    }
    if(!phys||!logical||cores.empty())return false;
    auto& t=o.topology;t.physical=phys;t.logical=logical;t.l3_domains=domain_count;t.numa_nodes=static_cast<std::uint32_t>(node_ids.size());
    WORD group=0xffff;for(const auto& c:cores)if(c.eff==max_eff)group=std::min(group,c.group);
    t.preferred_group=group;std::vector<bool> is_p(phys,false),on_domain(phys,false);
    for(const auto& c:cores){if(c.eff==max_eff)is_p[c.id]=true;
        if(c.group==group)(c.eff==max_eff?t.p_mask:t.e_mask)|=c.mask;}
    t.p_cores=static_cast<std::uint32_t>(std::count(is_p.begin(),is_p.end(),true));t.e_cores=phys-t.p_cores;
    const auto& candidates=domains.empty()?nodes:domains;
    const Part* first=nullptr;
    for(const auto& part:candidates)if(part.group==group&&(!first||std::countr_zero(part.mask)<std::countr_zero(first->mask)))first=&part;
    if(first){
        for(const auto& part:candidates)if(part.id==first->id&&part.group==group)t.first_domain_mask|=part.mask;
        for(const auto& c:cores)if(c.group==group&&(c.mask&t.first_domain_mask))on_domain[c.id]=true;
        t.first_domain_cores=static_cast<std::uint32_t>(std::count(on_domain.begin(),on_domain.end(),true));
    }
    o.has_smt=smt||logical>phys;o.topology_reported=true;return true;
}
}
CpuObservation ObserveLocalCpu() noexcept {
    CpuObservation result{};ReadCpuBits(result);
    try {auto trial=result;if(Topology(trial))return trial;} catch(...) {}
    SYSTEM_INFO si{};GetSystemInfo(&si);result.topology.logical=si.dwNumberOfProcessors;
    // Do not invent physical core count, class or a group mask if enumeration failed.
    return result;
}
static std::uint64_t SignatureOfSurvey(const CpuObservation& obs) noexcept {
    if(!HasObservedCpuTopology(obs))return 0;
    const auto& t=obs.topology;std::uint64_t h=14695981039346656037ull;
    const auto mix=[&](std::uint64_t x){for(unsigned n=0;n<8;++n){h^=static_cast<unsigned char>(x);h*=1099511628211ull;x>>=8;}};
    unsigned v[4]{};Id(0,v);mix(v[1]);mix(v[3]);mix(v[2]);Id(0x80000000u,v);
    if(v[0]>=0x80000004u)for(unsigned i=0;i<3;++i){Id(0x80000002u+i,v);for(auto word:v)mix(word);}
    // OS family/model/stepping and common OS-visible ISA are stable across current
    // worker migration. Do not mix the leaf-1 APIC ID, clocks, loads or memory usage.
    SYSTEM_INFO si{};GetNativeSystemInfo(&si);mix(si.wProcessorLevel);mix(si.wProcessorRevision);
    mix(IsProcessorFeaturePresent(PF_SSE4_2_INSTRUCTIONS_AVAILABLE)!=0);
    mix(IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE)!=0);
    mix(IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE)!=0);
    mix(2);mix(t.physical);mix(t.logical);mix(t.p_cores);mix(t.e_cores);mix(t.l3_domains);mix(t.numa_nodes);
    mix(t.l3_kb);mix(t.first_domain_cores);mix(t.preferred_group);mix(t.p_mask);mix(t.e_mask);mix(t.first_domain_mask);
    mix(obs.l1d_kb);mix(obs.l2_kb);mix(obs.has_pclmul);mix(t.amd_x3d);return h?h:1;
}
StartupCpuIdentity ReadStartupCpuIdentity() noexcept {
    StartupCpuIdentity out{};
    out.observation=ObserveLocalCpu();
    out.signature=SignatureOfSurvey(out.observation); // same v2 key as the stand-alone guard
    if(out.signature)out.policy=ClassifyCpu(out.observation.topology);
    return out;
}
std::uint64_t CpuHardwareSignature() noexcept {return ReadStartupCpuIdentity().signature;}

ScopeResult RunOwnThreadWithPreference(const CpuPolicy& p,void(*work)(void*) noexcept,void* context) noexcept {
    if(!work)return ScopeResult::NotApplied;
    // On newer multi-group Windows the default may span all groups. A single
    // saved GROUP_AFFINITY cannot restore that unrestricted original state.
    if(GetActiveProcessorGroupCount()!=1){work(context);return ScopeResult::NotApplied;}
    const HANDLE thread=GetCurrentThread();
    GROUP_AFFINITY current{},desired{},prior{};
    DWORD_PTR process_mask=0,system_mask=0;
    if(!p.preferred_mask||!GetThreadGroupAffinity(thread,&current)||current.Group!=p.preferred_group||
       !GetProcessAffinityMask(GetCurrentProcess(),&process_mask,&system_mask)){
        work(context);return ScopeResult::NotApplied;
    }
    desired.Group=current.Group;
    desired.Mask=static_cast<KAFFINITY>(PreferredAffinitySubset(current.Mask,process_mask,p.preferred_mask));
    if(!desired.Mask||desired.Mask==current.Mask||!SetThreadGroupAffinity(thread,&desired,&prior)){
        work(context);return ScopeResult::NotApplied;
    }
    work(context);
    GROUP_AFFINITY after{};
    if(!GetThreadGroupAffinity(thread,&after)||after.Group!=desired.Group||after.Mask!=desired.Mask)
        return ScopeResult::RestoreFailed; // do not overwrite a newer explicit preference
    return SetThreadGroupAffinity(thread,&prior,nullptr)?ScopeResult::AppliedRestored:ScopeResult::RestoreFailed;
}
ScopeResult RunOwnProcessWithoutEcoQos(void(*work)(void*) noexcept,void* context) noexcept {
    if(!work)return ScopeResult::NotApplied;
    static std::atomic_flag active=ATOMIC_FLAG_INIT;
    if(active.test_and_set(std::memory_order_acquire)){work(context);return ScopeResult::NotApplied;}
    struct Guard{std::atomic_flag& flag;~Guard(){flag.clear(std::memory_order_release);}} guard{active};
    using Get=BOOL(WINAPI*)(HANDLE,PROCESS_INFORMATION_CLASS,LPVOID,DWORD);
    using Set=BOOL(WINAPI*)(HANDLE,PROCESS_INFORMATION_CLASS,LPVOID,DWORD);
    const HMODULE k=GetModuleHandleW(L"kernel32.dll");
    const auto get=k?reinterpret_cast<Get>(reinterpret_cast<void*>(GetProcAddress(k,"GetProcessInformation"))):nullptr;
    const auto set=k?reinterpret_cast<Set>(reinterpret_cast<void*>(GetProcAddress(k,"SetProcessInformation"))):nullptr;
    PROCESS_POWER_THROTTLING_STATE old{};old.Version=PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    const HANDLE proc=GetCurrentProcess();constexpr ULONG bit=PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    if(!get||!set||!get(proc,ProcessPowerThrottling,&old,sizeof(old))){work(context);return ScopeResult::NotApplied;}
    if((old.ControlMask&bit)&&!(old.StateMask&bit)){work(context);return ScopeResult::NotApplied;}
    auto desired=old;desired.ControlMask|=bit;desired.StateMask&=~bit;
    if(!set(proc,ProcessPowerThrottling,&desired,sizeof(desired))){work(context);return ScopeResult::NotApplied;}
    work(context);
    PROCESS_POWER_THROTTLING_STATE restore{};restore.Version=PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    if(!get(proc,ProcessPowerThrottling,&restore,sizeof(restore)))return ScopeResult::RestoreFailed;
    if(((restore.ControlMask^desired.ControlMask)|(restore.StateMask^desired.StateMask))&bit)
        return ScopeResult::RestoreFailed; // leave a newer policy intact
    restore.ControlMask=(restore.ControlMask&~bit)|(old.ControlMask&bit);restore.StateMask=(restore.StateMask&~bit)|(old.StateMask&bit);
    return set(proc,ProcessPowerThrottling,&restore,sizeof(restore))?ScopeResult::AppliedRestored:ScopeResult::RestoreFailed;
}

namespace {
std::atomic<bool> g_ecoqos_overridden{false};
std::atomic<std::uint32_t> g_ecoqos_owners{0u};
PROCESS_POWER_THROTTLING_STATE g_ecoqos_saved{};
}

bool DisableProcessEcoQosDynamic() noexcept {
    using GetFn = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
    using SetFn = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
    if (g_ecoqos_overridden.load(std::memory_order_acquire)) return true;
    const HMODULE k = GetModuleHandleW(L"kernel32.dll");
    if (!k) return false;
    const auto get = reinterpret_cast<GetFn>(reinterpret_cast<void*>(GetProcAddress(k, "GetProcessInformation")));
    const auto set = reinterpret_cast<SetFn>(reinterpret_cast<void*>(GetProcAddress(k, "SetProcessInformation")));
    if (!get || !set) return false;
    PROCESS_POWER_THROTTLING_STATE old{};
    old.Version = PROCESS_POWER_THROTTLING_CURRENT_VERSION;
    const HANDLE proc = GetCurrentProcess();
    constexpr ULONG bit = PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
    if (!get(proc, ProcessPowerThrottling, &old, sizeof(old))) return false;
    if ((old.ControlMask & bit) && !(old.StateMask & bit)) return true; // already disabled
    auto desired = old;
    desired.ControlMask |= bit;
    desired.StateMask &= ~bit;
    if (!set(proc, ProcessPowerThrottling, &desired, sizeof(desired))) return false;
    g_ecoqos_saved = old;
    g_ecoqos_overridden.store(true, std::memory_order_release);
    return true;
}

bool RestoreProcessEcoQosDynamic() noexcept {
    using SetFn = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
    if (!g_ecoqos_overridden.exchange(false, std::memory_order_acq_rel)) return true;
    const HMODULE k = GetModuleHandleW(L"kernel32.dll");
    if (!k) return false;
    const auto set = reinterpret_cast<SetFn>(reinterpret_cast<void*>(GetProcAddress(k, "SetProcessInformation")));
    if (!set) return false;
    return set(GetCurrentProcess(), ProcessPowerThrottling, &g_ecoqos_saved, sizeof(g_ecoqos_saved)) != FALSE;
}

bool SetEcoQosDisableRequest(EcoQosOwner owner, bool want_disabled) noexcept {
    const std::uint32_t bit = static_cast<std::uint32_t>(owner);
    if (want_disabled) {
        g_ecoqos_owners.fetch_or(bit, std::memory_order_acq_rel);
        return DisableProcessEcoQosDynamic();
    }
    const std::uint32_t remaining = g_ecoqos_owners.fetch_and(~bit, std::memory_order_acq_rel) & ~bit;
    if (remaining == 0u) {
        return RestoreProcessEcoQosDynamic();
    }
    return true;
}
} // namespace turbo::hw
