// SPDX-License-Identifier: MIT
#pragma once
#include <array>
namespace turbo::ui {
// Dear ImGui DX11 1.91.9 clears HS/DS/CS without restoring them. It also
// does not release returned GS class-instance references. Preserve auxiliary
// stage bindings around an ordinary UI draw without changing the backend.
template<class Context,class Link,class GS,class HS,class DS,class CS>
class ScopedGuiAuxStages {
    static constexpr unsigned max_links=256;
    template<class Shader> struct Saved {
        Shader* shader{};
        std::array<Link*,max_links> links{};
        unsigned count=max_links;
        constexpr unsigned n() const noexcept { return count>max_links ? max_links : count; }
        constexpr ~Saved() {
            for(unsigned i=0;i<n();++i) if(links[i]) links[i]->Release();
            if(shader) shader->Release();
        }
    };
    Context& ctx_;
    Saved<GS> gs_; Saved<HS> hs_; Saved<DS> ds_; Saved<CS> cs_;
    bool detached_gs_{};
public:
    constexpr explicit ScopedGuiAuxStages(Context& ctx):ctx_(ctx) {
        ctx_.GSGetShader(&gs_.shader,gs_.links.data(),&gs_.count);
        ctx_.HSGetShader(&hs_.shader,hs_.links.data(),&hs_.count);
        ctx_.DSGetShader(&ds_.shader,ds_.links.data(),&ds_.count);
        ctx_.CSGetShader(&cs_.shader,cs_.links.data(),&cs_.count);
        // A GS with no class instances is already handled by the stock backend.
        detached_gs_=gs_.shader && gs_.n()!=0;
        if(detached_gs_) ctx_.GSSetShader(nullptr,nullptr,0);
    }
    ScopedGuiAuxStages(const ScopedGuiAuxStages&)=delete;
    ScopedGuiAuxStages& operator=(const ScopedGuiAuxStages&)=delete;
    constexpr ~ScopedGuiAuxStages() {
        if(hs_.shader) ctx_.HSSetShader(hs_.shader,hs_.links.data(),hs_.n());
        if(ds_.shader) ctx_.DSSetShader(ds_.shader,ds_.links.data(),ds_.n());
        if(cs_.shader) ctx_.CSSetShader(cs_.shader,cs_.links.data(),cs_.n());
        if(detached_gs_) ctx_.GSSetShader(gs_.shader,gs_.links.data(),gs_.n());
    }
};
#if defined(TURBO_PURE_UNIT_TESTS) && TURBO_PURE_UNIT_TESTS
// Model ordinary COM Get/Set binding lifetimes, without creating a graphics
// window or touching a game. Bindings themselves get one independent ref.
inline constexpr bool TestUiShaderStateBalance() {
    struct Ref {int refs{}; constexpr void Release(){--refs;}};
    struct Context {
        struct Binding { Ref* shader{}; std::array<Ref*,2> links{}; unsigned count{}; };
        std::array<Binding,4> stages{};
        unsigned sets{};
        static constexpr void assign(Binding& b,Ref* shader, Ref*const* links,unsigned n) {
            if(shader) ++shader->refs;
            for(unsigned i=0;i<n;++i) if(links[i]) ++links[i]->refs;
            if(b.shader)b.shader->Release();
            for(unsigned i=0;i<b.count;++i)if(b.links[i])b.links[i]->Release();
            b.shader=shader;b.count=n;b.links={};
            for(unsigned i=0;i<n;++i)b.links[i]=links[i];
        }
        constexpr void get(unsigned i,Ref** sh,Ref** links,unsigned* n) {
            const auto& b=stages[i]; *sh=b.shader; if(*sh)++(*sh)->refs;
            const auto cap=*n;*n=b.count;
            for(unsigned j=0;j<b.count && j<cap;++j){links[j]=b.links[j]; if(links[j])++links[j]->refs;}
        }
        constexpr void GSGetShader(Ref**s,Ref**l,unsigned*n){get(0,s,l,n);}
        constexpr void HSGetShader(Ref**s,Ref**l,unsigned*n){get(1,s,l,n);}
        constexpr void DSGetShader(Ref**s,Ref**l,unsigned*n){get(2,s,l,n);}
        constexpr void CSGetShader(Ref**s,Ref**l,unsigned*n){get(3,s,l,n);}
        constexpr void GSSetShader(Ref*s,Ref*const*l,unsigned n){++sets;assign(stages[0],s,l,n);}
        constexpr void HSSetShader(Ref*s,Ref*const*l,unsigned n){++sets;assign(stages[1],s,l,n);}
        constexpr void DSSetShader(Ref*s,Ref*const*l,unsigned n){++sets;assign(stages[2],s,l,n);}
        constexpr void CSSetShader(Ref*s,Ref*const*l,unsigned n){++sets;assign(stages[3],s,l,n);}
    };
    using Guard=ScopedGuiAuxStages<Context,Ref,Ref,Ref,Ref,Ref>;
    Context c; std::array<Ref,4> sh{}; std::array<Ref,2> links{};
    Ref* l[]={&links[0],&links[1]};
    for(unsigned i=0;i<4;++i) c.assign(c.stages[i],&sh[i],l,i==2?0:2);
    {
        Guard guard(c); if(c.stages[0].shader || c.stages[0].count)return false;
        // The stock backend clears these three stages and does not restore them.
        c.HSSetShader(nullptr,nullptr,0);c.DSSetShader(nullptr,nullptr,0);c.CSSetShader(nullptr,nullptr,0);
    }
    for(unsigned i=0;i<4;++i) {
        const auto& b=c.stages[i];
        if(sh[i].refs!=1 || b.shader!=&sh[i] || b.count!=(i==2?0u:2u)) return false;
        if(b.count && (b.links[0]!=l[0] || b.links[1]!=l[1]))return false;
    }
    if(links[0].refs!=3 || links[1].refs!=3)return false;
    for(auto& b:c.stages)c.assign(b,nullptr,nullptr,0);
    for(const auto& r:sh)if(r.refs)return false;
    if(links[0].refs || links[1].refs)return false;
    const auto count=c.sets;
    { Guard guard(c); } // no state change at all on an all-unbound pipeline
    return c.sets==count;
}
#endif
}
