// SPDX-License-Identifier: MIT
#include "auto_repair.h"
#include "json_mini.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <limits>
#include <set>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace turbo::health {
namespace fs=std::filesystem;
using J=json::Value;
namespace {
constexpr std::size_t kMaxBytes=1024u*1024u;
constexpr std::string_view kSafe="{\"preset\":\"vanilla_bypass\",\"bench_recording\":false,\"module_overrides\":{}}\n";
std::mutex repair_gate,publication_gate;
std::atomic<uint64_t> serial{0};
// All project-side Windows publishers (incl. PowerShell) serialize just the final
// check/publication in this logon session. No lock file or game-thread polling.
// Unrelated editors do not participate. Their last-moment renames are not a CAS.
class PublicationLease {
#ifdef _WIN32
    HANDLE mutex_{CreateMutexW(nullptr,FALSE,L"Local\\ClausewitzX.StatePublication.v1")};
    bool owned_{};
public:
    PublicationLease() noexcept {
        if(mutex_){
            const auto wait=WaitForSingleObject(mutex_,1500);
            owned_=wait==WAIT_OBJECT_0||wait==WAIT_ABANDONED;
        }
    }
    ~PublicationLease(){if(owned_)ReleaseMutex(mutex_);if(mutex_)CloseHandle(mutex_);}
    explicit operator bool() const noexcept {return owned_;}
#else
public:
    explicit operator bool() const noexcept {return true;} // process-local publication_gate
#endif
    PublicationLease(const PublicationLease&)=delete;
    PublicationLease& operator=(const PublicationLease&)=delete;
#ifndef _WIN32
    PublicationLease()=default;
#endif
};
std::string Stamp(){
    const auto t=std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return std::to_string(t)+"_"+std::to_string(serial.fetch_add(1,std::memory_order_relaxed));
}
bool AllowedTarget(const fs::path& p,bool& exists){
    if(p.empty() || !p.has_filename() || p.native().find(fs::path::value_type{})!=fs::path::string_type::npos) return false;
    std::error_code e; const auto s=fs::symlink_status(p,e);
    if(e && e!=std::errc::no_such_file_or_directory) return false;
    exists=fs::exists(s); return !exists||fs::is_regular_file(s);
}
#ifdef _WIN32
// Keep the identity of a newly created file continuously, including across the
// publication lease. Never delete or rename a staging *pathname* after close.
class OwnedStateFile {
    HANDLE h_=INVALID_HANDLE_VALUE;
    bool keep_=false;
public:
    explicit OwnedStateFile(const fs::path& path) noexcept
        :h_(CreateFileW(path.c_str(),GENERIC_WRITE|DELETE,0,nullptr,CREATE_NEW,
                        FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr)){}
    OwnedStateFile(const OwnedStateFile&)=delete;
    OwnedStateFile& operator=(const OwnedStateFile&)=delete;
    ~OwnedStateFile(){
        if(h_==INVALID_HANDLE_VALUE)return;
        if(!keep_){
            FILE_DISPOSITION_INFO discard{TRUE};
            (void)SetFileInformationByHandle(h_,FileDispositionInfo,&discard,sizeof(discard));
        }
        CloseHandle(h_);
    }
    bool Stage(std::string_view bytes) const noexcept {
        if(h_==INVALID_HANDLE_VALUE||bytes.size()>kMaxBytes)return false;
        DWORD out=0;
        return WriteFile(h_,bytes.empty()?"":bytes.data(),static_cast<DWORD>(bytes.size()),&out,nullptr)!=0 &&
               out==bytes.size() && FlushFileBuffers(h_)!=0;
    }
    void Keep() noexcept {keep_=true;}
    bool Rename(const fs::path& target,bool replace){
        // FILE_RENAME_INFO expects a full target name when RootDirectory=null.
        // Leave an explicit wide NUL outside the length for Windows compatibility.
        const auto& name=target.native();
        if(name.empty()||name.size()>32700||!target.is_absolute())return false;
        const auto n=name.size()*sizeof(wchar_t);
        const auto len=std::max(sizeof(FILE_RENAME_INFO),offsetof(FILE_RENAME_INFO,FileName)+n+sizeof(wchar_t));
        std::vector<std::uintptr_t> mem((len+sizeof(std::uintptr_t)-1)/sizeof(std::uintptr_t));
        auto* ri=reinterpret_cast<FILE_RENAME_INFO*>(mem.data());
        ri->ReplaceIfExists=replace?TRUE:FALSE;
        ri->RootDirectory=nullptr;ri->FileNameLength=static_cast<DWORD>(n);
        std::memcpy(ri->FileName,name.c_str(),n+sizeof(wchar_t));
        if(!SetFileInformationByHandle(h_,FileRenameInfo,ri,static_cast<DWORD>(len)))return false;
        Keep();return true;
    }
};
#endif
bool Exclusive(const fs::path& p,std::string_view bytes){
#ifdef _WIN32
    OwnedStateFile f(p);
    if(!f.Stage(bytes))return false;
    f.Keep();return true;
#else
    const int f=::open(p.c_str(),O_CREAT|O_EXCL|O_WRONLY,0600);
    if(f<0) return false;
    std::size_t done=0;
    while(done<bytes.size()){auto n=::write(f,bytes.data()+done,bytes.size()-done);if(n<=0)break;done+=static_cast<std::size_t>(n);}
    bool ok=done==bytes.size() && ::fsync(f)==0;
    if(::close(f)!=0)ok=false;
    if(!ok){std::error_code e; fs::remove(p,e);}
    return ok;
#endif
}
bool Utf8(std::string_view s){
    for(std::size_t i=0;i<s.size();){
        unsigned c=static_cast<unsigned char>(s[i++]); if(c<128)continue;
        unsigned rest=0,min=0;
        if(c>=0xc2&&c<=0xdf){rest=1;min=0x80;c&=31;}
        else if(c>=0xe0&&c<=0xef){rest=2;min=0x800;c&=15;}
        else if(c>=0xf0&&c<=0xf4){rest=3;min=0x10000;c&=7;}
        else return false;
        if(rest>s.size()-i)return false;
        while(rest--){unsigned b=static_cast<unsigned char>(s[i++]);if((b&0xc0)!=0x80)return false;c=(c<<6)|(b&63);}
        if(c<min||c>0x10ffff||(c>=0xd800&&c<=0xdfff))return false;
    }
    return true;
}
bool Token(std::string_view s,std::size_t max=96){
    if(s.empty()||s.size()>max)return false;
    return std::all_of(s.begin(),s.end(),[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||
        (c>='0'&&c<='9')||c=='-'||c=='_'||c=='.';});
}
bool HardwareOk(const std::string& s){return !s.empty()&&s.size()<=512&&Utf8(s)&&s.find('\0')==s.npos;}
struct Field{std::string key;std::size_t begin,end;};
// Strict lexical validation plus original top-level byte ranges: repairing one
// setting must not round an unknown floating point field or rewrite Unicode.
class Scanner {
public:
    explicit Scanner(std::string_view v):s(v){}
    bool Object(std::vector<Field>& fields){ws();if(!Utf8(s)||!take('{')||!obj(0,&fields))return false;ws();return i==s.size();}
private:
    std::string_view s;std::size_t i=0;
    char peek() const{return i<s.size()?s[i]:'\0';}
    bool take(char c){if(i<s.size()&&s[i]==c){++i;return true;}return false;}
    void ws(){while(i<s.size()&&(s[i]==' '||s[i]=='\t'||s[i]=='\r'||s[i]=='\n'))++i;}
    static bool digit(char c){return c>='0'&&c<='9';}
    int hex4(){int n=0;for(int j=0;j<4;++j){if(i>=s.size())return -1;char c=s[i++];
        int h=digit(c)?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
        if(h<0)return -1;
        n=(n<<4)|h;}return n;}
    bool str(){
        if(!take('"'))return false;
        while(i<s.size()){
            char c=s[i++];if(c=='"')return true;
            if(static_cast<unsigned char>(c)<32)return false;
            if(c!='\\')continue;
            if(i==s.size())return false;
            c=s[i++];if(c=='u'){const int h=hex4();if(h<0||(h>=0xdc00&&h<=0xdfff))return false;
                if(h>=0xd800&&h<=0xdbff){if(!take('\\')||!take('u'))return false;const int l=hex4();if(l<0xdc00||l>0xdfff)return false;}
            } else if(std::string_view("\"\\/bfnrt").find(c)==s.npos)return false;
        }return false;
    }
    bool number(){
        take('-'); if(!take('0')){if(peek()<'1'||peek()>'9')return false;while(digit(peek()))++i;}
        if(take('.')){if(!digit(peek()))return false;while(digit(peek()))++i;}
        if(take('e')||take('E')){if(!take('+'))take('-');if(!digit(peek()))return false;while(digit(peek()))++i;}
        return true;
    }
    bool obj(unsigned depth,std::vector<Field>* fields){
        ws(); if(take('}'))return true; std::set<std::string,std::less<>> seen;
        for(;;){
            ws();const auto k=i;if(!str())return false;
            J key;if(!json::Parse(std::string(s.substr(k,i-k)),key)||!seen.insert(key.s).second)return false;
            ws();if(!take(':'))return false;ws();const auto b=i;if(!value(depth+1))return false;
            if(fields)fields->push_back({std::move(key.s),b,i});
            ws();if(take('}'))return true;if(!take(','))return false;
        }
    }
    bool value(unsigned d){
        if(d>64)return false;
        if(peek()=='"')return str();
        if(take('{'))return obj(d,nullptr);
        if(take('[')){ws();if(take(']'))return true;for(;;){ws();if(!value(d+1))return false;
                   ws();if(take(']'))return true;if(!take(','))return false;}}
        for(auto literal:{std::string_view("true"),std::string_view("false"),std::string_view("null")})
            if(s.substr(i,literal.size())==literal){i+=literal.size();return true;}
        return number();
    }
};
struct Range{const char* key;int lo,hi,def;};
constexpr Range ranges[]={{"toggle_hotkey",8,254,45},{"speed5_idle_timeout_ms",50,5000,350},
    {"speed5_idle_3d_interval_ms",16,2000,125},{"weather_stride_hours",1,24,4},
    {"scripted_gui_stale_ms",16,2000,250},{"trigger_cache_ttl_hours",1,24,1},{"minor_ai_stride_hours",1,48,12}};
bool Fix(const std::string& key,J& v){
    for(const auto& r:ranges)if(key==r.key){
        int n=r.def;
        if(v.type==J::Type::Int)n=static_cast<int>(std::clamp<int64_t>(v.i,r.lo,r.hi));
        else if(v.type==J::Type::Double&&std::isfinite(v.d)&&std::trunc(v.d)==v.d)
            n=static_cast<int>(std::clamp(v.d,static_cast<double>(r.lo),static_cast<double>(r.hi)));
        if(v.type==J::Type::Int&&v.i==n)return false;
        v=J::MakeInt(n);return true;
    }
    for(auto b:{"first_run_completed","auto_show_main_menu","show_hud","enable_minidumps","bench_recording","allow_experimental","enable_phase_profiler"})
        if(key==b){if(v.IsBool())return false;v=J::MakeBool(key=="auto_show_main_menu"||key=="enable_minidumps");return true;}
    if(key=="phase_leaf_period"){
        if(v.type==J::Type::Int&&(v.i==128||v.i==256))return false;
        v=J::MakeInt(128);return true;
    }
    if(key=="preset"){if(v.IsString()&&(v.s=="safe"||v.s=="balanced"||v.s=="turbo"||v.s=="custom"||v.s=="vanilla_bypass"))return false;
        v=J::MakeString("vanilla_bypass");return true;}
    if(key=="language"){if(v.IsString()&&(v.s=="ru"||v.s=="en"))return false;v=J::MakeString("ru");return true;}
    if(key=="bench_case"||key=="last_changed_module"){
        if(v.IsString()&&(v.s.empty()||(Token(v.s)&&v.s.find('.')==v.s.npos)))return false;
        v=J::MakeString("");return true;
    }
    if(key=="module_overrides"){
        if(!v.IsObject()){v=J::MakeObject();return true;}
        bool change=false;for(auto it=v.obj.begin();it!=v.obj.end();){
            if(!Token(it->first)||!it->second.IsBool()){it=v.obj.erase(it);change=true;}else ++it;
        }return change;
    }
    return false;
}
bool Valid(Metrics m){
    return std::isfinite(m.active_day_avg_ms)&&m.active_day_avg_ms>0&&std::isfinite(m.p95_ms)&&m.p95_ms>0&&
           std::isfinite(m.hour_p95_ms)&&m.hour_p95_ms>0;
}
std::string Real(double d){
    char b[64];auto x=std::to_chars(b,b+sizeof(b),d,std::chars_format::general,std::numeric_limits<double>::max_digits10);
    return x.ec==std::errc{}?std::string(b,x.ptr):std::string{};
}
bool ReadReal(const J& v,const char* key,double& d){
    const auto* x=v.Get(key);if(!x||!x->IsString()||x->s.empty())return false;
    auto r=std::from_chars(x->s.data(),x->s.data()+x->s.size(),d,std::chars_format::general);
    return r.ec==std::errc{}&&r.ptr==x->s.data()+x->s.size()&&std::isfinite(d);
}
bool Append(std::string& out,std::string_view s){
    if(s.size()>kMaxBytes-out.size())return false;
    out.append(s);return true;
}
bool Quote(std::string& out,std::string_view s){
    if(s.size()>kMaxBytes||!Utf8(s)||!Append(out,"\""))return false;
    if(out.size()>kMaxBytes-s.size())return false;
    static constexpr char hex[]="0123456789abcdef";
    for(unsigned char c:s){
        if(c=='"'||c=='\\'){char esc[2]={'\\',static_cast<char>(c)};if(!Append(out,{esc,2}))return false;}
        else if(c<32){char esc[6]={'\\','u','0','0',hex[c>>4],hex[c&15]};if(!Append(out,{esc,6}))return false;}
        else {if(out.size()==kMaxBytes)return false;out.push_back(static_cast<char>(c));}
    }
    return Append(out,"\"");
}
bool ValueText(std::string& out,const J& v,unsigned depth){
    if(depth>64)return false;
    switch(v.type){
    case J::Type::Null: return Append(out,"null");
    case J::Type::Bool: return Append(out,v.b?"true":"false");
    case J::Type::Int: return Append(out,std::to_string(v.i));
    case J::Type::Double:{
        if(!std::isfinite(v.d))return false;
        const auto text=Real(v.d);return !text.empty()&&Append(out,text);
    }
    case J::Type::RawNumber:{
        if(v.s.empty()||v.s.size()>kMaxBytes-out.size())return false;
        const auto token=json::Dump(v,false); // validates grammar, returns null on malformed manual input
        return token!="null"&&!token.empty()&&Append(out,token);
    }
    case J::Type::String: return Quote(out,v.s);
    case J::Type::Array:{
        if(!Append(out,"["))return false;
        bool first=true;
        for(const auto& item:v.arr){if((!first&&!Append(out,","))||!ValueText(out,item,depth+1))return false;first=false;}
        return Append(out,"]");
    }
    case J::Type::Object:{
        if(!Append(out,"{"))return false;
        bool first=true;
        for(const auto& [key,item]:v.obj){
            if((!first&&!Append(out,","))||!Quote(out,key)||!Append(out,":")||!ValueText(out,item,depth+1))return false;
            first=false;
        }return Append(out,"}");
    }
    }
    return false;
}
fs::path ExistingBackup(const fs::path& target,const std::string& bytes){
    fs::path prefix=target.filename();prefix+=".corrupt.";
    const auto p=prefix.native(),suffix=fs::path(".bak").native();
    const auto dir=target.has_parent_path()?target.parent_path():fs::path(".");
    std::error_code e;fs::directory_iterator it(dir,e),end;
    for(;!e && it!=end;it.increment(e)){
        const auto path=it->path();const auto name=path.filename().native();
        if(name.size()<=p.size()+suffix.size()||!name.starts_with(p)||!name.ends_with(suffix))continue;
        // Only our timestamp/sequence names, regular non-symlinks, and an exact byte match.
        const auto mid=std::basic_string_view<fs::path::value_type>(name).substr(p.size(),name.size()-p.size()-suffix.size());
        if(mid.size()>64||!std::all_of(mid.begin(),mid.end(),[](auto c){return (c>='0'&&c<='9')||c=='_'||c=='-';}))continue;
        std::error_code stat_error;
        if(!fs::is_regular_file(it->symlink_status(stat_error))||stat_error)continue;
        if(it->file_size(stat_error)!=bytes.size()||stat_error)continue;
        std::string saved;if(detail::ReadRegular(path,saved)&&saved==bytes)return path;
    }
    return {};
}
bool OneLine(std::string_view s){
    return Utf8(s)&&std::none_of(s.begin(),s.end(),[](unsigned char c){return c<32||c==127;});
}
bool ReadU64(const J* v,uint64_t& n){
    if(!v||!v->IsString()||v->s.empty())return false;
    auto r=std::from_chars(v->s.data(),v->s.data()+v->s.size(),n);
    return r.ec==std::errc{}&&r.ptr==v->s.data()+v->s.size();
}
}
namespace detail {
bool MergeObjectFields(std::string_view original,const J& updates,std::string& output){
    if(!updates.IsObject()||original.size()>kMaxBytes)return false;
    const bool bom=original.starts_with("\xef\xbb\xbf");
    if(bom)original.remove_prefix(3);
    std::vector<Field> source;if(!Scanner(original).Object(source))return false;
    std::set<std::string_view,std::less<>> seen;
    std::string rendered;rendered.reserve(original.size()+(bom?3:0));
    if(bom)rendered.append("\xef\xbb\xbf");
    std::size_t copied=0;
    for(const auto& f:source){
        const auto value=updates.obj.find(f.key);if(value==updates.obj.end())continue;
        if(!Append(rendered,original.substr(copied,f.begin-copied))||!ValueText(rendered,value->second,1))return false;
        copied=f.end;seen.insert(value->first);
    }
    const auto cut=source.empty()?original.find('{')+1:source.back().end;
    if(!Append(rendered,original.substr(copied,cut-copied)))return false;
    bool comma=!source.empty();const bool multiline=original.find('\n')!=original.npos;
    for(const auto& [key,value]:updates.obj)if(!seen.contains(key)){
        if((comma&&!Append(rendered,","))||(multiline&&!Append(rendered,"\n  "))||
           !Quote(rendered,key)||!Append(rendered,multiline?": ":":")||!ValueText(rendered,value,1))return false;
        comma=true;
    }
    if(!Append(rendered,original.substr(cut)))return false;
    output=std::move(rendered);return true;
}
bool ParseObject(const std::string& bytes,J& out){
    // json_mini already validates the entire document, depth, duplicate keys,
    // numbers and Unicode. Span collection is only needed for byte-preserving edits.
    J result;
    if(bytes.size()>kMaxBytes||bytes.starts_with("\xef\xbb\xbf")||!json::Parse(bytes,result)||!result.IsObject())return false;
    out=std::move(result);return true;
}
bool ReadRegular(const fs::path& p,std::string& out){
    if(p.empty() || !p.has_filename() || p.native().find(fs::path::value_type{})!=fs::path::string_type::npos) return false;
#ifdef _WIN32
    // Single-handle open with FILE_FLAG_OPEN_REPARSE_POINT eliminates the
    // symlink_status -> file_size -> ifstream TOCTOU window on Windows.
    // Read one stable version: deny in-place writers but permit atomic replacement.
    // If an editor still owns a write handle, fail without treating its partial
    // contents as a corrupt configuration and without publishing a repair.
    HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if(h==INVALID_HANDLE_VALUE) return false;
    struct Close{HANDLE h;~Close(){CloseHandle(h);}} closer{h};
    BY_HANDLE_FILE_INFORMATION info{};
    if(GetFileType(h)!=FILE_TYPE_DISK||!GetFileInformationByHandle(h,&info)) return false;
    if(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_DEVICE))
        return false;
    const uint64_t fsize=(static_cast<uint64_t>(info.nFileSizeHigh)<<32)|info.nFileSizeLow;
    if(fsize>kMaxBytes) return false;
    std::string bytes(static_cast<std::size_t>(fsize),'\0');
    std::size_t done=0;
    while(done<bytes.size()){
        DWORD got=0;
        const DWORD want=static_cast<DWORD>(bytes.size()-done);
        if(!ReadFile(h,bytes.data()+done,want,&got,nullptr) || got==0) return false;
        done+=got;
    }
    char extra=0;DWORD trailing=0;
    if(!ReadFile(h,&extra,1,&trailing,nullptr) || trailing!=0) return false;
    out=std::move(bytes);return true;
#else
    bool exists=false;if(!AllowedTarget(p,exists)||!exists)return false;
    std::error_code e;auto size=fs::file_size(p,e);if(e||size>kMaxBytes)return false;
    std::ifstream f(p,std::ios::binary);if(!f)return false;
    std::string bytes(static_cast<std::size_t>(size),'\0');
    if(size&&!f.read(bytes.data(),static_cast<std::streamsize>(size)))return false;
    if(f.peek()!=std::char_traits<char>::eof()||f.bad())return false;
    out=std::move(bytes);return true;
#endif
}
namespace {
struct ImmediateCommit{
    template<class Op>bool operator()(Op&& op)const{return op();}
};
template<class Commit>
bool PublishBytes(const fs::path& requested,std::string_view bytes,std::optional<std::string_view> expected,Commit commit,bool new_only=false){
#ifdef _WIN32
    // Resolve only once: the staging directory and target cannot diverge if
    // another thread changes the process working directory during I/O.
    if(requested.empty()||requested.native().find(fs::path::value_type{})!=fs::path::string_type::npos)return false;
    std::error_code resolution_error;
    const auto p=fs::absolute(requested,resolution_error);
    if(resolution_error||!p.is_absolute())return false;
#else
    const auto& p=requested;
#endif
    bool exists=false;
    if(bytes.size()>kMaxBytes||(expected&&expected->size()>kMaxBytes)||!AllowedTarget(p,exists)||
       (expected&&!exists)||(new_only&&exists))return false;
    auto matches=[&](){std::string current;return !expected || (ReadRegular(p,current)&&current==*expected);};
    if(expected&&bytes==*expected){
        std::lock_guard lock(publication_gate);PublicationLease lease;
        return lease&&matches()&&commit([]{return true;});
    }
    fs::path tmp=p;tmp+=".tmp."+Stamp();
#ifdef _WIN32
    OwnedStateFile staged(tmp);
    if(!staged.Stage(bytes))return false;
#else
    if(!Exclusive(tmp,bytes))return false; // no owned name until an exclusive write succeeds
    struct Staged{
        const fs::path& p;bool published{};
        ~Staged(){if(!published){std::error_code e;fs::remove(p,e);}}
    } staged{tmp};
#endif
    std::lock_guard lock(publication_gate);
    PublicationLease lease;
    if(!lease||!AllowedTarget(p,exists)||(new_only&&exists)||!matches())return false;
    return commit([&]{
#ifdef _WIN32
    return staged.Rename(p,!new_only);
#else
    // link() is an atomic no-replace publish; remove the private staging link on exit.
    if(new_only)return ::link(tmp.c_str(),p.c_str())==0;
    std::error_code e;fs::rename(tmp,p,e);staged.published=!e;
    return staged.published;
#endif
    });
}
}
bool WriteNew(const fs::path& p,std::string_view bytes){
    return PublishBytes(p,bytes,std::nullopt,ImmediateCommit{},true);
}
bool WriteAtomic(const fs::path& p,std::string_view bytes){return PublishBytes(p,bytes,std::nullopt,ImmediateCommit{});}
bool WriteIfUnchanged(const fs::path& p,std::string_view expected,std::string_view desired){
    return PublishBytes(p,desired,expected,ImmediateCommit{});
}
std::string UtcNow(){
    auto t=std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());std::tm u{};
#ifdef _WIN32
    if(gmtime_s(&u,&t)!=0)return {};
#else
    if(!gmtime_r(&t,&u))return {};
#endif
    char buf[40]{};if(!std::strftime(buf,sizeof(buf),"%Y-%m-%dT%H:%M:%SZ",&u))return {};return buf;
}
}
static RepairResult RepairConfigImpl(const fs::path& p,bool create_missing,std::string* verified,J* verified_object){
    std::lock_guard lock(repair_gate);
    bool exists=false;
    if(!AllowedTarget(p,exists))return {RepairState::Error,{},"unreadable/non-regular target"};
    if(!exists){
        if(!create_missing || !detail::WriteNew(p,kSafe))return {RepairState::Error,{},"missing file (not created)"};
        std::string readback;
        if(!detail::ReadRegular(p,readback)||readback!=kSafe)return {RepairState::Error,{},"created defaults not verified"};
        J parsed;
        if(verified_object&&!detail::ParseObject(readback,parsed))return {RepairState::Error,{},"created defaults did not parse"};
        if(verified_object)*verified_object=std::move(parsed);
        if(verified)*verified=std::move(readback);
        return {RepairState::Created,{},"created bypass defaults"};
    }
    std::string raw;if(!detail::ReadRegular(p,raw))return {RepairState::Error,{},"read failed or file exceeds 1 MiB"};
    const bool bom=raw.starts_with("\xef\xbb\xbf");
    J parsed;
    std::string next,reason="normalised JSON settings";
    // The usual (valid and already normalised) startup path parses only once.
    // Keep both the exact source bytes and the DOM so the caller need not reopen
    // or reparse. Unknown values retain their original spelling during repairs.
    if(json::Parse(raw,parsed)&&parsed.IsObject()){
        std::map<std::string_view,std::string,std::less<>> changes;
        for(auto& [key,value]:parsed.obj){
            if(Fix(key,value))changes.emplace(key,json::Dump(value,false));
        }
        if(changes.empty()){
            if(verified_object)*verified_object=std::move(parsed);
            if(verified)*verified=std::move(raw);
            return {RepairState::Unchanged,{},"valid"};
        }
        std::string_view source(raw);
        if(bom)source.remove_prefix(3);
        std::vector<Field> fields;
        if(!Scanner(source).Object(fields))return {RepairState::Error,{},"cannot locate validated fields; original unchanged"};
        next.assign(source);
        for(auto it=fields.rbegin();it!=fields.rend();++it){
            if(auto f=changes.find(it->key);f!=changes.end())next.replace(it->begin,it->end-it->begin,f->second);
        }
    }else{
        next=std::string(kSafe);reason="invalid JSON object; restored bypass defaults";
        if(verified_object&&!detail::ParseObject(next,parsed))return {RepairState::Error,{},"invalid built-in defaults"};
    }
    if(bom)next.insert(0,"\xef\xbb\xbf");
    if(next.size()>kMaxBytes)return {RepairState::Error,{},"repaired object exceeds limit"};
    fs::path backup=ExistingBackup(p,raw);
    if(backup.empty()){
        backup=p;backup+=".corrupt."+Stamp()+".bak";
        if(!Exclusive(backup,raw))return {RepairState::Error,{},"backup could not be created"};
    }
    std::string copy,live;
    if(!detail::ReadRegular(backup,copy)||copy!=raw)return {RepairState::Error,backup,"backup verification failed; original unchanged"};
    if(!detail::ReadRegular(p,live)||live!=raw)return {RepairState::Error,backup,"concurrent change; original not replaced"};
    if(!detail::WriteIfUnchanged(p,raw,next))return {RepairState::Error,backup,"source changed or replacement failed"};
    if(!detail::ReadRegular(p,live)||live!=next)return {RepairState::Error,backup,"replacement not verified"};
    if(verified_object)*verified_object=std::move(parsed);
    if(verified)*verified=std::move(live);
    return {RepairState::Repaired,backup,std::move(reason)};
}
RepairResult RepairConfig(const fs::path& p,bool create_missing){
    return RepairConfigImpl(p,create_missing,nullptr,nullptr);
}
RepairResult RepairConfigSnapshot(const fs::path& p,std::string& bytes,bool create_missing){
    return RepairConfigImpl(p,create_missing,&bytes,nullptr);
}
RepairResult RepairConfigSnapshot(const fs::path& p,std::string& bytes,J& object,bool create_missing){
    return RepairConfigImpl(p,create_missing,&bytes,&object);
}
bool RegressionGuard::SetHardware(std::string sig){
    if(!HardwareOk(sig))return false;
    std::lock_guard lock(mutex_);
    if(hardware_==sig)return true;
    ++revision_;stale_=!hardware_.empty();previous_hardware_=std::move(hardware_);hardware_=std::move(sig);
    baseline_.reset();baseline_scope_.clear();tracks_.clear();return true;
}
bool RegressionGuard::Stale() const {std::lock_guard lock(mutex_);return stale_;}
std::optional<Metrics> RegressionGuard::Baseline() const {std::lock_guard lock(mutex_);return baseline_;}
std::string RegressionGuard::BaselineScope() const {std::lock_guard lock(mutex_);return baseline_scope_;}
bool RegressionGuard::SetBaseline(std::string_view preset,bool warmed,uint32_t days,Metrics m,std::string_view scope){
    if(preset!="vanilla_bypass"||!warmed||days<3||!Valid(m)||(!scope.empty()&&!Token(scope)))return false;
    std::lock_guard lock(mutex_);if(hardware_.empty())return false;
    ++revision_;baseline_=m;baseline_scope_=scope;stale_=false;
    for(auto& kv:tracks_){kv.second.last_window=0;kv.second.slow_avg=kv.second.slow_p95=0;}
    return true;
}
bool RegressionGuard::Observe(std::string_view module,uint64_t id,uint32_t days,bool warmed,Metrics m,FrameEvidence f,std::string_view scope){
    if(!id)return false;
    return ObserveImpl(module,id,days,warmed,m,f,scope);
}
bool RegressionGuard::ObserveNext(std::string_view module,uint32_t days,bool warmed,Metrics m,FrameEvidence f,std::string_view scope){
    return ObserveImpl(module,std::nullopt,days,warmed,m,f,scope);
}
bool RegressionGuard::ObserveImpl(std::string_view module,std::optional<uint64_t> supplied,uint32_t days,bool warmed,Metrics m,FrameEvidence f,std::string_view scope){
    if(!Token(module)||module=="vanilla_bypass"||!days||(!scope.empty()&&!Token(scope)))return false;
    const bool render=module=="balanced_speed5_render_decouple"||module=="turbo_speed5";
    const bool anomaly=render&&f.matched_render_window&&std::isfinite(f.skip_pct)&&f.skip_pct>0&&
                       f.skip_pct<=100&&f.dropped_3d_frames==0;
    std::lock_guard lock(mutex_);if(hardware_.empty())return false;
    if(baseline_&&baseline_scope_!=scope)return false; // compare cohort under the same lock as the metrics
    if(!anomaly&&(!baseline_||stale_||!warmed||days<3||!Valid(m)))return false;
    if(tracks_.size()>=512&&tracks_.find(module)==tracks_.end())return false;
    auto& t=tracks_[std::string(module)];
    if(t.entry.status!=GuardStatus::Normal||t.last_window==std::numeric_limits<uint64_t>::max())return false;
    const auto id=supplied?*supplied:t.last_window+1;
    if(id<=t.last_window)return false;
    ++revision_;t.last_window=id;
    if(anomaly){t.entry={GuardStatus::Regressed,"3D skip_pct > 0 but zero dropped frames in the same render window"};return true;}
    // Multiplication rather than a rounded percentage: EXACT +5/+8 is not over the gate.
    const auto& b=*baseline_;
    t.slow_avg=m.active_day_avg_ms>b.active_day_avg_ms*1.05?std::min(2u,t.slow_avg+1):0;
    t.slow_p95=m.p95_ms>b.p95_ms*1.08?std::min(2u,t.slow_p95+1):0;
    if(t.slow_avg==2||t.slow_p95==2){
        t.entry={GuardStatus::Regressed,t.slow_avg==2?"ActiveDayAvg > +5% in two warmed windows":"P95 > +8% in two warmed windows"};
        return true;
    }
    return false;
}
GuardEntry RegressionGuard::Get(std::string_view module) const {
    std::lock_guard lock(mutex_);const auto it=tracks_.find(module);return it==tracks_.end()?GuardEntry{}:it->second.entry;
}
void RegressionGuard::Quarantine(std::string_view id,std::string reason){
    if(!Token(id)||reason.empty()||reason.size()>512||!OneLine(reason))return;
    std::lock_guard lock(mutex_);if(hardware_.empty()||(tracks_.size()>=512&&tracks_.find(id)==tracks_.end()))return;
    ++revision_;tracks_[std::string(id)].entry={GuardStatus::Quarantined,std::move(reason)};
}
void RegressionGuard::ResetAll(){std::lock_guard lock(mutex_);++revision_;tracks_.clear();}
std::string RegressionGuard::StateBytes(bool without_decisions,uint64_t& revision) const {
    std::string hardware,scope,previous;std::optional<Metrics> baseline;bool stale;decltype(tracks_) tracks;
    {std::lock_guard lock(mutex_);if(hardware_.empty())return {};revision=revision_;hardware=hardware_;baseline=baseline_;
     scope=baseline_scope_;previous=previous_hardware_;stale=stale_;if(!without_decisions)tracks=tracks_;}
    J root=J::MakeObject();
    root.Set("schema",J::MakeInt(2));root.Set("hardware",J::MakeString(hardware));root.Set("stale",J::MakeBool(stale));
    if(!previous.empty())root.Set("previous_hardware",J::MakeString(previous));
    if(baseline){J b=J::MakeObject();b.Set("hour_p95_basis",J::MakeString("individual_hour_samples_linear95"));b.Set("scope",J::MakeString(scope));b.Set("active_day_avg_ms",J::MakeString(Real(baseline->active_day_avg_ms)));
        b.Set("p95_ms",J::MakeString(Real(baseline->p95_ms)));b.Set("hour_p95_ms",J::MakeString(Real(baseline->hour_p95_ms)));
        root.Set("baseline",std::move(b));}
    J entries=J::MakeObject();
    for(const auto& [id,t]:tracks){
        J j=J::MakeObject();j.Set("status",J::MakeString(t.entry.status==GuardStatus::Normal?"normal":
                          t.entry.status==GuardStatus::Regressed?"regressed":"quarantined"));
        j.Set("reason",J::MakeString(t.entry.reason));j.Set("window",J::MakeString(std::to_string(t.last_window)));
        j.Set("avg_streak",J::MakeInt(t.slow_avg));j.Set("p95_streak",J::MakeInt(t.slow_p95));
        entries.Set(id,std::move(j));
    }
    root.Set("entries",std::move(entries));return json::Dump(root,false);
}
bool RegressionGuard::Save(const fs::path& path) const {
    std::lock_guard file(files_);uint64_t revision=0;auto bytes=StateBytes(false,revision);
    if(bytes.empty())return false;
    auto target=path;const bool seen=!persisted_path_.empty()&&persisted_path_==target;
    const auto expected=seen?std::optional<std::string_view>(persisted_bytes_):std::nullopt;
    const bool saved=detail::PublishBytes(target,bytes,expected,[&](auto&& publish){
        std::lock_guard lock(mutex_);
        return revision_==revision&&publish();
    },!seen);
    if(saved){persisted_path_.swap(target);persisted_bytes_.swap(bytes);}
    return saved;
}
bool RegressionGuard::ResetAndSave(const fs::path& path){
    std::lock_guard file(files_);uint64_t revision=0;auto bytes=StateBytes(true,revision);
    if(bytes.empty())return false;
    auto target=path;const bool seen=!persisted_path_.empty()&&persisted_path_==target;
    const auto expected=seen?std::optional<std::string_view>(persisted_bytes_):std::nullopt;
    // Serialization and the potentially slow data flush run without mutex_.
    // The final rename and decision reset share one revision-checked critical section.
    const bool saved=detail::PublishBytes(target,bytes,expected,[&](auto&& publish){
        std::lock_guard lock(mutex_);
        if(revision_!=revision||!publish())return false;
        ++revision_;tracks_.clear();return true;
    },!seen);
    if(saved){persisted_path_.swap(target);persisted_bytes_.swap(bytes);}
    return saved;
}
bool RegressionGuard::Load(const fs::path& path,std::string current){
    if(!HardwareOk(current))return false;
    std::lock_guard file(files_);
    uint64_t expected;{std::lock_guard lock(mutex_);expected=revision_;}
    std::string bytes;J root;
    if(!detail::ReadRegular(path,bytes))return false;
    const auto decoded=bytes.starts_with("\xef\xbb\xbf")?bytes.substr(3):bytes;
    if(!detail::ParseObject(decoded,root))return false;
    auto target=path;
    auto remember=[&]{persisted_path_.swap(target);persisted_bytes_.swap(bytes);};
    auto* schema=root.Get("schema");auto* stored=root.Get("hardware");auto* old=root.Get("stale");
    if(!schema||schema->type!=J::Type::Int||(schema->i!=1&&schema->i!=2)||!stored||!stored->IsString()||!HardwareOk(stored->s)||
       !old||!old->IsBool())return false;
    std::optional<Metrics> baseline;std::string scope,previous;
    if(const auto* h=root.Get("previous_hardware")){if(!h->IsString()||!HardwareOk(h->s))return false;previous=h->s;}
    if(const auto* b=root.Get("baseline")){
        if(const auto* v=b->Get("scope")){if(!v->IsString()||(!v->s.empty()&&!Token(v->s)))return false;scope=v->s;}
        Metrics m;if(!b->IsObject()||!ReadReal(*b,"active_day_avg_ms",m.active_day_avg_ms)||
           !ReadReal(*b,"p95_ms",m.p95_ms)||!ReadReal(*b,"hour_p95_ms",m.hour_p95_ms)||!Valid(m)||old->b)return false;
        // v1 cannot distinguish daily means from individual measured hours.
        // Validate its old values, retain decisions below, but require a new reference.
        if(schema->i==2){
            if(b->GetString("hour_p95_basis")!="individual_hour_samples_linear95")return false;
            baseline=m;
        }else scope.clear();
    }
    auto* es=root.Get("entries");if(!es||!es->IsObject()||es->obj.size()>512)return false;
    decltype(tracks_) tmp;
    for(const auto& [id,j]:es->obj){
        if(!Token(id)||!j.IsObject())return false;
        const auto st=j.GetString("status");
        const auto* reason=j.Get("reason");const auto* a=j.Get("avg_streak");const auto* p=j.Get("p95_streak");
        Track t;if(!reason||!reason->IsString()||reason->s.size()>512||!OneLine(reason->s)||!a||!p||a->type!=J::Type::Int||p->type!=J::Type::Int||
                   a->i<0||a->i>2||p->i<0||p->i>2||!ReadU64(j.Get("window"),t.last_window))return false;
        if(st=="normal") t.entry.status=GuardStatus::Normal;
        else if(st=="regressed") t.entry.status=GuardStatus::Regressed;
        else if(st=="quarantined")t.entry.status=GuardStatus::Quarantined;
        else return false;
        // Observe commits the second over-threshold window and the Regressed
        // state together. Impossible streaks must not count as real observations.
        if((t.entry.status==GuardStatus::Normal&&(a->i==2||p->i==2)) ||
           (!t.last_window&&(a->i||p->i)))return false;
        t.entry.reason=reason->s;if(t.entry.status!=GuardStatus::Normal&&t.entry.reason.empty())return false;
        t.slow_avg=static_cast<unsigned>(a->i);t.slow_p95=static_cast<unsigned>(p->i);tmp.emplace(id,std::move(t));
    }
    if(stored->s!=current){std::lock_guard lock(mutex_);if(expected!=revision_)return false;++revision_;previous_hardware_=stored->s;hardware_=std::move(current);stale_=true;
        baseline_.reset();baseline_scope_.clear();tracks_.clear();remember();return true;}
    std::lock_guard lock(mutex_);if(expected!=revision_)return false;++revision_;hardware_=std::move(current);stale_=old->b;baseline_=baseline;baseline_scope_=std::move(scope);previous_hardware_=std::move(previous);tracks_=std::move(tmp);remember();return true;
}
RegressionGuard& GlobalGuard() noexcept{static RegressionGuard instance;return instance;}
} // namespace turbo::health
