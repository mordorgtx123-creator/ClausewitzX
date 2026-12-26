#include "json_mini.h"
#include <cctype>
#include <cmath>
#include <cstdio>
#include <charconv>
#include <limits>

namespace turbo::json {

namespace {

// Locale-independent JSON grammar. The caller decides whether there are trailing tokens.
bool ScanNumber(const char*& p,const char* end,bool& floating) noexcept {
    const auto digit=[](char c){return c>='0'&&c<='9';};
    floating=false;if(p==end)return false;if(*p=='-')++p;
    if(p==end||!digit(*p))return false;
    if(*p=='0')++p;else{do{++p;}while(p!=end&&digit(*p));}
    if(p!=end&&*p=='.'){
        floating=true;++p;if(p==end||!digit(*p))return false;
        do{++p;}while(p!=end&&digit(*p));
    }
    if(p!=end&&(*p=='e'||*p=='E')){
        floating=true;++p;if(p!=end&&(*p=='+'||*p=='-'))++p;
        if(p==end||!digit(*p))return false;
        do{++p;}while(p!=end&&digit(*p));
    }
    return true;
}

struct Parser {
    const char* p = nullptr;
    const char* end = nullptr;
    std::string* err = nullptr;

    void SkipWs() {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
    }

    bool Fail(const char* msg) {
        if (err) *err = msg;
        return false;
    }

    bool Hex4(unsigned& value) {
        if(end-p<4)return Fail("Truncated Unicode escape");
        value=0;
        for(unsigned j=0;j<4;++j){
            const auto c=static_cast<unsigned char>(*p++);
            const int d=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
            if(d<0)return Fail("Invalid Unicode escape");
            value=(value<<4)|static_cast<unsigned>(d);
        }
        return true;
    }
    static void Scalar(std::string& out,unsigned cp) {
        if(cp<0x80){out.push_back(static_cast<char>(cp));return;}
        if(cp<0x800)out.push_back(static_cast<char>(0xc0|(cp>>6)));
        else {
            if(cp<0x10000)out.push_back(static_cast<char>(0xe0|(cp>>12)));
            else{out.push_back(static_cast<char>(0xf0|(cp>>18)));out.push_back(static_cast<char>(0x80|((cp>>12)&63)));}
            out.push_back(static_cast<char>(0x80|((cp>>6)&63)));
        }
        out.push_back(static_cast<char>(0x80|(cp&63)));
    }
    bool RawUtf8(unsigned lead,std::string& out) {
        unsigned rest=0,cp=0,min=0;
        if(lead>=0xc2&&lead<=0xdf){rest=1;cp=lead&31;min=0x80;}
        else if(lead>=0xe0&&lead<=0xef){rest=2;cp=lead&15;min=0x800;}
        else if(lead>=0xf0&&lead<=0xf4){rest=3;cp=lead&7;min=0x10000;}
        else return Fail("Invalid UTF-8 lead byte");
        if(static_cast<std::size_t>(end-p)<rest)return Fail("Truncated UTF-8");
        for(unsigned j=0;j<rest;++j){
            const unsigned b=static_cast<unsigned char>(*p++);
            if((b&0xc0)!=0x80)return Fail("Invalid UTF-8 continuation");
            cp=(cp<<6)|(b&63);
        }
        if(cp<min||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))return Fail("Invalid Unicode scalar");
        Scalar(out,cp);return true;
    }
    bool ParseString(std::string& out) {
        if (p >= end || *p != '"') return Fail("Expected '\"'");
        ++p;
        out.clear();
        while (p < end) {
            const char c = *p++;
            if (c == '"') return true;
            if (c == '\\') {
                if (p >= end) return Fail("Truncated escape");
                const char e = *p++;
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        unsigned cp=0;if(!Hex4(cp))return false;
                        if(cp>=0xd800&&cp<=0xdbff){
                            if(end-p<2||p[0]!='\\'||p[1]!='u')return Fail("Missing low surrogate");
                            p+=2;unsigned low=0;if(!Hex4(low))return false;
                            if(low<0xdc00||low>0xdfff)return Fail("Invalid low surrogate");
                            cp=0x10000+((cp-0xd800)<<10)+(low-0xdc00);
                        }else if(cp>=0xdc00&&cp<=0xdfff)return Fail("Unpaired low surrogate");
                        Scalar(out,cp);
                        break;
                    }
                    default: return Fail("Unknown escape sequence");
                }
            } else {
                const unsigned u=static_cast<unsigned char>(c);
                if(u<0x20)return Fail("Unescaped control byte");
                if(u<0x80)out.push_back(c);else if(!RawUtf8(u,out))return false;
            }
        }
        return Fail("Unterminated string");
    }

    bool ParseNumber(Value& out) {
        const char* start=p;bool floating=false;
        if(!ScanNumber(p,end,floating))return Fail("Malformed JSON number");
        std::from_chars_result result{};
        if(floating){
            double value=0;result=std::from_chars(start,p,value,std::chars_format::general);
            if(result.ec==std::errc{}&&result.ptr==p&&std::isfinite(value)){out=Value::MakeDouble(value);return true;}
        }else{
            int64_t value=0;result=std::from_chars(start,p,value);
            if(result.ec==std::errc{}&&result.ptr==p){out=Value::MakeInt(value);return true;}
        }
        if(result.ec!=std::errc::result_out_of_range||result.ptr!=p)return Fail("Invalid number");
        // Valid JSON is not limited to binary64/int64. Preserve the word as data;
        // typed getters return their caller's fallback, never a saturated value.
        out=Value{};out.type=Value::Type::RawNumber;out.s.assign(start,p);return true;
    }

    bool ParseValue(Value& out, int depth) {
        if (depth > 64) return Fail("JSON nesting too deep");
        SkipWs();
        if (p >= end) return Fail("Unexpected end of JSON");
        const char c = *p;
        if (c == '"') {
            std::string s;
            if (!ParseString(s)) return false;
            out = Value::MakeString(std::move(s));
            return true;
        }
        if (c == '{') {
            ++p;
            out = Value::MakeObject();
            SkipWs();
            if (p < end && *p == '}') { ++p; return true; }
            while (p < end) {
                SkipWs();
                std::string key;
                if (!ParseString(key)) return false;
                SkipWs();
                if (p >= end || *p != ':') return Fail("Expected ':'");
                ++p;
                Value val;
                if (!ParseValue(val, depth + 1)) return false;
                if(!out.obj.emplace(std::move(key),std::move(val)).second)return Fail("Duplicate object key");
                SkipWs();
                if (p < end && *p == ',') { ++p; continue; }
                if (p < end && *p == '}') { ++p; return true; }
                return Fail("Expected ',' or '}'");
            }
            return Fail("Unterminated object");
        }
        if (c == '[') {
            ++p;
            out = Value::MakeArray();
            SkipWs();
            if (p < end && *p == ']') { ++p; return true; }
            while (p < end) {
                Value item;
                if (!ParseValue(item, depth + 1)) return false;
                out.arr.push_back(std::move(item));
                SkipWs();
                if (p < end && *p == ',') { ++p; continue; }
                if (p < end && *p == ']') { ++p; return true; }
                return Fail("Expected ',' or ']'");
            }
            return Fail("Unterminated array");
        }
        if (c == 't' && end - p >= 4 && std::string(p, 4) == "true") {
            p += 4; out = Value::MakeBool(true); return true;
        }
        if (c == 'f' && end - p >= 5 && std::string(p, 5) == "false") {
            p += 5; out = Value::MakeBool(false); return true;
        }
        if (c == 'n' && end - p >= 4 && std::string(p, 4) == "null") {
            p += 4; out = Value::MakeNull(); return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            return ParseNumber(out);
        }
        return Fail("Unexpected token");
    }
};

void AppendEscaped(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
}

void DumpIndent(std::string& out, int indent) {
    out.append(static_cast<size_t>(indent * 2), ' ');
}

void DumpImpl(const Value& v, std::string& out, bool pretty, int indent) {
    switch (v.type) {
        case Value::Type::Null: out += "null"; break;
        case Value::Type::Bool: out += (v.b ? "true" : "false"); break;
        case Value::Type::Int:  out += std::to_string(v.i); break;
        case Value::Type::Double: {
            if(!std::isfinite(v.d)){out+="null";break;}
            char buf[64];auto r=std::to_chars(buf,buf+sizeof(buf),v.d,std::chars_format::general,std::numeric_limits<double>::max_digits10);
            if(r.ec!=std::errc{}){out+="null";break;}
            bool real=false;for(const char* x=buf;x!=r.ptr;++x)if(*x=='.'||*x=='e'||*x=='E')real=true;
            out.append(buf,r.ptr);if(!real)out+=".0";break;
        }
        case Value::Type::RawNumber:{
            const char* p=v.s.data();const char* end=p+v.s.size();bool floating=false;
            if(ScanNumber(p,end,floating)&&p==end)out+=v.s;else out+="null";
            break;
        }
        case Value::Type::String: AppendEscaped(out, v.s); break;
        case Value::Type::Array: {
            if (v.arr.empty()) { out += "[]"; break; }
            out.push_back('[');
            for (size_t i = 0; i < v.arr.size(); ++i) {
                if (pretty) { out.push_back('\n'); DumpIndent(out, indent + 1); }
                DumpImpl(v.arr[i], out, pretty, indent + 1);
                if (i + 1 < v.arr.size()) out.push_back(',');
            }
            if (pretty) { out.push_back('\n'); DumpIndent(out, indent); }
            out.push_back(']');
            break;
        }
        case Value::Type::Object: {
            if (v.obj.empty()) { out += "{}"; break; }
            out.push_back('{');
            size_t idx = 0;
            for (const auto& kv : v.obj) {
                if (pretty) { out.push_back('\n'); DumpIndent(out, indent + 1); }
                AppendEscaped(out, kv.first);
                out += (pretty ? ": " : ":");
                DumpImpl(kv.second, out, pretty, indent + 1);
                if (++idx < v.obj.size()) out.push_back(',');
            }
            if (pretty) { out.push_back('\n'); DumpIndent(out, indent); }
            out.push_back('}');
            break;
        }
    }
}

} // namespace

bool Parse(const std::string& text, Value& out, std::string* err) {
    // Strip UTF-8 BOM if present
    size_t off = 0;
    if (text.size() >= 3 &&
        static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        off = 3;
    }
    Parser parser{text.data() + off, text.data() + text.size(), err};
    Value result;
    if (!parser.ParseValue(result, 0)) return false;
    parser.SkipWs();
    if (parser.p != parser.end) {
        if (err) *err = "Trailing characters after JSON value";
        return false;
    }
    out=std::move(result);if(err)err->clear();return true;
}

std::string Dump(const Value& val, bool pretty) {
    std::string out;
    out.reserve(512);
    DumpImpl(val, out, pretty, 0);
    if (pretty) out.push_back('\n');
    return out;
}

} // namespace turbo::json
