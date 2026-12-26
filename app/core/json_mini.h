#pragma once
#include <cstdint>
#include <cmath>
#include <map>
#include <string>
#include <vector>

namespace turbo::json {

struct Value {
    enum class Type { Null, Bool, Int, Double, String, Array, Object, RawNumber }; // lexical JSON number outside native numeric range

    Type type = Type::Null;
    bool b = false;
    int64_t i = 0;
    double d = 0.0;
    std::string s;
    std::vector<Value> arr;
    std::map<std::string, Value> obj;

    static Value MakeNull() { return Value{}; }
    static Value MakeBool(bool v) { Value x; x.type = Type::Bool; x.b = v; return x; }
    static Value MakeInt(int64_t v) { Value x; x.type = Type::Int; x.i = v; return x; }
    static Value MakeDouble(double v) { Value x; x.type = Type::Double; x.d = v; return x; }
    static Value MakeString(std::string v) { Value x; x.type = Type::String; x.s = std::move(v); return x; }
    static Value MakeArray() { Value x; x.type = Type::Array; return x; }
    static Value MakeObject() { Value x; x.type = Type::Object; return x; }

    bool IsObject() const { return type == Type::Object; }
    bool IsArray()  const { return type == Type::Array; }
    bool IsString() const { return type == Type::String; }
    bool IsBool()   const { return type == Type::Bool; }

    const Value* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = obj.find(key);
        return (it != obj.end()) ? &it->second : nullptr;
    }

    bool GetBool(const std::string& key, bool def) const {
        const Value* v = Get(key);
        return (v && v->type == Type::Bool) ? v->b : def;
    }

    int64_t GetInt(const std::string& key, int64_t def) const {
        const Value* v = Get(key);
        if (!v) return def;
        if (v->type == Type::Int) return v->i;
        if(v->type==Type::Double&&std::isfinite(v->d)&&v->d>=-0x1p63&&v->d<0x1p63&&std::trunc(v->d)==v->d)
            return static_cast<int64_t>(v->d);
        return def;
    }

    double GetDouble(const std::string& key, double def) const {
        const Value* v = Get(key);
        if (!v) return def;
        if(v->type==Type::Double&&std::isfinite(v->d))return v->d;
        if (v->type == Type::Int) return static_cast<double>(v->i);
        return def;
    }

    std::string GetString(const std::string& key, const std::string& def = "") const {
        const Value* v = Get(key);
        return (v && v->type == Type::String) ? v->s : def;
    }

    void Set(const std::string& key, Value val) {
        type = Type::Object;
        obj[key] = std::move(val);
    }

    void Push(Value val) {
        type = Type::Array;
        arr.push_back(std::move(val));
    }
};

bool Parse(const std::string& text, Value& out, std::string* err = nullptr);
std::string Dump(const Value& val, bool pretty = true);

} // namespace turbo::json
