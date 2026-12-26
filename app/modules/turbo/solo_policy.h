// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

// CPU-only policies. No game pointers, binary discovery or global state.
namespace turbo::solo {

enum class Fact : std::uint8_t { unknown, no, yes };
struct CountryFacts {
    Fact controlled_by_ai{}, major{}, at_war{}, in_faction{}, subject{},
         has_subjects{}, guarantees_any{}, guaranteed_by_any{};
};

constexpr bool CanHibernate(const CountryFacts& f) noexcept {
    return f.controlled_by_ai == Fact::yes && f.major == Fact::no &&
           f.at_war == Fact::no && f.in_faction == Fact::no &&
           f.subject == Fact::no && f.has_subjects == Fact::no &&
           f.guarantees_any == Fact::no && f.guaranteed_by_any == Fact::no;
}

// Runs once per stride, with a reproducible phase (not a heap address).
constexpr bool SkipMinorTick(const CountryFacts& f, std::uint64_t hour,
                             std::uint32_t country_id, std::uint32_t stride) noexcept {
    return stride > 1 && country_id != 0 && CanHibernate(f) &&
           hour % stride != country_id % stride;
}

enum class Admission : std::uint8_t { unknown, proven_pure };
enum class Route : std::uint8_t { direct, nested, cooldown, miss, hit };
struct Answer { std::uint8_t value; Route route; };
struct QueryKey {
    std::uint32_t expression_id = 0, scope_id = 0;
    std::uint8_t kind = 0;
};

// One instance per owner/thread. The caller must supply stable nonzero IDs
// for the FULL scope and expression (including their lifetimes), proven purity
// and authoritative monotonically increasing session/revision tokens.
// An hour alone, or a pair of heap addresses, cannot satisfy this contract.
template<std::size_t N = 128, std::uint32_t Window = 100, std::uint32_t Cooldown = 256>
class EpochMemo {
    static_assert(N && (N & (N-1)) == 0);
    static_assert(Window > 0 && Window <= std::numeric_limits<std::uint32_t>::max()/5u && Cooldown > 0);
    struct Slot {
        std::uint64_t session{}, revision{};
        std::uint32_t expr{}, scope{};
        std::uint8_t kind{}, result{};
    };
    std::array<Slot, N> slots_{};
    std::uint64_t session_{}, revision_{};
    std::uint32_t observations_{}, hits_{}, remaining_{};
    bool armed_{}, in_eval_{};

    static constexpr std::size_t index(QueryKey k) noexcept {
        // This is only an index. The entire identity is compared before reuse.
        return (std::size_t(k.expression_id) * 131u + std::size_t(k.scope_id) * 31u + k.kind) & (N-1u);
    }
    void observe(bool hit) noexcept {
        hits_ += static_cast<std::uint32_t>(hit);
        if (++observations_ == Window) {
            if (5u * hits_ < observations_) remaining_ = Cooldown;
            hits_ = observations_ = 0;
        }
    }

public:
    // O(1), no cross-worker clear/reclaim. A rollback or invalid token
    // disarms this session permanently, until a fresh session is observed.
    void set_state(std::uint64_t session, std::uint64_t revision) noexcept {
        if (!session || session < session_) { armed_ = false; return; }
        if (session > session_) {
            session_ = session; revision_ = revision; armed_ = revision != 0;
            observations_ = hits_ = remaining_ = 0;
            return;
        }
        if (!revision || revision < revision_) { armed_ = false; return; }
        revision_ = revision;
    }

    template<typename Fn>
    Answer evaluate(QueryKey k, Admission proof, Fn&& original) {
        if (!armed_ || proof != Admission::proven_pure || !k.expression_id || !k.scope_id || !k.kind)
            return {static_cast<std::uint8_t>(original()), Route::direct};
        if (in_eval_) return {static_cast<std::uint8_t>(original()), Route::nested};
        if (remaining_) {
            --remaining_;
            return {static_cast<std::uint8_t>(original()), Route::cooldown};
        }
        Slot& slot = slots_[index(k)];
        const auto session = session_, revision = revision_;
        if (slot.session == session && slot.revision == revision && slot.expr == k.expression_id &&
            slot.scope == k.scope_id && slot.kind == k.kind) {
            observe(true);
            return {slot.result, Route::hit};
        }
        // Do not publish partial entries; exceptions also release the guard.
        struct Guard { bool& busy; ~Guard() { busy = false; } };
        in_eval_ = true;
        Guard guard{in_eval_};
        const auto v = static_cast<std::uint8_t>(original());
        if (armed_ && session_ == session && revision_ == revision) {
            slot = Slot{session, revision, k.expression_id, k.scope_id, k.kind, v};
            observe(false);
        }
        return {v, Route::miss};
    }
};
static_assert(sizeof(EpochMemo<128>) <= 4352, "one worker should stay close to 4 KiB");

} // namespace turbo::solo
