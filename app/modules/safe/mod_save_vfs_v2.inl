// SPDX-License-Identifier: MIT
// Echelon 3 Strike 3: Async Save Writer (sub_save_async_write) +
//                     VFS Negative Lookup Cache (sub_save_vfs_neg_cache).
// Included from mod_save_zlib.cpp. Clean-room MIT.
#pragma once
#include "../../core/hw_crypto_kernels.h"
#include "directory_path_filter.h"
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif
#include <array>
#include <atomic>
#include <cctype>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <deque>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace turbo::modules {

// Pass 2 Strike 4: Boot-only PHYSFS read-ahead buffer sizing (auto-disabled at hourly_ticks >= 1).
constexpr uint64_t ComputeBootPhysfsBuffer(int64_t file_len) noexcept {
    if (file_len <= 4096) return 0u;
    if (file_len <= 262144) return static_cast<uint64_t>((file_len + 4095LL) & ~4095LL);
    return 262144u;
}
constexpr uint64_t ComputeBootSetBufferSize(uint64_t requested, int64_t file_len) noexcept {
    if (requested == 0u) return 0u; // Strictly preserves ClampSaveBuffer(0) == 0 contract!
    constexpr uint64_t kMaxBootBuf = 256ULL * 1024u;
    if (file_len <= 0) {
        return (requested > kMaxBootBuf) ? kMaxBootBuf : requested;
    }
    const uint64_t ulen = static_cast<uint64_t>(file_len);
    const uint64_t aligned = (ulen >= kMaxBootBuf) ? kMaxBootBuf : ((ulen + 4095ULL) & ~4095ULL);
    return (aligned < 4096u) ? 4096u : aligned;
}

// ==============================================================================
// 1. VFS Path Normalization & Negative Lookup Cache
// ==============================================================================
inline bool ContainsCaseInsensitive(const char* s, size_t len, const char* needle) noexcept {
    const size_t nlen = std::strlen(needle);
    if (nlen == 0 || nlen > len) return false;
    for (size_t i = 0; i + nlen <= len; ++i) {
        bool ok = true;
        for (size_t j = 0; j < nlen; ++j) {
            if (std::tolower(static_cast<unsigned char>(s[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

inline bool IsSaveFilePath(const char* path) noexcept {
    if (!path || !path[0]) return false;
    const size_t len = std::strlen(path);
    return ContainsCaseInsensitive(path, len, ".hoi4") ||
           ContainsCaseInsensitive(path, len, "save games/") ||
           ContainsCaseInsensitive(path, len, "save games\\");
}

inline bool IsTempSavePath(const char* path) noexcept {
    if (!path || !path[0]) return false;
    const size_t len = std::strlen(path);
    return ContainsCaseInsensitive(path, len, "_temp") ||
           ContainsCaseInsensitive(path, len, ".tmp");
}

// Normalizes a VFS path into out[0..cap-1] (lowercase ASCII, '/' separators,
// strips leading './' or '/', collapses '//'). Returns 0 if null, empty, > 255B,
// or if it refers to a dynamic save file (.hoi4 / save games/).
inline size_t NormalizeVfsPath(const char* in, char* out, size_t cap) noexcept {
    if (!in || !out || cap < 2) return 0;
    const char* p = in;
    while (p[0] == '.' && (p[1] == '/' || p[1] == '\\')) p += 2;
    while (p[0] == '/' || p[0] == '\\') ++p;
    size_t w = 0;
    bool prev_slash = false;
    for (; *p != '\0'; ++p) {
        unsigned char c = static_cast<unsigned char>(*p);
        if (c == '\\') c = '/';
        if (c == '/') {
            if (prev_slash) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
            if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + 32u);
        }
        if (w + 1 >= cap || w >= 255u) return 0;
        out[w++] = static_cast<char>(c);
    }
    if (w == 0) return 0;
    out[w] = '\0';
    if (ContainsCaseInsensitive(out, w, ".hoi4") ||
        ContainsCaseInsensitive(out, w, "save games/")) {
        return 0; // Never negative-cache dynamic save paths!
    }
    return w;
}

class VfsNegativeLookupCache {
public:
    static constexpr size_t kShards = 16;
    static constexpr size_t kWays   = 128; // 16 * 128 = 2,048 entries total
    static constexpr size_t kMaxLen = 256;

    bool IsKnownMissing(const char* raw_path) noexcept {
        char norm[kMaxLen]{};
        const size_t nlen = NormalizeVfsPath(raw_path, norm, sizeof(norm));
        if (nlen == 0) return false;
        const uint64_t h = crypto::HashKey64_Dispatch(
            static_cast<uint64_t>(nlen),
            FoldPathBytes(norm, nlen));
        const uint64_t gen = generation_.load(std::memory_order_acquire);
        auto& sh = shards_[h & (kShards - 1u)];
        const size_t slot_idx = static_cast<size_t>((h >> 4u) & (kWays - 1u));
        std::lock_guard<std::mutex> lk(sh.mu);
        const Entry& e = sh.entries[slot_idx];
        if (e.gen == gen && e.len == static_cast<uint16_t>(nlen) &&
            e.hash == h && std::memcmp(e.path, norm, nlen) == 0) {
            hits_.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }
        return false;
    }

    void RememberMissing(const char* raw_path) noexcept {
        char norm[kMaxLen]{};
        const size_t nlen = NormalizeVfsPath(raw_path, norm, sizeof(norm));
        if (nlen == 0) return;
        const uint64_t h = crypto::HashKey64_Dispatch(
            static_cast<uint64_t>(nlen),
            FoldPathBytes(norm, nlen));
        const uint64_t gen = generation_.load(std::memory_order_acquire);
        auto& sh = shards_[h & (kShards - 1u)];
        const size_t slot_idx = static_cast<size_t>((h >> 4u) & (kWays - 1u));
        std::lock_guard<std::mutex> lk(sh.mu);
        Entry& e = sh.entries[slot_idx];
        e.gen = gen;
        e.hash = h;
        e.len = static_cast<uint16_t>(nlen);
        std::memcpy(e.path, norm, nlen);
        e.path[nlen] = '\0';
        misses_.fetch_add(1u, std::memory_order_relaxed);
    }

    // O(1) instant invalidation on any write/mount/unmount/delete/setWriteDir.
    void InvalidateAll() noexcept {
        generation_.fetch_add(1u, std::memory_order_acq_rel);
        invalidations_.fetch_add(1u, std::memory_order_relaxed);
    }

    uint64_t Hits() const noexcept          { return hits_.load(std::memory_order_relaxed); }
    uint64_t Misses() const noexcept        { return misses_.load(std::memory_order_relaxed); }
    uint64_t Invalidations() const noexcept { return invalidations_.load(std::memory_order_relaxed); }

private:
    static uint64_t FoldPathBytes(const char* s, size_t n) noexcept {
        uint64_t h = 0xCBF29CE484222325ULL;
        for (size_t i = 0; i < n; ++i) {
            h ^= static_cast<unsigned char>(s[i]);
            h *= 0x100000001B3ULL;
        }
        return h;
    }

    struct Entry {
        uint64_t gen{0};
        uint64_t hash{0};
        uint16_t len{0};
        char     path[kMaxLen]{};
    };
    struct alignas(64) Shard {
        std::mutex mu;
        std::array<Entry, kWays> entries{};
    };

    std::atomic<uint64_t> generation_{1u};
    std::atomic<uint64_t> hits_{0};
    std::atomic<uint64_t> misses_{0};
    std::atomic<uint64_t> invalidations_{0};
    std::array<Shard, kShards> shards_{};
};

inline bool IsDiagnosticLogPath(const char* path) noexcept {
    if (!path || !path[0]) return false;
    const size_t len = std::strlen(path);
    if (len < 9u) return false;
    // Must end with ".log" (case-insensitive)
    if (std::tolower(static_cast<unsigned char>(path[len - 4u])) != '.' ||
        std::tolower(static_cast<unsigned char>(path[len - 3u])) != 'l' ||
        std::tolower(static_cast<unsigned char>(path[len - 2u])) != 'o' ||
        std::tolower(static_cast<unsigned char>(path[len - 1u])) != 'g') {
        return false;
    }
    if (!ContainsCaseInsensitive(path, len, "logs/") &&
        !ContainsCaseInsensitive(path, len, "logs\\")) {
        return false;
    }
    if (ContainsCaseInsensitive(path, len, ".hoi4") ||
        ContainsCaseInsensitive(path, len, "save") ||
        ContainsCaseInsensitive(path, len, "random") ||
        ContainsCaseInsensitive(path, len, "settings") ||
        ContainsCaseInsensitive(path, len, "config") ||
        ContainsCaseInsensitive(path, len, "dlc_load") ||
        ContainsCaseInsensitive(path, len, "mods_registry")) {
        return false;
    }
    return true;
}

class LogFlushCoalescer {
public:
    static constexpr size_t kSlots = 32u;

    void Track(void* handle, uint64_t now_ms) noexcept {
        if (!handle) return;
        std::lock_guard<std::mutex> lk(mu_);
        size_t free_idx = kSlots;
        for (size_t i = 0; i < kSlots; ++i) {
            if (slots_[i].handle == handle) {
                slots_[i].last_flush_ms = now_ms;
                return;
            }
            if (slots_[i].handle == nullptr && free_idx == kSlots) free_idx = i;
        }
        if (free_idx < kSlots) {
            slots_[free_idx].handle = handle;
            slots_[free_idx].last_flush_ms = now_ms;
        }
    }

    void Untrack(void* handle) noexcept {
        if (!handle) return;
        std::lock_guard<std::mutex> lk(mu_);
        for (size_t i = 0; i < kSlots; ++i) {
            if (slots_[i].handle == handle) {
                slots_[i].handle = nullptr;
                slots_[i].last_flush_ms = 0u;
                return;
            }
        }
    }

    bool ShouldCoalesceFlush(void* handle, uint64_t now_ms, uint64_t window_ms = 300u) noexcept {
        if (!handle) return false;
        std::lock_guard<std::mutex> lk(mu_);
        for (size_t i = 0; i < kSlots; ++i) {
            if (slots_[i].handle == handle) {
                if (now_ms >= slots_[i].last_flush_ms &&
                    (now_ms - slots_[i].last_flush_ms) < window_ms) {
                    return true;
                }
                slots_[i].last_flush_ms = now_ms;
                return false;
            }
        }
        return false;
    }

private:
    struct Slot {
        void*    handle{nullptr};
        uint64_t last_flush_ms{0};
    };
    std::mutex mu_;
    Slot slots_[kSlots]{};
};

// ==============================================================================
// 2. Buffered Async File Write Pipeline (256 KiB coalesced chunks)
//    Only the single background writer thread touches the underlying file handle
//    once TrackHandle() succeeds; ironclad FlushAllPending() barrier precedes
//    any openRead/openWrite/openAppend/delete/exists/stat or Shutdown().
// ==============================================================================
class AsyncFileWritePipeline {
public:
    static constexpr size_t kChunkBytes = 256u * 1024u;
    static constexpr size_t kMaxQueued  = 64u; // 64 * 256 KiB = 16 MiB bounded RAM

    using WriteFn = int64_t(*)(void* handle, const uint8_t* data, size_t len, void* ctx);
    using CloseFn = int(*)(void* handle, void* ctx);

    AsyncFileWritePipeline() = default;
    ~AsyncFileWritePipeline() { StopAndJoin(); }

    void BindCallbacks(WriteFn wfn, CloseFn cfn, void* ctx) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        write_fn_ = wfn;
        close_fn_ = cfn;
        cb_ctx_ = ctx;
    }

    bool Start() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        if (running_) return true;
        if (!write_fn_ || !close_fn_) return false;
        stop_req_ = false;
        try {
            worker_ = std::thread([this]() { WorkerLoop(); });
            running_ = true;
            return true;
        } catch (...) {
            running_ = false;
            return false;
        }
    }

    void StopAndJoin() noexcept {
        FlushAllPending();
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (!running_) return;
            stop_req_ = true;
        }
        cv_work_.notify_all();
        if (worker_.joinable()) worker_.join();
        std::lock_guard<std::mutex> lk(mu_);
        running_ = false;
    }

    bool TrackHandle(void* handle, bool sync_on_close) noexcept {
        if (!handle || !Start()) return false;
        std::lock_guard<std::mutex> lk(handles_mu_);
        if (handles_.count(handle) != 0) return false;
        ActiveFile af{};
        af.sync_on_close = sync_on_close;
        af.buf.reserve(kChunkBytes);
        handles_.emplace(handle, std::move(af));
        // Arm single-slot lock-free fast-path for tiny 13-byte autosave writes (2.92M calls!)
        void* expected_null = nullptr;
        if (fast_handle_.compare_exchange_strong(expected_null, handle, std::memory_order_release)) {
            fast_owner_tid_.store(FastSaveTid(), std::memory_order_release);
            fast_pos_ = 0u;
            fast_sync_close_ = sync_on_close;
            if (fast_buf_.size() != kChunkBytes) fast_buf_.resize(kChunkBytes);
        }
        files_.fetch_add(1u, std::memory_order_relaxed);
        in_flight_.fetch_add(1u, std::memory_order_release);
        return true;
    }

    bool IsTracked(void* handle) noexcept {
        if (in_flight_.load(std::memory_order_acquire) == 0u || !handle) return false;
        if (fast_handle_.load(std::memory_order_relaxed) == handle) return true;
        std::lock_guard<std::mutex> lk(handles_mu_);
        return handles_.count(handle) != 0;
    }

    // Returns true if handle was tracked and bytes were buffered/enqueued.
    bool Write(void* handle, const void* data, size_t len, int64_t& out_ret) noexcept {
        if (in_flight_.load(std::memory_order_acquire) == 0u || !handle) return false;
        // ZERO-MUTEX, ZERO-MAP-LOOKUP fast path for the active single-writer autosave handle!
        if (fast_handle_.load(std::memory_order_relaxed) == handle &&
            fast_owner_tid_.load(std::memory_order_relaxed) == FastSaveTid()) [[likely]] {
            if (len == 0u) { out_ret = 0; return true; }
            if (fast_pos_ + len <= kChunkBytes) [[likely]] {
                std::memcpy(fast_buf_.data() + fast_pos_, data, len);
                fast_pos_ += len;
                fast_bytes_ += static_cast<uint64_t>(len);
                out_ret = static_cast<int64_t>(len);
                return true;
            }
            // Buffer full: flush full 256 KiB chunk to background writer thread
            std::vector<uint8_t> full;
            full.swap(fast_buf_);
            full.resize(fast_pos_);
            fast_buf_.resize(kChunkBytes);
            fast_pos_ = 0u;
            bytes_.fetch_add(fast_bytes_, std::memory_order_relaxed);
            fast_bytes_ = 0u;
            EnqueueJob(handle, std::move(full), false);
            const auto* src = static_cast<const uint8_t*>(data);
            size_t rem = len;
            while (rem > kChunkBytes) {
                std::vector<uint8_t> direct(src, src + kChunkBytes);
                src += kChunkBytes;
                rem -= kChunkBytes;
                EnqueueJob(handle, std::move(direct), false);
            }
            if (rem > 0u) {
                std::memcpy(fast_buf_.data(), src, rem);
                fast_pos_ = rem;
            }
            bytes_.fetch_add(static_cast<uint64_t>(len), std::memory_order_relaxed);
            out_ret = static_cast<int64_t>(len);
            return true;
        }
        {
            std::lock_guard<std::mutex> lk(handles_mu_);
            auto it = handles_.find(handle);
            if (it == handles_.end()) return false;
            if (len == 0) { out_ret = 0; return true; }
            const auto* src = static_cast<const uint8_t*>(data);
            size_t rem = len;
            auto& af = it->second;
            while (rem > 0) {
                const size_t space = kChunkBytes - af.buf.size();
                const size_t take = (rem < space) ? rem : space;
                af.buf.insert(af.buf.end(), src, src + take);
                src += take;
                rem -= take;
                if (af.buf.size() >= kChunkBytes) {
                    std::vector<uint8_t> full;
                    full.swap(af.buf);
                    af.buf.reserve(kChunkBytes);
                    EnqueueJob(handle, std::move(full), false);
                }
            }
            bytes_.fetch_add(static_cast<uint64_t>(len), std::memory_order_relaxed);
            out_ret = static_cast<int64_t>(len);
            return true;
        }
    }

    bool Flush(void* handle, int& out_ret) noexcept {
        if (in_flight_.load(std::memory_order_acquire) == 0u || !handle) return false;
        if (fast_handle_.load(std::memory_order_relaxed) == handle &&
            fast_owner_tid_.load(std::memory_order_relaxed) == FastSaveTid()) {
            if (fast_pos_ > 0u) {
                std::vector<uint8_t> partial;
                partial.swap(fast_buf_);
                partial.resize(fast_pos_);
                fast_buf_.resize(kChunkBytes);
                fast_pos_ = 0u;
                bytes_.fetch_add(fast_bytes_, std::memory_order_relaxed);
                fast_bytes_ = 0u;
                EnqueueJob(handle, std::move(partial), false);
            }
            out_ret = 1;
            return true;
        }
        std::lock_guard<std::mutex> lk(handles_mu_);
        auto it = handles_.find(handle);
        if (it == handles_.end()) return false;
        if (!it->second.buf.empty()) {
            std::vector<uint8_t> partial;
            partial.swap(it->second.buf);
            it->second.buf.reserve(kChunkBytes);
            EnqueueJob(handle, std::move(partial), false);
        }
        out_ret = 1;
        return true;
    }

    // Submits final tail + close job. If sync_on_close (e.g. _temp rename target),
    // waits only for the background queue to finish closing this handle.
    bool Close(void* handle, int& out_ret) noexcept {
        if (in_flight_.load(std::memory_order_acquire) == 0u || !handle) return false;
        bool need_sync = false;
        std::vector<uint8_t> tail;
        if (fast_handle_.load(std::memory_order_relaxed) == handle) {
            if (fast_pos_ > 0u) {
                tail.assign(fast_buf_.data(), fast_buf_.data() + fast_pos_);
                fast_pos_ = 0u;
            }
            bytes_.fetch_add(fast_bytes_, std::memory_order_relaxed);
            fast_bytes_ = 0u;
            need_sync = fast_sync_close_;
            fast_owner_tid_.store(0u, std::memory_order_release);
            fast_handle_.store(nullptr, std::memory_order_release);
            std::lock_guard<std::mutex> lk(handles_mu_);
            handles_.erase(handle);
        } else {
            std::lock_guard<std::mutex> lk(handles_mu_);
            auto it = handles_.find(handle);
            if (it == handles_.end()) return false;
            need_sync = it->second.sync_on_close;
            tail.swap(it->second.buf);
            handles_.erase(it);
        }
        // Keep in_flight_ >= 1 until background thread finishes closing real_handle!
        EnqueueJob(handle, std::move(tail), true);
        if (need_sync) {
            FlushAllPending();
        }
        out_ret = 1;
        return true;
    }

    // Fast-zero-cost barrier when idle. Waits until ALL queued writes and closes complete.
    void FlushAllPending() noexcept {
        if (in_flight_.load(std::memory_order_acquire) == 0u) return;
        barriers_.fetch_add(1u, std::memory_order_relaxed);
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this]() { return queue_.empty() && !writing_job_; });
    }

    uint64_t Files() const noexcept    { return files_.load(std::memory_order_relaxed); }
    uint64_t Bytes() const noexcept    { return bytes_.load(std::memory_order_relaxed) + fast_bytes_; }
    uint64_t Chunks() const noexcept   { return chunks_.load(std::memory_order_relaxed); }
    uint64_t Barriers() const noexcept { return barriers_.load(std::memory_order_relaxed); }
    uint64_t Errors() const noexcept   { return errors_.load(std::memory_order_relaxed); }
    bool     HasInFlight() const noexcept { return in_flight_.load(std::memory_order_acquire) != 0u; }

private:
    static uint32_t FastSaveTid() noexcept {
#if defined(_WIN32) && defined(__x86_64__) && defined(__GNUC__)
        uint32_t tid = 0;
        __asm__("movl %%gs:0x48, %0" : "=r"(tid));
        return tid;
#else
        return 1u;
#endif
    }
    std::atomic<void*>    fast_handle_{nullptr};
    std::atomic<uint32_t> fast_owner_tid_{0};
    std::vector<uint8_t>  fast_buf_{};
    size_t                fast_pos_{0};
    uint64_t              fast_bytes_{0};
    bool                  fast_sync_close_{false};
    struct ActiveFile {
        std::vector<uint8_t> buf;
        bool sync_on_close{false};
    };
    struct Job {
        void* handle{nullptr};
        std::vector<uint8_t> data;
        bool close_handle{false};
    };

    void EnqueueJob(void* handle, std::vector<uint8_t>&& data, bool close_handle) noexcept {
        std::unique_lock<std::mutex> lk(mu_);
        cv_space_.wait(lk, [this]() { return queue_.size() < kMaxQueued || stop_req_; });
        queue_.push_back({handle, std::move(data), close_handle});
        if (!queue_.back().data.empty()) chunks_.fetch_add(1u, std::memory_order_relaxed);
        lk.unlock();
        cv_work_.notify_one();
    }

    void WorkerLoop() noexcept {
        for (;;) {
            Job job{};
            WriteFn wfn = nullptr;
            CloseFn cfn = nullptr;
            void* ctx = nullptr;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_work_.wait(lk, [this]() { return !queue_.empty() || stop_req_; });
                if (queue_.empty() && stop_req_) {
                    writing_job_ = false;
                    cv_done_.notify_all();
                    return;
                }
                job = std::move(queue_.front());
                queue_.pop_front();
                writing_job_ = true;
                wfn = write_fn_;
                cfn = close_fn_;
                ctx = cb_ctx_;
            }
            cv_space_.notify_one();

            if (!job.data.empty() && wfn) {
                const int64_t wr = wfn(job.handle, job.data.data(), job.data.size(), ctx);
                if (wr != static_cast<int64_t>(job.data.size())) {
                    errors_.fetch_add(1u, std::memory_order_relaxed);
                }
            }
            if (job.close_handle) {
                if (cfn) {
                    if (cfn(job.handle, ctx) == 0) {
                        errors_.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
                in_flight_.fetch_sub(1u, std::memory_order_release);
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                writing_job_ = false;
                if (queue_.empty()) cv_done_.notify_all();
            }
        }
    }

    std::mutex handles_mu_;
    std::unordered_map<void*, ActiveFile> handles_;

    std::mutex mu_;
    std::condition_variable cv_work_;
    std::condition_variable cv_space_;
    std::condition_variable cv_done_;
    std::deque<Job> queue_;
    std::thread worker_;
    WriteFn write_fn_{nullptr};
    CloseFn close_fn_{nullptr};
    void*   cb_ctx_{nullptr};
    bool    running_{false};
    bool    stop_req_{false};
    bool    writing_job_{false};

    std::atomic<uint64_t> in_flight_{0};
    std::atomic<uint64_t> files_{0};
    std::atomic<uint64_t> bytes_{0};
    std::atomic<uint64_t> chunks_{0};
    std::atomic<uint64_t> barriers_{0};
    std::atomic<uint64_t> errors_{0};
};

// ==============================================================================
// 3. Win32 UTF-16 Boot Negative Lookup Cache (targets 1.27M failed CreateFileW/
//    GetFileAttributesExW calls during hoi4.exe boot!).
//    Strictly excludes dynamic paths (.hoi4, save games, logs, settings, config,
//    crashes, shadercache, pipes/devices). O(1) instant invalidation on any write,
//    MoveFileExW, or DeleteFileW.
// ==============================================================================
inline size_t NormalizeWin32PathW(const wchar_t* in, wchar_t* out, size_t cap) noexcept {
    if (!in || !in[0] || !out || cap < 4) return 0;
    // Skip devices/pipes/UNC weirdness
    if (in[0] == L'\\' && in[1] == L'\\' && (in[2] == L'.' || in[2] == L'?')) {
        if (in[2] == L'.') return 0;
    }
    size_t w = 0;
    bool prev_slash = false;
    for (const wchar_t* p = in; *p != L'\0'; ++p) {
        wchar_t c = *p;
        if (c == L'/') c = L'\\';
        if (c == L'\\') {
            if (prev_slash && w > 1u) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
            if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32u);
        }
        if (w + 1u >= cap || w >= 259u) return 0;
        out[w++] = c;
    }
    if (w == 0) return 0;
    out[w] = L'\0';
    auto contains_w = [&](const wchar_t* needle) -> bool {
        const size_t nlen = std::wcslen(needle);
        if (nlen == 0 || nlen > w) return false;
        for (size_t i = 0; i + nlen <= w; ++i) {
            if (std::memcmp(out + i, needle, nlen * sizeof(wchar_t)) == 0) return true;
        }
        return false;
    };
    if (contains_w(L".hoi4") || contains_w(L"save games") || contains_w(L"\\logs\\") ||
        contains_w(L"settings.txt") || contains_w(L"config") || contains_w(L"dlc_load") ||
        contains_w(L"mods_registry") || contains_w(L"crashes") || contains_w(L"shadercache") ||
        contains_w(L"cache") || contains_w(L".tmp") || contains_w(L"_temp")) {
        return 0;
    }
    return w;
}

class Win32NegativeLookupCache {
public:
    static constexpr size_t kShards = 16;
    static constexpr size_t kWays   = 256; // 4,096 entries across 16 shards
    static constexpr size_t kMaxLen = 260;

    bool IsKnownMissing(const wchar_t* raw_path, uint32_t& out_err) noexcept {
        wchar_t norm[kMaxLen]{};
        const size_t nlen = NormalizeWin32PathW(raw_path, norm, kMaxLen);
        if (nlen == 0) return false;
        const uint64_t h = crypto::HashKey64_Dispatch(static_cast<uint64_t>(nlen), FoldW(norm, nlen));
        const uint64_t gen = generation_.load(std::memory_order_acquire);
        auto& sh = shards_[h & (kShards - 1u)];
        const size_t slot = static_cast<size_t>((h >> 4u) & (kWays - 1u));
        std::lock_guard<std::mutex> lk(sh.mu);
        const Entry& e = sh.entries[slot];
        if (e.gen == gen && e.len == static_cast<uint16_t>(nlen) &&
            e.hash == h && std::memcmp(e.path, norm, nlen * sizeof(wchar_t)) == 0) {
            out_err = e.last_err;
            hits_.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }
        return false;
    }

    void RememberMissing(const wchar_t* raw_path, uint32_t last_err) noexcept {
        // Cache ONLY unambiguous file/path-not-found errors (2 or 3 on Windows)
        if (last_err != 2u && last_err != 3u) return;
        wchar_t norm[kMaxLen]{};
        const size_t nlen = NormalizeWin32PathW(raw_path, norm, kMaxLen);
        if (nlen == 0) return;
        const uint64_t h = crypto::HashKey64_Dispatch(static_cast<uint64_t>(nlen), FoldW(norm, nlen));
        const uint64_t gen = generation_.load(std::memory_order_acquire);
        auto& sh = shards_[h & (kShards - 1u)];
        const size_t slot = static_cast<size_t>((h >> 4u) & (kWays - 1u));
        std::lock_guard<std::mutex> lk(sh.mu);
        Entry& e = sh.entries[slot];
        e.gen = gen;
        e.hash = h;
        e.len = static_cast<uint16_t>(nlen);
        e.last_err = last_err;
        std::memcpy(e.path, norm, (nlen + 1u) * sizeof(wchar_t));
        misses_.fetch_add(1u, std::memory_order_relaxed);
    }

    void InvalidateAll() noexcept {
        generation_.fetch_add(1u, std::memory_order_acq_rel);
        invalidations_.fetch_add(1u, std::memory_order_relaxed);
    }

    uint64_t Hits() const noexcept          { return hits_.load(std::memory_order_relaxed); }
    uint64_t Misses() const noexcept        { return misses_.load(std::memory_order_relaxed); }
    uint64_t Invalidations() const noexcept { return invalidations_.load(std::memory_order_relaxed); }

private:
    static uint64_t FoldW(const wchar_t* s, size_t n) noexcept {
        uint64_t h = 0xCBF29CE484222325ULL;
        for (size_t i = 0; i < n; ++i) {
            h ^= static_cast<uint64_t>(s[i]);
            h *= 0x100000001B3ULL;
        }
        return h;
    }
    struct Entry {
        uint64_t gen{0};
        uint64_t hash{0};
        uint32_t last_err{0};
        uint16_t len{0};
        wchar_t  path[kMaxLen]{};
    };
    struct alignas(64) Shard {
        std::mutex mu;
        std::array<Entry, kWays> entries{};
    };
    std::atomic<uint64_t> generation_{1u};
    std::atomic<uint64_t> hits_{0};
    std::atomic<uint64_t> misses_{0};
    std::atomic<uint64_t> invalidations_{0};
    std::array<Shard, kShards> shards_{};
};

// ==============================================================================
// 4. DirectorySnapshot in RAM (Mega-Pass 1 Strike 1: sub_save_dir_snapshot)
//    Scans game install dir + Paradox user dir (excluding dynamic subtrees)
//    once at early init into a flat open-addressed hash table so 1.27M unique
//    missing CreateFileW / GetFileAttributesExW lookups fail in ~10 ns without
//    entering the Windows kernel.
//    ZERO thread_local (__emutls-free), strict fail-closed on mutation/canary.
// ==============================================================================
enum class DirSnapVerdict : uint8_t {
    Passthrough       = 0,
    Found             = 1,
    MissingWithParent = 2, // ERROR_FILE_NOT_FOUND (2)
    MissingNoParent   = 3, // ERROR_PATH_NOT_FOUND (3)
};

struct DirSnapFileMeta {
    uint32_t attrs{0};
    uint32_t size_hi{0};
    uint32_t size_lo{0};
    uint32_t pad{0};
    uint64_t ft_create{0};
    uint64_t ft_access{0};
    uint64_t ft_write{0};
    uint8_t  valid{0};
    uint8_t  pad2[7]{};
};

class DirectorySnapshot {
public:
    static constexpr size_t   kMaxRoots          = 2;
    static constexpr size_t   kMaxNormLen        = 1024;
    static constexpr uint32_t kCanaryLimit       = 256u;
    static constexpr uint32_t kDirectoryAttribute = 0x10u;
#ifdef _WIN32
    static_assert(kDirectoryAttribute == FILE_ATTRIBUTE_DIRECTORY);
#endif
    static constexpr uint32_t kUncertainChildSpelling = 1u; // internal DirSnapFileMeta::pad
    static constexpr size_t kMaxEntries = 262144u;
    static constexpr size_t kMaxPathChars = 32u * 1024u * 1024u;

    static bool ContainsRelInsensitive(const wchar_t* s, size_t len, const wchar_t* needle) noexcept {
        const size_t nlen = std::wcslen(needle);
        if (nlen == 0 || nlen > len) return false;
        for (size_t i = 0; i + nlen <= len; ++i) {
            if (std::memcmp(s + i, needle, nlen * sizeof(wchar_t)) == 0) return true;
        }
        return false;
    }

    // Input must already be normalized lowercase with '\' separators.
    static bool IsExcludedDynamicRelPath(const wchar_t* rel, size_t len) noexcept {
        return rel && directory_path_filter::is_dynamic({rel, len});
    }

    // Pass 6 Strike 3: Exclude plugin/loader/log/crash artifacts from env_digest ONLY
    // (still indexed for VFS lookups). Input must be normalized lowercase with '\'.
    static bool IsExcludedEnvDigestRelPath(const wchar_t* rel, size_t len) noexcept {
        if (!rel || len == 0) return false;
        auto eq_w = [&](const wchar_t* s) noexcept -> bool {
            const size_t sl = std::wcslen(s);
            return len == sl && std::memcmp(rel, s, sl * sizeof(wchar_t)) == 0;
        };
        auto starts_w = [&](const wchar_t* pfx) noexcept -> bool {
            const size_t pl = std::wcslen(pfx);
            return len >= pl && std::memcmp(rel, pfx, pl * sizeof(wchar_t)) == 0;
        };
        auto ends_w = [&](const wchar_t* sfx) noexcept -> bool {
            const size_t sl = std::wcslen(sfx);
            return len >= sl && std::memcmp(rel + (len - sl), sfx, sl * sizeof(wchar_t)) == 0;
        };
        if (eq_w(L"version.dll") || eq_w(L"version.dll.bak")) return true;
        if (starts_w(L"plugins\\")) return true;
        if (ContainsRelInsensitive(rel, len, L"hoi4_turbo") ||
            ContainsRelInsensitive(rel, len, L"clausewitzx")) return true;
        static constexpr const wchar_t* const kSuffixes[] = {
            L".log", L".dmp", L".bak", L".tmp", L".pdb", L".old"
        };
        for (const wchar_t* sfx : kSuffixes) {
            if (ends_w(sfx)) return true;
        }
        return false;
    }

    // Normalizes an absolute Windows path into out[0..cap-1] (lowercase, '\' sep,
    // collapses duplicate slashes and '.', rejects '..', aliases and extended/device prefixes,
    // trims trailing backslash except "X:\"). Rejects relative/UNC/device paths.
    static bool NormalizePathStack(const wchar_t* in, wchar_t* out, size_t cap, size_t& out_len,
                                   bool* directory_hint = nullptr) noexcept {
        out_len = 0;
        if (!in || !in[0] || !out || cap < 8) return false;
        const wchar_t* p = in;
        // A device/extended namespace is not subject to ordinary Win32 path
        // normalization. It is not safe to reuse an ordinary path's metadata.
        const wchar_t d0 = p[0];
        const bool is_drive = ((d0 >= L'A' && d0 <= L'Z') || (d0 >= L'a' && d0 <= L'z')) &&
                              p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
        if (!is_drive) return false;

        wchar_t tmp[kMaxNormLen];
        size_t tlen = 0;
        for (; *p != L'\0'; ++p) {
            if (tlen + 1u >= kMaxNormLen || tlen + 1u >= cap) return false;
            wchar_t c = *p;
            if (c == L'/') c = L'\\';
            else if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32u);
            tmp[tlen++] = c;
        }
        tmp[tlen] = L'\0';

        const wchar_t* src = tmp;
        size_t slen = tlen;
        // Keep non-ASCII UTF-16 code units verbatim. Locale case maps are not
        // a proof of NTFS name equivalence (nor of equal UTF-16 length).
        // Canonicalize segments ('\', '.', '..') without popping past "X:\"
        out[0] = src[0];
        out[1] = L':';
        out[2] = L'\\';
        size_t w = 3u;
        size_t i = 3u;
        while (i < slen) {
            while (i < slen && src[i] == L'\\') ++i;
            if (i >= slen) break;
            const size_t seg_start = i;
            while (i < slen && src[i] != L'\\') ++i;
            const size_t seg_len = i - seg_start;
            if (seg_len == 1u && src[seg_start] == L'.') {
                continue;
            }
            // Leave parent traversal, short names, streams, DOS devices and
            // Win32 trailing-dot/space aliases to the real filesystem.
            if (directory_path_filter::ambiguous_component({src + seg_start, seg_len})) return false;
            if (w > 3u && out[w - 1u] != L'\\') {
                if (w + 1u >= cap) return false;
                out[w++] = L'\\';
            }
            if (w + seg_len >= cap) return false;
            std::memcpy(out + w, src + seg_start, seg_len * sizeof(wchar_t));
            w += seg_len;
        }
        // Trim trailing '\' unless it's drive root "X:\"
        while (w > 3u && out[w - 1u] == L'\\') --w;
        out[w] = L'\0';
        out_len = w;
        if (directory_hint) {
            *directory_hint = src[slen - 1u] == L'\\' ||
                (slen > 1u && src[slen - 1u] == L'.' && src[slen - 2u] == L'\\');
        }
        return true;
    }

    static uint64_t HashNormalized(const wchar_t* s, size_t len) noexcept {
        const auto* bytes = reinterpret_cast<const uint8_t*>(s);
        const size_t nbytes = len * sizeof(wchar_t);
        uint64_t acc = 0x9E3779B97F4A7C15ULL ^ static_cast<uint64_t>(len);
        size_t i = 0;
        for (; i + 8u <= nbytes; i += 8u) {
            uint64_t chunk = 0;
            std::memcpy(&chunk, bytes + i, 8u);
            acc = crypto::HashKey64_Dispatch(acc, chunk);
        }
        if (i < nbytes) {
            uint64_t tail = 0;
            std::memcpy(&tail, bytes + i, nbytes - i);
            acc = crypto::HashKey64_Dispatch(acc, tail);
        }
        return acc ? acc : 1ULL;
    }

    ~DirectorySnapshot() {
        EndBootPhase();
    }

    DirectorySnapshot() = default;
    DirectorySnapshot(const DirectorySnapshot&) = delete;
    DirectorySnapshot& operator=(const DirectorySnapshot&) = delete;

    static void* OsAllocBytes(size_t bytes) noexcept {
        if (bytes == 0) return nullptr;
#ifdef _WIN32
        return VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
#else
        return std::malloc(bytes);
#endif
    }
    static void OsFreeBytes(void* p) noexcept {
        if (!p) return;
#ifdef _WIN32
        VirtualFree(p, 0, MEM_RELEASE);
#else
        std::free(p);
#endif
    }

    // Minimal POD dynamic array backed strictly by VirtualAlloc (0 mimalloc / CRT heap usage!).
    template<typename T>
    struct OsBuf {
        T*     data{nullptr};
        size_t size{0};
        size_t cap{0};

        ~OsBuf() { Reset(); }
        OsBuf() = default;
        OsBuf(const OsBuf&) = delete;
        OsBuf& operator=(const OsBuf&) = delete;

        void Reset() noexcept {
            if (data) { OsFreeBytes(data); data = nullptr; }
            size = 0;
            cap = 0;
        }
        bool Reserve(size_t n) noexcept {
            if (n <= cap) return true;
            size_t ncap = cap ? cap : 256u;
            while (ncap < n) {
                if (ncap > (SIZE_MAX >> 1u)) return false;
                ncap <<= 1u;
            }
            if (ncap > SIZE_MAX / sizeof(T)) return false;
            const size_t bytes = ncap * sizeof(T);
            T* nd = static_cast<T*>(OsAllocBytes(bytes));
            if (!nd) return false;
            if (data && size > 0) std::memcpy(nd, data, size * sizeof(T));
            if (data) OsFreeBytes(data);
            data = nd;
            cap = ncap;
            return true;
        }
        bool Push(const T& v) noexcept {
            if (size == SIZE_MAX || (size == cap && !Reserve(size + 1u))) return false;
            data[size++] = v;
            return true;
        }
        bool Append(const T* src, size_t n) noexcept {
            if (n == 0) return true;
            if (n > SIZE_MAX - size || (size + n > cap && !Reserve(size + n))) return false;
            std::memcpy(data + size, src, n * sizeof(T));
            size += n;
            return true;
        }
    };

    bool BuildFromRoots(const std::vector<std::wstring>& raw_roots) noexcept {
#ifndef _WIN32
        (void)raw_roots;
        return false;
#else
        LARGE_INTEGER freq{}, t0{}, t1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);

        std::unique_lock index_lock(index_mu_);
        struct Building {
            std::atomic<bool>& flag;
            explicit Building(std::atomic<bool>& f) : flag(f) { flag.store(true, std::memory_order_release); }
            ~Building() { flag.store(false, std::memory_order_release); }
        } rebuilding(building_);
        built_.store(false, std::memory_order_release);
        boot_phase_.store(false, std::memory_order_release);
        ForceReleaseBuffers();

        root_count_ = 0;
        indexed_entries_ = 0;
        env_digest_lo_ = 0;
        env_digest_hi_ = 0;
        map_digest_lo_ = 0;
        map_digest_hi_ = 0;
        digests_ready_.store(false, std::memory_order_release);
        for (size_t i = 0; i < kMaxRoots; ++i) {
            root_dirty_[i].store(false, std::memory_order_relaxed);
            root_complete_[i] = false;
            roots_[i][0] = L'\0';
            root_len_[i] = 0;
        }
        canary_ok_.store(0u, std::memory_order_relaxed);
        canary_tripped_.store(false, std::memory_order_relaxed);
        pos_canary_ok_.store(0u, std::memory_order_relaxed);
        pos_canary_tripped_.store(false, std::memory_order_relaxed);
        cfw_blocked_.store(0u, std::memory_order_relaxed);
        gfae_blocked_.store(0u, std::memory_order_relaxed);
        gfae_pos_hits_.store(0u, std::memory_order_relaxed);
        passthrough_.store(0u, std::memory_order_relaxed);
        release_state_.store(0u, std::memory_order_release);

        struct BuildItem { uint32_t off; uint32_t len; DirSnapFileMeta meta; };
        // The arena already owns the full path; the DFS stack holds an offset,
        // never a pointer (arena growth can relocate it).
        struct DirEntry { uint32_t item, len; };
        struct FindGuard {
            HANDLE h;
            ~FindGuard() { FindClose(h); }
        };
        if (raw_roots.empty() || raw_roots.size() > kMaxRoots) return false;

        OsBuf<wchar_t>   arena_tmp;
        OsBuf<BuildItem> items;
        OsBuf<uint64_t>  hashes;
        OsBuf<DirEntry>  dir_stack;
        if (!arena_tmp.Reserve(2u * 1024u * 1024u) ||
            !items.Reserve(32768u) ||
            !hashes.Reserve(32768u) ||
            !dir_stack.Reserve(512u)) {
            return false;
        }

        auto add_entry = [&](const wchar_t* norm_path, size_t nlen, const DirSnapFileMeta& meta) -> bool {
            if (nlen == 0 || nlen >= kMaxNormLen) return false;
            if (items.size >= kMaxEntries || nlen + 1u > kMaxPathChars - arena_tmp.size) return false;
            const uint32_t off = static_cast<uint32_t>(arena_tmp.size);
            if (!arena_tmp.Append(norm_path, nlen)) return false;
            const wchar_t nul = L'\0';
            if (!arena_tmp.Push(nul)) return false;
            if (!items.Push({off, static_cast<uint32_t>(nlen), meta})) return false;
            if (!hashes.Push(HashNormalized(norm_path, nlen))) return false;
            return true;
        };

        auto pack_ft = [](const FILETIME& ft) noexcept -> uint64_t {
            return (static_cast<uint64_t>(ft.dwHighDateTime) << 32u) | static_cast<uint64_t>(ft.dwLowDateTime);
        };

        for (const auto& rr : raw_roots) {

            wchar_t norm_root[kMaxNormLen]{};
            size_t rlen = 0;
            if (!NormalizePathStack(rr.c_str(), norm_root, kMaxNormLen, rlen) || rlen <= 3u) return false;
            for (size_t old = 0u; old < root_count_; ++old) {
                const size_t ol = root_len_[old];
                const size_t n = rlen < ol ? rlen : ol;
                if (std::memcmp(norm_root, roots_[old], n * sizeof(wchar_t)) == 0 &&
                    (rlen == ol || (rlen > ol ? norm_root[ol] : roots_[old][rlen]) == L'\\')) return false;
            }
            WIN32_FILE_ATTRIBUTE_DATA rfad{};
            if (!GetFileAttributesExW(norm_root, GetFileExInfoStandard, &rfad) ||
                (rfad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
                    FILE_ATTRIBUTE_DIRECTORY) return false;
            DirSnapFileMeta rmeta{};
            rmeta.attrs = rfad.dwFileAttributes;
            rmeta.size_hi = rfad.nFileSizeHigh;
            rmeta.size_lo = rfad.nFileSizeLow;
            rmeta.ft_create = pack_ft(rfad.ftCreationTime);
            rmeta.ft_access = pack_ft(rfad.ftLastAccessTime);
            rmeta.ft_write  = pack_ft(rfad.ftLastWriteTime);
            rmeta.valid = 1u;

            const size_t ri = root_count_++;
            std::memcpy(roots_[ri], norm_root, (rlen + 1u) * sizeof(wchar_t));
            root_len_[ri] = rlen;
            root_complete_[ri] = true;
            // A differently cased ancestor must not redirect the root itself.
            // Verify each ancestor once per root, not once per file.
            wchar_t ancestor[kMaxNormLen];
            std::memcpy(ancestor, norm_root, (rlen + 1u) * sizeof(wchar_t));
            for (size_t j = 3u; j <= rlen; ++j) {
                if (j != 3u && j != rlen && ancestor[j] != L'\\') continue;
                const auto keep = ancestor[j];
                ancestor[j] = L'\0';
                const bool normal = HasOrdinaryDirectoryNames(ancestor);
                ancestor[j] = keep;
                if (!normal) return false;
            }
            if (!add_entry(norm_root, rlen, rmeta)) return false;

            dir_stack.size = 0;
            if (!dir_stack.Push({static_cast<uint32_t>(items.size - 1u), static_cast<uint32_t>(rlen)})) return false;

            while (dir_stack.size > 0) {
                const DirEntry cur = dir_stack.data[--dir_stack.size];
                // Keep one directory's prefix stable across child insertions.
                wchar_t pat[kMaxNormLen + 4];
                std::memcpy(pat, arena_tmp.data + items.data[cur.item].off, cur.len * sizeof(wchar_t));
                pat[cur.len] = L'\0';
                if (cur.len != rlen && !HasOrdinaryDirectoryNames(pat)) {
                    // Unknown/reparse/case-sensitive subtree: never use folded keys within it.
                    root_complete_[ri] = false;
                    continue;
                }
                size_t pl = cur.len;
                if (pl > 0 && pat[pl - 1u] != L'\\') pat[pl++] = L'\\';
                pat[pl++] = L'*';
                pat[pl] = L'\0';

                WIN32_FIND_DATAW fd{};
                HANDLE hf = FindFirstFileExW(pat, FindExInfoStandard, &fd,
                                             FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
                if (hf == INVALID_HANDLE_VALUE) {
                    if (GetLastError() == ERROR_FILE_NOT_FOUND) continue; // empty directory
                    return false; // partial enumeration cannot prove absence
                }
                const FindGuard guard{hf};
                do {
                    const wchar_t* name = fd.cFileName;
                    if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                        continue;
                    }
                    const size_t name_len = std::wcslen(name);
                    // A non-ASCII name or non-tilde short alias can be equivalent
                    // to a spelling our ASCII fold does not cover. Do not infer
                    // absence inside that directory; exact hits are still useful.
                    bool uncertain_spelling = fd.cAlternateFileName[0] != 0 &&
                                              std::wcschr(fd.cAlternateFileName, L'~') == nullptr;
                    for (size_t j = 0u; !uncertain_spelling && j < name_len; ++j)
                        uncertain_spelling = name[j] >= 128;
                    if (uncertain_spelling) items.data[cur.item].meta.pad |= kUncertainChildSpelling;
                    wchar_t full[kMaxNormLen];
                    size_t fl = cur.len;
                    const bool need_sep = (fl > 0 && pat[fl - 1u] != L'\\');
                    if (fl + (need_sep ? 1u : 0u) + name_len + 1u > kMaxNormLen) {
                        root_complete_[ri] = false;
                        continue;
                    }
                    std::memcpy(full, pat, fl * sizeof(wchar_t));
                    if (need_sep) full[fl++] = L'\\';
                    std::memcpy(full + fl, name, (name_len + 1u) * sizeof(wchar_t));

                    wchar_t norm_child[kMaxNormLen];
                    size_t clen = 0;
                    if (!NormalizePathStack(full, norm_child, kMaxNormLen, clen)) {
                        root_complete_[ri] = false;
                        continue;
                    }
                    if (clen <= rlen + 1u) continue;
                    const wchar_t* rel = norm_child + rlen + 1u;
                    const size_t rel_len = clen - (rlen + 1u);
                    if (IsExcludedDynamicRelPath(rel, rel_len)) continue;
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
                        // Never traverse or synthesize metadata for a link. An ordinary
                        // sibling can still hit, but misses/digests are not authoritative.
                        root_complete_[ri] = false;
                        continue;
                    }

                    DirSnapFileMeta cmeta{};
                    cmeta.attrs     = fd.dwFileAttributes;
                    cmeta.size_hi   = fd.nFileSizeHigh;
                    cmeta.size_lo   = fd.nFileSizeLow;
                    cmeta.ft_create = pack_ft(fd.ftCreationTime);
                    cmeta.ft_access = pack_ft(fd.ftLastAccessTime);
                    cmeta.ft_write  = pack_ft(fd.ftLastWriteTime);
                    cmeta.valid     = 1u;
                    if (!add_entry(norm_child, clen, cmeta)) return false;
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0u &&
                        !IsExcludedEnvDigestRelPath(rel, rel_len)) {
                        const uint64_t ph = hashes.data[hashes.size - 1u];
                        const uint64_t sz_packed = (static_cast<uint64_t>(cmeta.size_hi) << 32u) |
                                                   static_cast<uint64_t>(cmeta.size_lo);
                        const uint64_t h1 = crypto::HashKey64_Dispatch(ph, sz_packed ^ cmeta.ft_write);
                        const uint64_t h2 = crypto::HashKey64_Dispatch(ph ^ 0xA5A5A5A55A5A5A5AULL,
                                                                       cmeta.ft_write + sz_packed);
                        env_digest_lo_ ^= h1;
                        env_digest_hi_ += h2;
                        const bool is_map_rel =
                            (rel_len >= 4u && std::memcmp(rel, L"map\\", 4u * sizeof(wchar_t)) == 0) ||
                            (rel_len >= 15u && std::memcmp(rel, L"common\\defines\\", 15u * sizeof(wchar_t)) == 0) ||
                            (rel_len >= 4u && std::memcmp(rel, L"mod\\", 4u * sizeof(wchar_t)) == 0);
                        if (is_map_rel) {
                            map_digest_lo_ ^= h1;
                            map_digest_hi_ += h2;
                        }
                    }
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u &&
                        (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0u) {
                        if (!dir_stack.Push({static_cast<uint32_t>(items.size - 1u),
                                             static_cast<uint32_t>(clen)})) return false;
                    }
                } while (FindNextFileW(hf, &fd));
                if (GetLastError() != ERROR_NO_MORE_FILES) return false;
            }
        }

        if (root_count_ == 0 || items.size == 0 || items.size != hashes.size) return false;
        dir_stack.Reset();

        // Allocate final read-only arena and open-addressed hash table via VirtualAlloc
        const size_t arena_bytes = arena_tmp.size * sizeof(wchar_t);
        size_t cap = 64u;
        while (cap * 9u < items.size * 20u) cap <<= 1u;
        const size_t table_bytes = cap * sizeof(Slot);

        wchar_t* final_arena = static_cast<wchar_t*>(OsAllocBytes(arena_bytes));
        Slot*    final_table = static_cast<Slot*>(OsAllocBytes(table_bytes));
        if (!final_arena || !final_table) {
            OsFreeBytes(final_arena);
            OsFreeBytes(final_table);
            return false;
        }
        std::memcpy(final_arena, arena_tmp.data, arena_bytes);
        for (size_t i = 0; i < cap; ++i) final_table[i] = Slot{};
        const size_t mask = cap - 1u;

        uint64_t entries_added = 0;
        for (size_t i = 0; i < items.size; ++i) {
            const uint64_t h = hashes.data[i];
            const uint32_t off = items.data[i].off;
            const uint32_t len = items.data[i].len;
            size_t slot = static_cast<size_t>(h & mask);

            while (final_table[slot].hash != 0u) {
                if (final_table[slot].hash == h && final_table[slot].len == len &&
                    std::memcmp(final_arena + final_table[slot].off, final_arena + off,
                                static_cast<size_t>(len) * sizeof(wchar_t)) == 0) {
                    // A case-fold collision or changed directory is ambiguous.
                    OsFreeBytes(final_arena);
                    OsFreeBytes(final_table);
                    return false;
                }
                slot = (slot + 1u) & mask;
            }
            final_table[slot] = {h, off, len, items.data[i].meta};
            ++entries_added;
        }

        arena_buf_ = final_arena;
        arena_bytes_ = arena_bytes;
        table_buf_ = final_table;
        table_bytes_ = table_bytes;
        table_mask_ = mask;
        indexed_entries_ = entries_added;
        bool all_complete = true;
        for (size_t i = 0; i < root_count_; ++i) all_complete = all_complete && root_complete_[i];
        digests_ready_.store(all_complete, std::memory_order_release);

        QueryPerformanceCounter(&t1);
        build_ms_ = (freq.QuadPart > 0)
            ? (static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart))
            : 0.0;
        boot_phase_.store(true, std::memory_order_release);
        release_state_.store(0u, std::memory_order_release);
        built_.store(true, std::memory_order_release);
        return true;
#endif
    }

    bool BuildDefaultHoi4Roots() noexcept {
#ifndef _WIN32
        return false;
#else
        std::vector<std::wstring> roots;
        wchar_t exe_path[kMaxNormLen]{};
        const DWORD n = GetModuleFileNameW(nullptr, exe_path, static_cast<DWORD>(kMaxNormLen));
        if (n == 0u || n >= kMaxNormLen) return BuildFromRoots({});
        std::wstring dir(exe_path, n);
        const size_t slash = dir.find_last_of(L"\\/");
        if (slash == std::wstring::npos || slash <= 2u) return BuildFromRoots({});
        dir.resize(slash);
        roots.push_back(std::move(dir));
        wchar_t user_prof[kMaxNormLen]{};
        const DWORD un = GetEnvironmentVariableW(L"USERPROFILE", user_prof, static_cast<DWORD>(kMaxNormLen));
        if (un == 0u || un >= kMaxNormLen) return BuildFromRoots({});
        std::wstring pdx_dir(user_prof, un);
        if (pdx_dir.back() != L'\\' && pdx_dir.back() != L'/') pdx_dir.push_back(L'\\');
        pdx_dir.append(L"Documents\\Paradox Interactive\\Hearts of Iron IV");
        const DWORD attrs = GetFileAttributesW(pdx_dir.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) return BuildFromRoots({});
        } else {
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u) return BuildFromRoots({});
            roots.push_back(std::move(pdx_dir));
        }
        return BuildFromRoots(roots);
#endif
    }

    void EndBootPhase() noexcept {
        // Stop admission before waiting for existing readers. Repeat under the
        // lock in case an in-progress builder published in between.
        boot_phase_.store(false, std::memory_order_release);
        std::unique_lock index_lock(index_mu_);
        boot_phase_.store(false, std::memory_order_release);
        ForceReleaseBuffers();
        release_state_.store(2u, std::memory_order_release);
    }

    DirSnapVerdict QueryWithMeta(const wchar_t* raw_path, DirSnapFileMeta& out_meta) noexcept {
        out_meta = {};
        if (!boot_phase_.load(std::memory_order_relaxed)) [[unlikely]] {
            return DirSnapVerdict::Passthrough;
        }
        if (!built_.load(std::memory_order_acquire) ||
            canary_tripped_.load(std::memory_order_relaxed) || !raw_path) {
            return DirSnapVerdict::Passthrough;
        }
        // Do not wait on a build or retirement. A reader holds the same
        // generation of table, roots and arena throughout its entire lookup.
        std::shared_lock index_lock(index_mu_, std::try_to_lock);
        if (!index_lock.owns_lock() || !boot_phase_.load(std::memory_order_acquire) ||
            !built_.load(std::memory_order_acquire) || !table_buf_ || !arena_buf_)
            return DirSnapVerdict::Passthrough;

        DirSnapVerdict verdict = DirSnapVerdict::Passthrough;
        wchar_t norm[kMaxNormLen]{};
        size_t nlen = 0;
        bool directory_hint = false;
        if (NormalizePathStack(raw_path, norm, kMaxNormLen, nlen, &directory_hint)) {
            size_t matched_ri = kMaxRoots;
            for (size_t ri = 0; ri < root_count_; ++ri) {
                const size_t rl = root_len_[ri];
                if (nlen >= rl &&
                    (nlen == rl || norm[rl] == L'\\') &&
                    std::memcmp(norm, roots_[ri], rl * sizeof(wchar_t)) == 0) {
                    matched_ri = ri;
                    break;
                }
            }
            if (matched_ri < kMaxRoots &&
                !root_dirty_[matched_ri].load(std::memory_order_acquire)) {
                const size_t rl = root_len_[matched_ri];
                const bool excluded = (nlen > rl + 1u) &&
                    IsExcludedDynamicRelPath(norm + rl + 1u, nlen - (rl + 1u));
                if (!excluded) {
                    if (LookupNormalized(norm, nlen, out_meta)) {
                        if (!directory_hint || (out_meta.attrs & kDirectoryAttribute) != 0u) {
                            verdict = DirSnapVerdict::Found;
                        } else { out_meta = {}; }
                    } else if (root_complete_[matched_ri] && !directory_hint) {
                        size_t end = nlen;
                        bool direct = true;
                        // The first existing ancestor covers the first missing
                        // component. Its child-name namespace must be authoritative.
                        while (end > rl) {
                            while (end > rl && norm[end - 1u] != L'\\') --end;
                            if (end <= rl) break;
                            --end;
                            DirSnapFileMeta parent{};
                            if (LookupNormalized(norm, end, parent)) {
                                if ((parent.attrs & kDirectoryAttribute) == 0u) {
                                    verdict = DirSnapVerdict::MissingNoParent;
                                } else if ((parent.pad & kUncertainChildSpelling) == 0u) {
                                    verdict = direct ? DirSnapVerdict::MissingWithParent : DirSnapVerdict::MissingNoParent;
                                }
                                break;
                            }
                            direct = false;
                        }
                    }
                }
                if (root_dirty_[matched_ri].load(std::memory_order_acquire)) {
                    out_meta = {};
                    verdict = DirSnapVerdict::Passthrough;
                }
            }
        }
        return verdict;
    }

    DirSnapVerdict Query(const wchar_t* raw_path) noexcept {
        DirSnapFileMeta dummy{};
        return QueryWithMeta(raw_path, dummy);
    }

    // A named mutation invalidates both containing and nested roots.
    void OnPathMutated(const wchar_t* raw_path) noexcept {
        if (!raw_path || (!boot_phase_.load(std::memory_order_acquire) &&
                          !building_.load(std::memory_order_acquire))) return;
        std::shared_lock index_lock(index_mu_);
        if (!built_.load(std::memory_order_acquire) || !boot_phase_.load(std::memory_order_acquire)) return;
        wchar_t norm[kMaxNormLen]{};
        size_t nlen = 0;
        if (!NormalizePathStack(raw_path, norm, kMaxNormLen, nlen)) {
            // Alias/relative mutation cannot be assigned to a root with certainty.
            for (auto& dirty : root_dirty_) dirty.store(true, std::memory_order_release);
            digests_ready_.store(false, std::memory_order_release);
            return;
        }
        for (size_t ri = 0; ri < root_count_; ++ri) {
            const size_t rl = root_len_[ri];
            const bool ancestor = nlen < rl && (nlen == 3u || roots_[ri][nlen] == L'\\') &&
                                  std::memcmp(norm, roots_[ri], nlen * sizeof(wchar_t)) == 0;
            const bool inside = nlen >= rl && (nlen == rl || norm[rl] == L'\\') &&
                                std::memcmp(norm, roots_[ri], rl * sizeof(wchar_t)) == 0;
            if (!inside && !ancestor) continue;
            if (inside && nlen > rl + 1u && IsExcludedDynamicRelPath(norm + rl + 1u, nlen - (rl + 1u))) continue;
            root_dirty_[ri].store(true, std::memory_order_release);
            digests_ready_.store(false, std::memory_order_release);
        }
    }

    bool     NeedsPosCanaryCheck() const noexcept { return pos_canary_ok_.load(std::memory_order_relaxed) < kCanaryLimit; }
    void     RecordPosCanaryPass() noexcept       { pos_canary_ok_.fetch_add(1u, std::memory_order_relaxed); }
    void     TripPosCanary() noexcept             { pos_canary_tripped_.store(true, std::memory_order_release); }
    bool     IsPosCanaryTripped() const noexcept  { return pos_canary_tripped_.load(std::memory_order_relaxed); }
    void     RecordGfaePosHit() noexcept          { gfae_pos_hits_.fetch_add(1u, std::memory_order_relaxed); }
    uint64_t GfaePosHits() const noexcept         { return gfae_pos_hits_.load(std::memory_order_relaxed); }

    bool     NeedsCanaryCheck() const noexcept { return canary_ok_.load(std::memory_order_relaxed) < kCanaryLimit; }
    void     RecordCanaryPass() noexcept       { canary_ok_.fetch_add(1u, std::memory_order_relaxed); }
    void     TripCanary() noexcept             { canary_tripped_.store(true, std::memory_order_release); }
    bool     IsCanaryTripped() const noexcept  { return canary_tripped_.load(std::memory_order_relaxed); }
    bool     IsBuilt() const noexcept          { return built_.load(std::memory_order_acquire); }
    bool     IsBootPhase() const noexcept      { return boot_phase_.load(std::memory_order_relaxed); }
    bool     IsReleased() const noexcept       { return release_state_.load(std::memory_order_acquire) == 2u; }
    bool     DigestsReady() const noexcept     { return digests_ready_.load(std::memory_order_acquire); }
    void EnvDigest(uint64_t& lo, uint64_t& hi) const noexcept {
        std::shared_lock lk(index_mu_); lo = env_digest_lo_; hi = env_digest_hi_;
    }
    bool ReadPublishedDigests(uint64_t& el, uint64_t& eh, uint64_t& ml, uint64_t& mh) const noexcept {
        std::shared_lock lk(index_mu_, std::try_to_lock);
        if (!lk.owns_lock() || !digests_ready_.load(std::memory_order_acquire)) { el=eh=ml=mh=0; return false; }
        el=env_digest_lo_; eh=env_digest_hi_; ml=map_digest_lo_; mh=map_digest_hi_;
        if (!digests_ready_.load(std::memory_order_acquire)) { el=eh=ml=mh=0; return false; }
        return true;
    }
    void MapDigest(uint64_t& lo, uint64_t& hi) const noexcept {
        std::shared_lock lk(index_mu_); lo = map_digest_lo_; hi = map_digest_hi_;
    }
    bool     IsRootDirty(size_t i) const noexcept { return i < kMaxRoots && root_dirty_[i].load(std::memory_order_acquire); }
    void     RecordCfwBlocked() noexcept       { cfw_blocked_.fetch_add(1u, std::memory_order_relaxed); }
    void     RecordGfaeBlocked() noexcept      { gfae_blocked_.fetch_add(1u, std::memory_order_relaxed); }
    void     RecordPassthrough() noexcept      { passthrough_.fetch_add(1u, std::memory_order_relaxed); }
    uint64_t IndexedEntries() const noexcept   { std::shared_lock lk(index_mu_); return indexed_entries_; }
    double   BuildMs() const noexcept          { std::shared_lock lk(index_mu_); return build_ms_; }
    uint64_t CfwBlocked() const noexcept       { return cfw_blocked_.load(std::memory_order_relaxed); }
    uint64_t GfaeBlocked() const noexcept      { return gfae_blocked_.load(std::memory_order_relaxed); }
    uint64_t Passthrough() const noexcept      { return passthrough_.load(std::memory_order_relaxed); }

private:
#ifdef _WIN32
    static bool HasOrdinaryDirectoryNames(const wchar_t* path) noexcept {
        // The ABI value FileCaseSensitiveInfo (Windows 10 1803+) is 23, also
        // when an older SDK omits its enumerator. Unsupported status means unknown.
        HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        FILE_ATTRIBUTE_TAG_INFO tag{};
        struct { ULONG flags; } info{};
        const bool ok =
            GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
            (tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY &&
            GetFileInformationByHandleEx(h, static_cast<FILE_INFO_BY_HANDLE_CLASS>(23), &info, sizeof(info)) &&
            info.flags == 0u;
        CloseHandle(h);
        return ok;
    }
#endif
    void ForceReleaseBuffers() noexcept {
        if (arena_buf_) { OsFreeBytes(arena_buf_); arena_buf_ = nullptr; arena_bytes_ = 0; }
        if (table_buf_) { OsFreeBytes(table_buf_); table_buf_ = nullptr; table_bytes_ = 0; }
        table_mask_ = 0;
    }

    bool LookupNormalized(const wchar_t* s, size_t len, DirSnapFileMeta& out_meta) const noexcept {
        if (!table_buf_ || !arena_buf_) return false;
        const uint64_t h = HashNormalized(s, len);
        size_t slot = static_cast<size_t>(h & table_mask_);
        while (table_buf_[slot].hash != 0u) {
            if (table_buf_[slot].hash == h && table_buf_[slot].len == static_cast<uint32_t>(len) &&
                std::memcmp(arena_buf_ + table_buf_[slot].off, s, len * sizeof(wchar_t)) == 0) {
                out_meta = table_buf_[slot].meta;
                return true;
            }
            slot = (slot + 1u) & table_mask_;
        }
        return false;
    }

    struct Slot {
        uint64_t        hash{0};
        uint32_t        off{0};
        uint32_t        len{0};
        DirSnapFileMeta meta{};
    };

    std::atomic<bool>     built_{false};
    std::atomic<bool>     boot_phase_{true};
    mutable std::shared_mutex index_mu_;
    std::atomic<bool>     building_{false};
    std::atomic<uint8_t>  release_state_{0}; // 0=live, 1=releasing, 2=released
    std::atomic<bool>     canary_tripped_{false};
    std::atomic<uint32_t> canary_ok_{0};
    std::atomic<bool>     pos_canary_tripped_{false};
    std::atomic<uint32_t> pos_canary_ok_{0};
    std::atomic<bool>     root_dirty_[kMaxRoots]{};
    bool                  root_complete_[kMaxRoots]{};
    size_t                root_count_{0};
    wchar_t               roots_[kMaxRoots][kMaxNormLen]{};
    size_t                root_len_[kMaxRoots]{};
    wchar_t*              arena_buf_{nullptr};
    size_t                arena_bytes_{0};
    Slot*                 table_buf_{nullptr};
    size_t                table_bytes_{0};
    size_t                table_mask_{0};
    uint64_t              indexed_entries_{0};
    double                build_ms_{0.0};
    uint64_t              env_digest_lo_{0};
    uint64_t              env_digest_hi_{0};
    uint64_t              map_digest_lo_{0};
    uint64_t              map_digest_hi_{0};
    std::atomic<bool>     digests_ready_{false};
    std::atomic<uint64_t> cfw_blocked_{0};
    std::atomic<uint64_t> gfae_blocked_{0};
    std::atomic<uint64_t> gfae_pos_hits_{0};
    std::atomic<uint64_t> passthrough_{0};
};

} // namespace turbo::modules
