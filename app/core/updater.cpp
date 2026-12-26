// SPDX-License-Identifier: MIT
#include "updater.h"
#include "updater_pubkey.h"
#include "process_lifetime.h"
#include "updater_script.h"
#include "json_mini.h"
#include "logger.h"
#include "storage.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <thread>
#include <vector>

namespace turbo::updater {

namespace {

constexpr DWORD kMaxManifestBytes = 256u * 1024u;
constexpr DWORD kMaxSignatureBytes = 256u;
constexpr size_t kEcdsaP256SigBytes = 64u;
constexpr DWORD kMaxPackageBytes  = 64u * 1024u * 1024u;
constexpr DWORD kHttpTimeoutMs    = 4000u;

std::mutex g_mu;
std::mutex g_worker_mu;
UpdateSnapshot g_snap{};
std::wstring g_exe_path;
std::wstring g_game_dir;
std::string g_skipped_version;
std::atomic<bool> g_stopping{false};
std::atomic<bool> g_busy{false};
std::atomic<bool> g_init_done{false};
ProcessLifetime<std::thread> worker_storage;
auto& g_worker = worker_storage.get();

void JoinPreviousWorkerLocked() noexcept {
    std::thread prev;
    {
        std::lock_guard<std::mutex> wlk(g_worker_mu);
        prev = std::move(g_worker);
    }
    if (prev.joinable()) {
        prev.join();
    }
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string TrimAscii(std::string s) {
    auto is_ws = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.front()))) s.erase(s.begin());
    while (!s.empty() && is_ws(static_cast<unsigned char>(s.back()))) s.pop_back();
    return s;
}

bool IsHexSha256(const std::string& s) noexcept {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool ComputeSha256Bytes(const uint8_t* data, size_t size, uint8_t out_digest[32]) noexcept {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    DWORD obj_len = 0, cb = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) != 0 ||
        obj_len == 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    std::vector<uint8_t> obj(obj_len);
    if (BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    size_t pos = 0;
    bool ok = true;
    while (pos < size) {
        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(size - pos, 1u << 24));
        if (BCryptHashData(hash, const_cast<PUCHAR>(data + pos), chunk, 0) != 0) {
            ok = false;
            break;
        }
        pos += chunk;
    }
    if (ok) ok = (BCryptFinishHash(hash, out_digest, 32, 0) == 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::string ComputeSha256Hex(const uint8_t* data, size_t size) {
    uint8_t digest[32]{};
    if (!ComputeSha256Bytes(data, size, digest)) return {};
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2]     = kHex[(digest[i] >> 4) & 0xFu];
        out[i * 2 + 1] = kHex[digest[i] & 0xFu];
    }
    return out;
}

std::string BuildSignatureUrl(const std::string& manifest_url) {
    const size_t qpos = manifest_url.find_first_of("?#");
    if (qpos == std::string::npos) return manifest_url + ".sig";
    return manifest_url.substr(0, qpos) + ".sig" + manifest_url.substr(qpos);
}

bool VerifyManifestSignature(const std::vector<uint8_t>& manifest_bytes,
                             const std::vector<uint8_t>& sig_bytes) noexcept {
    if (sig_bytes.size() != kEcdsaP256SigBytes) return false;
    uint8_t digest[32]{};
    if (!ComputeSha256Bytes(manifest_bytes.data(), manifest_bytes.size(), digest)) return false;

    uint8_t pub_blob[sizeof(BCRYPT_ECCKEY_BLOB) + sizeof(kManifestPubKeyXY)]{};
    BCRYPT_ECCKEY_BLOB hdr{};
    hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr.cbKey = 32;
    std::memcpy(pub_blob, &hdr, sizeof(hdr));
    std::memcpy(pub_blob + sizeof(hdr), kManifestPubKeyXY, sizeof(kManifestPubKeyXY));

    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) return false;
    BCRYPT_KEY_HANDLE key = nullptr;
    const LONG import_st = BCryptImportKeyPair(
        alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, pub_blob, sizeof(pub_blob), 0);
    bool ok = false;
    if (import_st == 0 && key) {
        ok = (BCryptVerifySignature(
                  key, nullptr, digest, sizeof(digest),
                  const_cast<PUCHAR>(sig_bytes.data()),
                  static_cast<ULONG>(sig_bytes.size()), 0) == 0);
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::string ReadLauncherHoi4Version(const std::wstring& game_dir) {
    if (game_dir.empty()) return {};
    const std::wstring path = game_dir + L"\\launcher-settings.json";
    std::string bytes;
    if (!storage::ReadFileBytesW(path, bytes)) return {};
    json::Value root;
    if (!json::Parse(bytes, root) || !root.IsObject()) return {};
    std::string raw = TrimAscii(root.GetString("rawVersion", ""));
    if (!raw.empty()) return raw;
    return TrimAscii(root.GetString("version", ""));
}

std::vector<int> ParseVersionParts(const std::string& raw, bool* out_has_wildcard = nullptr,
                                   std::string* out_prerelease = nullptr) {
    if (out_has_wildcard) *out_has_wildcard = false;
    if (out_prerelease) out_prerelease->clear();
    std::vector<int> parts;
    std::string s = TrimAscii(raw);
    if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) s.erase(s.begin());
    size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '*') {
            if (out_has_wildcard) *out_has_wildcard = true;
            break;
        }
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) break;
        int val = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
            if (val < 100000000) val = val * 10 + (s[i] - '0');
            ++i;
        }
        parts.push_back(val);
        if (i < s.size() && s[i] == '.') ++i;
        else break;
    }
    if (out_prerelease && i < s.size() && s[i] == '-') {
        const size_t plus = s.find('+', i + 1u);
        *out_prerelease = ToLowerAscii(s.substr(i + 1u, (plus == std::string::npos) ? std::string::npos : (plus - i - 1u)));
    }
    return parts;
}

int ComparePrerelease(const std::string& a, const std::string& b) noexcept {
    if (a == b) return 0;
    if (a.empty()) return 1;  // final release > pre-release
    if (b.empty()) return -1; // pre-release < final release
    size_t ia = 0, ib = 0;
    while (ia < a.size() && ib < b.size()) {
        const size_t ea = std::min(a.find('.', ia), a.size());
        const size_t eb = std::min(b.find('.', ib), b.size());
        const std::string_view ta(a.data() + ia, ea - ia);
        const std::string_view tb(b.data() + ib, eb - ib);
        if (ta != tb) {
            auto is_num = [](std::string_view t) noexcept {
                if (t.empty()) return false;
                for (char c : t) if (c < '0' || c > '9') return false;
                return true;
            };
            const bool na = is_num(ta), nb = is_num(tb);
            if (na && nb) {
                size_t pa = 0, pb = 0;
                while (pa + 1u < ta.size() && ta[pa] == '0') ++pa;
                while (pb + 1u < tb.size() && tb[pb] == '0') ++pb;
                const auto da = ta.substr(pa), db = tb.substr(pb);
                if (da.size() != db.size()) return da.size() < db.size() ? -1 : 1;
                return da < db ? -1 : 1;
            }
            if (na != nb) return na ? -1 : 1;
            // Split alpha/num suffix (e.g. "rc1" vs "rc2", "rc2" vs "rc10")
            size_t ka = 0, kb = 0;
            while (ka < ta.size() && kb < tb.size() && ta[ka] == tb[kb] &&
                   !(ta[ka] >= '0' && ta[ka] <= '9')) { ++ka; ++kb; }
            const auto ra = ta.substr(ka), rb = tb.substr(kb);
            if (is_num(ra) && is_num(rb)) {
                size_t pa = 0, pb = 0;
                while (pa + 1u < ra.size() && ra[pa] == '0') ++pa;
                while (pb + 1u < rb.size() && rb[pb] == '0') ++pb;
                const auto da = ra.substr(pa), db = rb.substr(pb);
                if (da.size() != db.size()) return da.size() < db.size() ? -1 : 1;
                return da < db ? -1 : 1;
            }
            return ta < tb ? -1 : 1;
        }
        ia = (ea < a.size()) ? (ea + 1u) : ea;
        ib = (eb < b.size()) ? (eb + 1u) : eb;
    }
    return (ia >= a.size()) ? -1 : 1;
}

bool HttpGetBytes(const std::string& url, DWORD max_bytes, bool track_progress,
                  std::vector<uint8_t>& out_data, std::string& err_ru, std::string& err_en) {
    out_data.clear();
    if (!IsAllowedUpdateUrl(url)) {
        err_ru = "Недопустимый адрес обновления.";
        err_en = "Update URL is not allowed.";
        return false;
    }

    const std::wstring wurl = storage::Utf8ToWide(url);
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    wchar_t extra[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extra));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        err_ru = "Не удалось разобрать адрес обновления.";
        err_en = "Could not parse update URL.";
        return false;
    }
    std::wstring req_path = path[0] ? std::wstring(path) : std::wstring(L"/");
    if (extra[0]) req_path += extra;

    const bool is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    HINTERNET hSession = WinHttpOpen(L"ClausewitzX-Updater/1.1",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        err_ru = "Не удалось инициализировать WinHTTP.";
        err_en = "Failed to initialize WinHTTP.";
        return false;
    }
    WinHttpSetTimeouts(hSession, kHttpTimeoutMs, kHttpTimeoutMs, kHttpTimeoutMs,
                       track_progress ? 30000u : kHttpTimeoutMs);
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirect_policy, sizeof(redirect_policy));

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        err_ru = "Нет подключения к серверу обновлений.";
        err_en = "Could not connect to update server.";
        return false;
    }

    const DWORD flags = is_https ? WINHTTP_FLAG_SECURE : 0u;
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", req_path.c_str(),
                                        nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        err_ru = "Не удалось создать HTTP-запрос.";
        err_en = "Failed to open HTTP request.";
        return false;
    }

    const wchar_t* headers = L"Cache-Control: no-cache\r\nAccept: application/json, application/octet-stream\r\n";
    BOOL ok = WinHttpSendRequest(hReq, headers, static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (ok) ok = WinHttpReceiveResponse(hReq, nullptr);
    if (!ok) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        err_ru = "Сервер обновлений не ответил.";
        err_en = "Update server did not respond.";
        return false;
    }

    DWORD status = 0;
    DWORD status_sz = sizeof(status);
    if (!WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_sz, WINHTTP_NO_HEADER_INDEX) ||
        status < 200 || status >= 300) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        char b_ru[96]{}, b_en[96]{};
        std::snprintf(b_ru, sizeof(b_ru), "Сервер вернул код HTTP %lu.", static_cast<unsigned long>(status));
        std::snprintf(b_en, sizeof(b_en), "Server returned HTTP %lu.", static_cast<unsigned long>(status));
        err_ru = b_ru;
        err_en = b_en;
        return false;
    }

    DWORD content_len = 0;
    DWORD cl_sz = sizeof(content_len);
    const bool has_cl = WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                                            WINHTTP_HEADER_NAME_BY_INDEX, &content_len, &cl_sz, WINHTTP_NO_HEADER_INDEX) != FALSE;
    if (has_cl && content_len > max_bytes) {
        WinHttpCloseHandle(hReq);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        err_ru = "Файл обновления превышает допустимый размер.";
        err_en = "Update file exceeds size limit.";
        return false;
    }
    if (track_progress) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.total_bytes = has_cl ? content_len : 0u;
        g_snap.downloaded_bytes = 0u;
    }

    uint8_t buf[16384];
    DWORD read = 0;
    while (!g_stopping.load(std::memory_order_acquire)) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) {
            ok = FALSE;
            break;
        }
        if (avail == 0) break;
        const DWORD want = std::min<DWORD>(avail, static_cast<DWORD>(sizeof(buf)));
        if (!WinHttpReadData(hReq, buf, want, &read)) {
            ok = FALSE;
            break;
        }
        if (read == 0) break;
        if (out_data.size() + read > max_bytes) {
            ok = FALSE;
            err_ru = "Файл обновления превышает допустимый размер.";
            err_en = "Update file exceeds size limit.";
            break;
        }
        out_data.insert(out_data.end(), buf, buf + read);
        if (track_progress) {
            std::lock_guard<std::mutex> lk(g_mu);
            g_snap.downloaded_bytes = out_data.size();
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    if (g_stopping.load(std::memory_order_acquire)) {
        err_ru = "Операция отменена.";
        err_en = "Operation cancelled.";
        return false;
    }
    if (!ok) {
        if (err_ru.empty()) {
            err_ru = "Ошибка чтения ответа от сервера.";
            err_en = "Error reading response from server.";
        }
        out_data.clear();
        return false;
    }
    return true;
}

bool ParseManifest(const std::string& text, UpdateManifest& out, std::string& err_ru, std::string& err_en) {
    json::Value root;
    if (!json::Parse(text, root) || !root.IsObject()) {
        err_ru = "Повреждённый manifest.json.";
        err_en = "Invalid manifest.json.";
        return false;
    }
    out = {};
    out.version          = TrimAscii(root.GetString("version", ""));
    out.download_url     = TrimAscii(root.GetString("url", ""));
    out.release_page_url = TrimAscii(root.GetString("release_page_url", ""));
    out.sha256_zip       = ToLowerAscii(TrimAscii(root.GetString("sha256_zip", "")));
    out.sha256_version   = ToLowerAscii(TrimAscii(root.GetString("sha256_version", "")));
    out.sha256_core      = ToLowerAscii(TrimAscii(root.GetString("sha256_core", "")));
    out.hoi4_version     = TrimAscii(root.GetString("hoi4_version", ""));
    out.clean_cache      = root.GetBool("clean_cache", true);
    out.notes_ru         = root.GetString("notes_ru", "");
    out.notes_en         = root.GetString("notes_en", "");

    if (out.version.empty() || ParseVersionParts(out.version).empty()) {
        err_ru = "В manifest.json отсутствует корректная версия.";
        err_en = "manifest.json is missing a valid version.";
        return false;
    }
    if (!out.download_url.empty() && !IsAllowedUpdateUrl(out.download_url)) {
        err_ru = "Недопустимая ссылка на архив в manifest.json.";
        err_en = "Disallowed download URL in manifest.json.";
        return false;
    }
    if (!out.release_page_url.empty() && !IsAllowedUpdateUrl(out.release_page_url)) {
        out.release_page_url.clear();
    }
    if (!out.sha256_zip.empty() && !IsHexSha256(out.sha256_zip)) {
        err_ru = "Некорректный sha256_zip в manifest.json.";
        err_en = "Invalid sha256_zip in manifest.json.";
        return false;
    }
    if (!out.sha256_version.empty() && !IsHexSha256(out.sha256_version)) {
        err_ru = "Некорректный sha256_version в manifest.json.";
        err_en = "Invalid sha256_version in manifest.json.";
        return false;
    }
    if (!out.sha256_core.empty() && !IsHexSha256(out.sha256_core)) {
        err_ru = "Некорректный sha256_core в manifest.json.";
        err_en = "Invalid sha256_core in manifest.json.";
        return false;
    }
    return true;
}

std::wstring QuotePsArg(const std::wstring& s) {
    // Strip trailing slashes only when not a drive root (e.g. C:\), and escape per CommandLineToArgvW.
    std::wstring val = s;
    while (val.size() > 3 && (val.back() == L'\\' || val.back() == L'/')) {
        val.pop_back();
    }
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (wchar_t c : val) {
        if (c == L'\\') {
            ++backslashes;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(c);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

void RunCheckWorker() noexcept {
    std::string url, skipped, cur_hoi4;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        url = g_snap.manifest_url;
        skipped = g_skipped_version;
        cur_hoi4 = g_snap.current_hoi4_version;
        g_snap.state = UpdateState::Checking;
        g_snap.error_ru.clear();
        g_snap.error_en.clear();
    }

    if (url.empty()) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::NotConfigured;
        g_busy.store(false, std::memory_order_release);
        return;
    }

    std::vector<uint8_t> body;
    std::string err_ru, err_en;
    if (!HttpGetBytes(url, kMaxManifestBytes, false, body, err_ru, err_en)) {
        log::Info(std::string("[UPDATER] Check failed: ") + err_en);
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = std::move(err_ru);
        g_snap.error_en = std::move(err_en);
        g_busy.store(false, std::memory_order_release);
        return;
    }

    if (kRequireManifestSignature) {
        const std::string sig_url = BuildSignatureUrl(url);
        std::vector<uint8_t> sig_body;
        std::string sig_err_ru, sig_err_en;
        if (!HttpGetBytes(sig_url, kMaxSignatureBytes, false, sig_body, sig_err_ru, sig_err_en)) {
            log::Warn(std::string("[UPDATER] Signature fetch failed: ") + sig_err_en);
            std::lock_guard<std::mutex> lk(g_mu);
            g_snap.state = UpdateState::Failed;
            g_snap.error_ru = "Не удалось загрузить цифровую подпись manifest.json.sig.";
            g_snap.error_en = "Failed to download manifest.json.sig digital signature.";
            g_busy.store(false, std::memory_order_release);
            return;
        }
        if (!VerifyManifestSignature(body, sig_body)) {
            log::Warn("[UPDATER] Manifest ECDSA P-256 signature verification FAILED.");
            std::lock_guard<std::mutex> lk(g_mu);
            g_snap.state = UpdateState::Failed;
            g_snap.error_ru = "Неверная цифровая подпись manifest.json.";
            g_snap.error_en = "Invalid manifest.json digital signature.";
            g_busy.store(false, std::memory_order_release);
            return;
        }
    }

    UpdateManifest mf{};
    const std::string text(reinterpret_cast<const char*>(body.data()), body.size());
    if (!ParseManifest(text, mf, err_ru, err_en)) {
        log::Warn(std::string("[UPDATER] Manifest parse failed: ") + err_en);
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = std::move(err_ru);
        g_snap.error_en = std::move(err_en);
        g_busy.store(false, std::memory_order_release);
        return;
    }

    const int cmp = CompareVersions(kCurrentVersion, mf.version);
    const Hoi4Compat compat = CheckHoi4Compatibility(cur_hoi4, mf.hoi4_version);
    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.manifest = mf;
        g_snap.hoi4_compat = compat;
        if (cmp >= 0) {
            g_snap.state = UpdateState::UpToDate;
        } else if (!skipped.empty() && CompareVersions(skipped, mf.version) == 0) {
            g_snap.state = UpdateState::Skipped;
        } else {
            g_snap.state = UpdateState::UpdateAvailable;
        }
    }
    char line[256]{};
    std::snprintf(line, sizeof(line), "[UPDATER] Check ok: current=%s remote=%s cmp=%d hoi4=%s target=%s compat=%u sig=%s",
                  kCurrentVersion, mf.version.c_str(), cmp,
                  cur_hoi4.empty() ? "unknown" : cur_hoi4.c_str(),
                  mf.hoi4_version.empty() ? "any" : mf.hoi4_version.c_str(),
                  static_cast<unsigned>(compat),
                  kRequireManifestSignature ? "ok" : "off");
    log::Info(line);
    g_busy.store(false, std::memory_order_release);
}

void RunDownloadWorker(bool relaunch_game) noexcept {
    UpdateManifest mf{};
    std::wstring game_dir, exe_path;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        mf = g_snap.manifest;
        game_dir = g_game_dir;
        exe_path = g_exe_path;
        g_snap.state = UpdateState::Downloading;
        g_snap.error_ru.clear();
        g_snap.error_en.clear();
        g_snap.downloaded_bytes = 0;
        g_snap.total_bytes = 0;
    }

    if (mf.download_url.empty()) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "В manifest.json не указана ссылка на архив.";
        g_snap.error_en = "manifest.json has no download URL.";
        g_busy.store(false, std::memory_order_release);
        return;
    }
    if (mf.sha256_zip.empty() || mf.sha256_version.empty() || mf.sha256_core.empty()) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "В manifest.json отсутствуют обязательные SHA-256 хеши (архива и обеих DLL).";
        g_snap.error_en = "manifest.json is missing required SHA-256 hashes (archive and both DLLs).";
        g_busy.store(false, std::memory_order_release);
        return;
    }

    std::vector<uint8_t> pkg;
    std::string err_ru, err_en;
    if (!HttpGetBytes(mf.download_url, kMaxPackageBytes, true, pkg, err_ru, err_en)) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = std::move(err_ru);
        g_snap.error_en = std::move(err_en);
        g_busy.store(false, std::memory_order_release);
        return;
    }

    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Verifying;
    }
    {
        const std::string got = ToLowerAscii(ComputeSha256Hex(pkg.data(), pkg.size()));
        if (got != mf.sha256_zip) {
            log::Warn("[UPDATER] Zip SHA-256 mismatch.");
            std::lock_guard<std::mutex> lk(g_mu);
            g_snap.state = UpdateState::Failed;
            g_snap.error_ru = "Не совпал SHA-256 архива обновления.";
            g_snap.error_en = "Update archive SHA-256 mismatch.";
            g_busy.store(false, std::memory_order_release);
            return;
        }
    }

    const std::wstring root = storage::GetRootDir();
    const std::wstring staging = root + L"\\updates\\staging";
    std::error_code ec;
    std::filesystem::create_directories(staging, ec);
    const std::wstring zip_path = staging + L"\\update.zip";
    if (!storage::WriteFileAtomicW(zip_path, pkg.data(), pkg.size())) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "Не удалось сохранить архив обновления на диск.";
        g_snap.error_en = "Could not write update archive to disk.";
        g_busy.store(false, std::memory_order_release);
        return;
    }

    // A previous release may have installed a helper with different arguments.
    const std::wstring script_path = staging + L"\\updater.ps1";
    if (!storage::WriteFileAtomicW(script_path, kUpdaterScript, sizeof(kUpdaterScript))) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "Не удалось записать скрипт обновления.";
        g_snap.error_en = "Could not write the bundled update script.";
        g_busy.store(false, std::memory_order_release);
        return;
    }

    wchar_t system_dir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(system_dir, MAX_PATH);
    const auto shell = n && n < MAX_PATH
        ? std::wstring(system_dir) + L"\\WindowsPowerShell\\v1.0\\powershell.exe" : std::wstring{};
    std::wstring cmd = QuotePsArg(shell) + L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File ";
    cmd += QuotePsArg(script_path);
    cmd += L" -WaitPid " + std::to_wstring(GetCurrentProcessId());
    cmd += L" -ZipPath " + QuotePsArg(zip_path);
    cmd += L" -GameDir " + QuotePsArg(game_dir);
    cmd += L" -DataRoot " + QuotePsArg(root);
    cmd += L" -ExpectedZipSha " + storage::Utf8ToWide(mf.sha256_zip);
    cmd += L" -ExpectedVersionSha " + storage::Utf8ToWide(mf.sha256_version);
    cmd += L" -ExpectedCoreSha " + storage::Utf8ToWide(mf.sha256_core);
    if (mf.clean_cache) cmd += L" -CleanCache";
    if (relaunch_game && !exe_path.empty()) {
        cmd += L" -RelaunchExe " + QuotePsArg(exe_path);
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd_mut(cmd.begin(), cmd.end());
    cmd_mut.push_back(L'\0');
    if (shell.empty() || !CreateProcessW(shell.c_str(), cmd_mut.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "Не удалось запустить updater.ps1.";
        g_snap.error_en = "Failed to launch updater.ps1.";
        g_busy.store(false, std::memory_order_release);
        return;
    }
    CloseHandle(pi.hThread);

    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::LaunchingUpdater;
    }
    log::Info("[UPDATER] Launched external updater.ps1; closing game cleanly.");

    // Ask the game's main window to close gracefully.
    struct FindWndCtx { DWORD pid; HWND hwnd; } fctx{GetCurrentProcessId(), nullptr};
    EnumWindows([](HWND hw, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<FindWndCtx*>(lp);
        DWORD pid = 0;
        GetWindowThreadProcessId(hw, &pid);
        if (pid == c->pid && IsWindowVisible(hw)) {
            c->hwnd = hw;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&fctx));
    // The helper waits for this process to exit. If the user cancels exit or
    // the helper fails, release the UI instead of leaving it in LaunchingUpdater.
    DWORD wait = WAIT_TIMEOUT;
    if (WaitForSingleObject(pi.hProcess, 250) == WAIT_TIMEOUT && fctx.hwnd)
        PostMessageW(fctx.hwnd, WM_CLOSE, 0, 0);
    while (!g_stopping.load(std::memory_order_acquire) &&
           (wait = WaitForSingleObject(pi.hProcess, 200)) == WAIT_TIMEOUT) {}
    CloseHandle(pi.hProcess);
    if (wait != WAIT_TIMEOUT) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_snap.state = UpdateState::Failed;
        g_snap.error_ru = "Обновление прервано. Проверьте logs/updater.log и повторите попытку.";
        g_snap.error_en = "Update interrupted. Check logs/updater.log and try again.";
    }
    g_busy.store(false, std::memory_order_release);
}

void RemoveFileSafe(const std::filesystem::path& p, CacheClearResult& res) noexcept {
    std::error_code ec;
    const bool exists = std::filesystem::exists(p, ec);
    if (ec) { res.ok = false; return; }
    if (!exists) return;
    const bool is_reg = std::filesystem::is_regular_file(p, ec);
    if (ec) { res.ok = false; return; }
    if (is_reg) {
        const auto sz = std::filesystem::file_size(p, ec);
        if (!ec && std::filesystem::remove(p, ec) && !ec) {
            res.files_removed += 1;
            res.bytes_freed += static_cast<uint64_t>(sz);
        } else {
            res.ok = false;
        }
    }
}

void ClearDirectoryContents(const std::filesystem::path& dir, CacheClearResult& res) noexcept {
    std::error_code iter_ec;
    const bool exists = std::filesystem::exists(dir, iter_ec);
    if (iter_ec) { res.ok = false; return; }
    if (!exists) return;
    const bool is_dir = std::filesystem::is_directory(dir, iter_ec);
    if (iter_ec) { res.ok = false; return; }
    if (!is_dir) return;
    std::filesystem::recursive_directory_iterator it(dir, iter_ec), end;
    if (iter_ec) { res.ok = false; return; }
    for (; !iter_ec && it != end; it.increment(iter_ec)) {
        std::error_code f_ec;
        if (it->is_regular_file(f_ec) && !f_ec) {
            const auto sz = it->file_size(f_ec);
            if (!f_ec && std::filesystem::remove(it->path(), f_ec) && !f_ec) {
                res.files_removed += 1;
                res.bytes_freed += static_cast<uint64_t>(sz);
            } else {
                res.ok = false;
            }
        } else if (f_ec) {
            res.ok = false;
        }
    }
    if (iter_ec) res.ok = false;
}

} // namespace

int CompareVersions(const std::string& a, const std::string& b) noexcept {
    std::string pre_a, pre_b;
    const auto pa = ParseVersionParts(a, nullptr, &pre_a);
    const auto pb = ParseVersionParts(b, nullptr, &pre_b);
    const size_t n = std::max(pa.size(), pb.size());
    for (size_t i = 0; i < n; ++i) {
        const int va = (i < pa.size()) ? pa[i] : 0;
        const int vb = (i < pb.size()) ? pb[i] : 0;
        if (va < vb) return -1;
        if (va > vb) return 1;
    }
    return ComparePrerelease(pre_a, pre_b);
}

Hoi4Compat CheckHoi4Compatibility(const std::string& current_hoi4_ver,
                                  const std::string& manifest_hoi4_ver) noexcept {
    const std::string cur = TrimAscii(current_hoi4_ver);
    const std::string req = TrimAscii(manifest_hoi4_ver);
    if (req.empty() || cur.empty()) return Hoi4Compat::Unknown;
    if (ToLowerAscii(req) == "any" || req == "*") return Hoi4Compat::Compatible;

    bool wildcard = false;
    const auto rp = ParseVersionParts(req, &wildcard);
    const auto cp = ParseVersionParts(cur, nullptr);
    if (rp.empty() || cp.empty()) return Hoi4Compat::Unknown;

    const size_t check_n = rp.size();
    if (cp.size() < check_n) return Hoi4Compat::Mismatch;
    for (size_t i = 0; i < check_n; ++i) {
        if (cp[i] != rp[i]) return Hoi4Compat::Mismatch;
    }
    return Hoi4Compat::Compatible;
}

bool IsAllowedUpdateUrl(const std::string& url) noexcept {
    const std::string trimmed = TrimAscii(url);
    if (trimmed.empty()) return false;
    const std::wstring wurl = storage::Utf8ToWide(trimmed);
    if (wurl.empty()) return false;
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return false;
    if (uc.dwHostNameLength == 0 || host[0] == L'\0') return false;
    if (uc.nScheme == INTERNET_SCHEME_HTTPS) return true;
    // Allow plain HTTP strictly on exact loopback hosts for local testing.
    if (uc.nScheme == INTERNET_SCHEME_HTTP) {
        return _wcsicmp(host, L"127.0.0.1") == 0 || _wcsicmp(host, L"localhost") == 0;
    }
    return false;
}

void Initialize(const std::wstring& exe_path, const std::string& manifest_url,
                const std::string& skipped_version, bool auto_check) noexcept {
    g_stopping.store(false, std::memory_order_release);
    std::wstring game_dir;
    const size_t slash = exe_path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) game_dir = exe_path.substr(0, slash);
    const std::string hoi4_ver = ReadLauncherHoi4Version(game_dir);

    const std::string effective_url = !TrimAscii(manifest_url).empty()
        ? TrimAscii(manifest_url)
        : std::string(kDefaultManifestUrl);

    {
        std::lock_guard<std::mutex> lk(g_mu);
        g_exe_path = exe_path;
        g_game_dir = game_dir;
        g_skipped_version = TrimAscii(skipped_version);
        g_snap.current_version = kCurrentVersion;
        g_snap.current_hoi4_version = hoi4_ver;
        g_snap.manifest_url = effective_url;
        g_snap.state = effective_url.empty() ? UpdateState::NotConfigured : UpdateState::Idle;
    }
    g_init_done.store(true, std::memory_order_release);

    if (auto_check && !effective_url.empty()) {
        StartCheckAsync(false);
    }
}

void UpdateConfig(const std::string& manifest_url, const std::string& skipped_version) noexcept {
    const std::string effective_url = !TrimAscii(manifest_url).empty()
        ? TrimAscii(manifest_url)
        : std::string(kDefaultManifestUrl);
    std::lock_guard<std::mutex> lk(g_mu);
    g_snap.manifest_url = effective_url;
    g_skipped_version = TrimAscii(skipped_version);
    if (effective_url.empty() && !g_busy.load(std::memory_order_acquire)) {
        g_snap.state = UpdateState::NotConfigured;
    } else if (!effective_url.empty() && g_snap.state == UpdateState::NotConfigured) {
        g_snap.state = UpdateState::Idle;
    }
}

void Shutdown() noexcept {
    std::thread prev;
    {
        std::lock_guard<std::mutex> wlk(g_worker_mu);
        g_stopping.store(true, std::memory_order_release);
        prev = std::move(g_worker);
    }
    if (prev.joinable()) {
        prev.join();
    }
}

void StartCheckAsync(bool force) noexcept {
    if (!g_init_done.load(std::memory_order_acquire) || g_stopping.load(std::memory_order_acquire)) return;
    bool expected = false;
    if (!g_busy.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
    if (force) {
        std::lock_guard<std::mutex> lk(g_mu);
        g_skipped_version.clear();
    }
    JoinPreviousWorkerLocked();
    try {
        std::lock_guard<std::mutex> wlk(g_worker_mu);
        if (g_stopping.load(std::memory_order_acquire)) {
            g_busy.store(false, std::memory_order_release);
            return;
        }
        g_worker = std::thread(&RunCheckWorker);
    } catch (...) {
        g_busy.store(false, std::memory_order_release);
    }
}

void StartDownloadAndApplyAsync(bool relaunch_game) noexcept {
    if (!g_init_done.load(std::memory_order_acquire) || g_stopping.load(std::memory_order_acquire)) return;
    bool expected = false;
    if (!g_busy.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;
    JoinPreviousWorkerLocked();
    try {
        std::lock_guard<std::mutex> wlk(g_worker_mu);
        if (g_stopping.load(std::memory_order_acquire)) {
            g_busy.store(false, std::memory_order_release);
            return;
        }
        g_worker = std::thread(&RunDownloadWorker, relaunch_game);
    } catch (...) {
        g_busy.store(false, std::memory_order_release);
    }
}

void SkipCurrentVersion() noexcept {
    std::lock_guard<std::mutex> lk(g_mu);
    if (!g_snap.manifest.version.empty()) {
        g_skipped_version = g_snap.manifest.version;
        if (g_snap.state == UpdateState::UpdateAvailable) {
            g_snap.state = UpdateState::Skipped;
        }
    }
}

bool OpenReleasePageInBrowser() noexcept {
    std::string url;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        url = g_snap.manifest.release_page_url;
        if (url.empty()) url = g_snap.manifest.download_url;
    }
    if (!IsAllowedUpdateUrl(url)) return false;
    const std::wstring wurl = storage::Utf8ToWide(url);
    const HINSTANCE res = ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<uintptr_t>(res) > 32;
}

CacheClearResult ClearRuntimeCache() noexcept {
    CacheClearResult res{};
    const std::filesystem::path root(storage::GetRootDir());
    RemoveFileSafe(root / L"cache" / L"sig_cache.bin", res);
    ClearDirectoryContents(root / L"boot_cache", res);
    // Never delete staging archive while an update download/verify/launch is active.
    const bool update_in_flight = g_busy.load(std::memory_order_acquire) ||
                                  GetSnapshot().state == UpdateState::LaunchingUpdater;
    if (!update_in_flight) {
        ClearDirectoryContents(root / L"updates" / L"staging", res);
    }
    char line[160]{};
    std::snprintf(line, sizeof(line), "[CACHE] Cleared runtime cache: files=%llu bytes=%llu ok=%d",
                  static_cast<unsigned long long>(res.files_removed),
                  static_cast<unsigned long long>(res.bytes_freed),
                  res.ok ? 1 : 0);
    log::Info(line);
    return res;
}

void MarkCurrentBootHealthy() noexcept {
    std::error_code ec;
    const std::filesystem::path backup = std::filesystem::path(storage::GetRootDir()) / L"updates" / L"backup";
    // Failed rollbacks and unrelated backups never get a commit record.
    // Retire only the transaction for the installation that actually booted.
    std::wstring game;
    {
        std::lock_guard<std::mutex> lock(g_mu);
        game = g_game_dir;
    }
    std::string installed;
    if (game.empty() || !storage::ReadFileBytesW(game + L"\\plugins\\.clausewitzx_installed", installed) ||
        !installed.starts_with("clausewitzx-v1|")) return;
    for (std::filesystem::directory_iterator it(backup, ec), end; !ec && it != end; it.increment(ec)) {
        const auto& dir = it->path();
        const auto id = dir.filename().wstring();
        if (id.size() != 32 || id.find_first_not_of(L"0123456789abcdef") != std::wstring::npos) continue;
        const DWORD attrs = GetFileAttributesW(dir.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        std::string committed;
        if (!storage::ReadFileBytesW((dir / L"committed.marker").wstring(), committed) ||
            committed != installed) continue;
        for (const auto* file : {L"version.dll", L"clausewitzx_core.dll", L".clausewitzx_installed", L"committed.marker"}) {
            std::filesystem::remove(dir / file, ec);
            if (ec) return;
        }
        if (std::filesystem::remove(dir, ec)) log::Info("[UPDATER] Retired verified update backup.");
    }
}

UpdateSnapshot GetSnapshot() noexcept {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_snap;
}

} // namespace turbo::updater
