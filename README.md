# ClausewitzX

**English** | [Русский](README.ru.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![HOI4](https://img.shields.io/badge/HOI4-1.20.x%20x64-blue)](#installation)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D4)](#installation)
[![CPU](https://img.shields.io/badge/CPU-x86--64%20SSE2%2B-brightgreen)](#build-from-source--for-developers)

**ClausewitzX** is an open-source C++20 performance plugin for **Hearts of Iron IV** (`1.20.x`, Windows x64), licensed under **MIT**. It speeds up game and mod loading, reduces memory and CPU overhead, and smooths out gameplay — without modifying game or mod files, skipping simulation ticks, or changing save formats.

---

## Key Features

- **Faster loading** — caches redundant startup file checks and checksums (`1.95×–2.25×` faster boot on Vanilla, Road to 56, and Kaiserreich; `≥1.40×` on TNO).
- **Simulation & AI** — optimizes trigger evaluation (JIT), trade, supply, and empty AI tasks without altering game rules.
- **Memory & compression** — uses `mimalloc` and SIMD `zlib-ng` for lower allocation overhead and faster compression.
- **Graphics & UI** — filters redundant Direct3D 11 state calls and skips offscreen animations.
- **In-game menu (`Insert` / `F8`)** — EN/RU interface with presets, per-module toggles, live stats, built-in update checker, HOI4 version compatibility check, and a one-click **Clear cache** button.
- **Broad CPU support** — baseline SSE2 build works on older x86-64 CPUs, while newer instruction sets are used automatically when supported.

---

## Benchmarks

### Vanilla & Total-Conversion Mods

Measured on `Hearts of Iron IV v1.20.2.0` (`vanilla_bypass` with optimizations off vs default `turbo` / **Performance** preset, cold checksum cache, days `d ≥ 2`).

| Target | Supported | Startup (Off → On) | Boot Gain | Avg Day (Off → On) | Speedup | FPS / 1% Low | Status |
|---|---|---:|---:|---:|---:|---:|---|
| **Vanilla `1.20.2`** *(SSD)* | `1.20.2` | `96.4s → 49.4s` | **`1.95×`** | `1050 → 1022 ms` | **`1.03×`** | `25.5/19.9 → 26.9/21.3` | OK |
| **Road to 56** *(HDD)* | `1.20.*` | `151.7s → 75.9s` | **`2.00×`** | `1328 → 1245 ms` | **`1.07×`** | `20.7/15.6 → 22.1/16.9` | OK |
| **Kaiserreich** *(HDD)* | `1.20.1.*` | `129.3s → 57.5s` | **`2.25×`** | `1525 → 1187 ms` | **`1.28×`** | `17.0/10.9 → 21.9/13.8` | OK |
| **TNO** *(HDD)* | `1.20.*` | `>480s* → 342.0s` | **`≥1.40×`** | `n/a → 2805 ms` | — | `n/a → 10.0/6.5` | OK (20/20d) |
| **Millennium Dawn** *(HDD)* | `1.19.*` | `>480s* → >480s*` | — | — | — | — | Timeout† |
| **BlackICE** *(HDD)* | `1.19.2.0` | Crash → Crash | — | — | — | — | Outdated mod‡ |

*\*Hit the 480-second automated startup timeout.*  
*†Reached `2000.01.01.12` in both modes with zero crashes on HDD; needs a longer timeout or SSD test.*  
*‡Built for HOI4 `1.19.2.0` — crashes identically in both modes due to mod incompatibility (`Unknown modifier: sp_tag_*`).*

### 1936 & 1942-Stress Scenarios (SSD)

Measured side by side against unaccelerated **Vanilla** (`0` dropped 3D frames, speed-5 rendering throttle off).

| Scenario | Build | Startup | Avg Day (Median) | Sec / Month | vs Vanilla | FPS / 1% Low | Avg RAM (WS / Private) |
|---|---|---:|---:|---:|---:|---:|---:|
| **1936** (38d) | Vanilla | `106.6s` | `1177 ms` (`1129`) | `35.3 s` | `1.00×` | `23.7 / 18.8` | `4499 / 7620 MB` |
| **1936** (38d) | **ClausewitzX** | **`49.1s`**\* | `1097 ms` (`1033`) | `32.9 s` | **`1.07×`** | **`25.3 / 20.3`** | `4522 / 7716 MB` |
| **1942-stress** (25d) | Vanilla | `69.6s` | `1181 ms` (`1138`) | `35.4 s` | `1.00×` | `22.8 / 18.2` | `4451 / 7570 MB` |
| **1942-stress** (25d) | **ClausewitzX** | **`55.3s`** | `1125 ms` (`1071`) | `33.7 s` | **`1.05×`** | **`24.4 / 19.5`** | `4518 / 7715 MB` |

*\*Measured with warm checksum cache.*

<details>
<summary>Test PC & methodology</summary>

- **CPU:** Intel Core i5-4460 @ 3.20 GHz (4C/4T, Haswell, 6 MiB L3)
- **RAM:** 15.9 GB
- **GPU:** Intel HD Graphics 4600 + NVIDIA GeForce GTX 1060 6GB
- **OS:** Windows 10 Pro (Build 19045)
- **Storage:** Vanilla HOI4 on `Apacer AS350 128GB SSD` (`C:`); mod tests extracted on `WDC WD5000AAKX 500GB HDD` (`D:`)
- **Game version:** Operation Postern `v1.20.2.0.25c1 (1ca0)`
- **Notes:**
  - `vanilla_bypass` keeps the loader active only to record matching CSV timings with optimization modules disabled.
  - In that benchmark batch, the DX11 wrapper stayed attached in pass-through mode during `vanilla_bypass` (`0` skipped calls, `0` skipped VSync); this has since been fixed so `vanilla_bypass` leaves DX11 untouched.
  - An earlier Road to 56 run showed transient OS spikes outside the simulation tick (`0.83×`, boot still `1.92×` faster); the clean rerun above showed `1.07×` and `-61 ms/day` outside-hour overhead.
  - `Vanilla` produced an empty `error.log`; `1936`, `1942-stress`, and `BlackICE` produced identical logs (ignoring timestamps); `Road to 56` (`650` lines) and `Kaiserreich` (`135` lines) matched exact line counts and file sizes.
  - Zero parity-check failures occurred across all completed runs.

</details>

---

## Installation

1. Download the latest archive from **Releases** and close Hearts of Iron IV.
2. Run **`install.cmd`**. It finds your Steam installation automatically (or drag your `Hearts of Iron IV` folder onto `install.cmd`), checks the game version and signature, backs up any existing third-party `version.dll`, and verifies copied files.
3. Launch the game and press **`Insert`** or **`F8`** to open the menu (`Esc` closes it).

To remove cleanly and restore any backed-up `version.dll`, run **`uninstall.cmd`**.

**Manual installation** — copy into your game folder:
```text
Hearts of Iron IV/
├── hoi4.exe
├── version.dll
└── plugins/
    └── clausewitzx_core.dll
```

**Linux / Steam Deck (Proton)** — add to Steam launch options:
```bash
WINEDLLOVERRIDES="version=n,b" %command%
```
If startup fails under Wine/Proton, disable `safe_mimalloc_allocator` in `%LOCALAPPDATA%\ClausewitzX\config.json` (`"module_overrides": { "safe_mimalloc_allocator": false }`).

**Settings & logs** are stored outside the game folder in `%LOCALAPPDATA%\ClausewitzX\`.

---

## In-Game Menu

- **Presets:** **Compatibility** (multiplayer), **Balanced**, **Performance** (default for single-player), **Custom**, and **Bypass**.
- **Modules:** toggle individual features; restart the game after changing startup modules (`mimalloc` or directory indexing).
- **Updates & Cache:** background update check with `ECDSA P-256` signature verification, HOI4 version compatibility notice, release notes in your selected language (EN/RU), safe update with stale-cache cleanup, and a **Clear cache** button.

---

## Build from Source & For Developers

If you just want to play, grab the archive from **Releases** and run `install.cmd`. This section is for building ClausewitzX yourself or tweaking the code.

### Requirements
- Windows x64
- **CMake 3.22+** and **Ninja**
- **MinGW-w64** (GCC with C++20 support) or **Visual Studio 2019/2022** C++ Build Tools

### Build

With **MinGW-w64** (make sure its `bin` folder is in `PATH`):
```powershell
cmake -S app -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

With **MSVC** (from *x64 Native Tools Command Prompt*):
```bat
cmake -S app -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

You get two files:
- `build\version.dll` — lightweight proxy loader (forwards the 17 standard Windows exports and loads the core plugin outside Loader Lock)
- `build\plugins\clausewitzx_core.dll` — the plugin itself

After building, run `install.cmd` from the project root to copy both files into your game folder and verify checksums.

### Project Structure
```text
install.cmd / uninstall.cmd   Windows installer wrappers (call deploy.ps1)
app/
├── proxy/                    version.dll loader
├── core/                     config, JSON, EN/RU strings, logs, crash guard, updater
├── sig/                      PE reader, x64 decoder, runtime signature scanner
├── modules/                  allocator, threading, trigger JIT, sim/supply/trade,
│                             boot cache, zlib-ng, DX11 filter, render/UI tweaks, telemetry
├── ui/                       DX11 Present hook and ImGui overlay (Insert / F8)
├── scripts/                  deploy.ps1, updater.ps1, sign_manifest.ps1
└── third_party/              mimalloc, zlib-ng, MinHook, Dear ImGui
```

### Quick Notes If You Modify the Code
- **Keep base code on SSE2.** Files outside the `*_kernels*` static libraries are compiled with `-mno-avx -mno-avx2 -mno-avx512f` so older CPUs don't crash with `SIGILL`. Anything using AVX2, AES-NI, or BMI1/BMI2 goes into its own `-fno-lto` kernel unit behind a `CPUID` check.
- **Debugging.** All logs go to `%LOCALAPPDATA%\ClausewitzX\logs\` (`loader.log` and `clausewitzx.log`). Check `loader.log` first if the plugin doesn't appear in-game.
- **In-game updates.** The plugin uses a single URL constant (`kDefaultManifestUrl`) in `app/core/updater.h`. Leave it empty to keep startup checks off, or point it to your release `manifest.json` (you can also override it per-PC via `"update_manifest_url"` in `config.json`).
- Applying an update requires `version`, `url`, `sha256_zip`, `sha256_version` and `sha256_core` in the manifest, plus a detached ECDSA P-256 signature (`manifest.json.sig`) generated with `app\scripts\sign_manifest.ps1`. Rebuild the core after changing `updater.ps1` because the DLL embeds its own copy. If the game stays open for 60 seconds the update is cancelled. See `logs\updater.log` for details.
- Failed installs and uninstalls verify restoration of both DLLs, any `version.dll.bak`, and the installation marker. Update backups remain in `%LOCALAPPDATA%\ClausewitzX\updates\backup` until a successful boot outside recovery mode. Run `powershell -NoProfile -ExecutionPolicy Bypass -File tests\deploy.ps1` to test installation using temporary files.
- **Packaging a release zip.** Put `version.dll`, `plugins\clausewitzx_core.dll`, `install.cmd`, `uninstall.cmd`, `app\scripts\deploy.ps1`, and `app\scripts\updater.ps1` in one archive — `install.cmd` works from both a source checkout and a release zip. If using in-game updates, sign `manifest.json` with `app\scripts\sign_manifest.ps1` (private key stays strictly outside Git!) and upload `manifest.json` + `manifest.json.sig` alongside the zip.
- **Bug reports & PRs.** Please include your HOI4 version, CPU, mod list, and `%LOCALAPPDATA%\ClausewitzX\logs\clausewitzx.log` when reporting issues.

---

## License

MIT — see [LICENSE](LICENSE).

Bundled libraries:
- [Microsoft mimalloc v2.1.9](app/third_party/mimalloc/LICENSE) (MIT)
- [zlib-ng v2.2.4](app/third_party/zlib-ng/LICENSE.md) (zlib)
- [MinHook v1.3.4](app/third_party/minhook/LICENSE.txt) (BSD 2-Clause)
- [Dear ImGui v1.91.9](app/third_party/imgui/LICENSE.txt) (MIT)

*Hearts of Iron IV and Clausewitz are trademarks of Paradox Interactive AB. ClausewitzX is an independent project.*
