# ClausewitzX

**English** | [Русский](README.ru.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![HOI4](https://img.shields.io/badge/HOI4-1.20.x%20x64%20(0--RVA)-blue)](#installation)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D4)](#installation)
[![ISA](https://img.shields.io/badge/ISA-x86--64%20SSE2%20baseline-brightgreen)](#build-from-source)
[![Checks](https://img.shields.io/badge/Parity%20Trips-0-brightgreen)](#benchmarks)

**ClausewitzX** is a native C++20 performance plugin for **Hearts of Iron IV** (`1.20.x` x64), licensed under **MIT**. It speeds up game and mod loading, reduces allocator overhead, optimizes trigger evaluation, supply, trade, and AI loops, and cuts redundant Direct3D 11 state calls — without editing game or mod `.txt` files, skipping simulation ticks, or altering save formats.

---

## Features

- **Dynamic signatures (0-RVA)** — locates game functions at launch instead of hardcoding offsets for a single patch.
- **Faster startup (`1.95×–2.25×` on Vanilla / Road to 56 / Kaiserreich; `≥1.40×` on TNO)** — `DirectorySnapshot` filters redundant filesystem checks during loading and frees its memory after the first hourly tick; checksum caching speeds up repeat launches with the same playset.
- **Memory & compression** — routes CRT heap allocations through `mimalloc v2.1.9` and replaces legacy zlib calls with SIMD `zlib-ng v2.2.4` (SSE2 baseline, CPUID-dispatched kernels).
- **Simulation & scripts** — compact L2 trigger JIT with inlined read-only leaves, active-exporter trade bitset, empty-task AI skipping, supply fast paths, and topology-aware thread scheduling (Non-SMT, SMT, Hybrid P/E, multi-CCD, EcoQoS).
- **Graphics & in-game menu** — Direct3D 11 redundant state-call filter, offscreen animation culling, and a lightweight **Insert / F8** ImGui overlay (EN/RU) with presets, module toggles, live counters, and CSV benchmark recording.
- **Broad CPU compatibility** — baseline code stays strictly x86-64 SSE2 (`0` YMM/ZMM, VEX/EVEX, AES, or BMI instructions outside CPUID-gated kernel files).
- **Conservative defaults** — parity checks disable an individual subhook on mismatch; experimental modules require `Custom` + explicit opt-in; speed-5 idle rendering throttle is off by default.

---

## Benchmarks

### 1. Vanilla & Total-Conversion Mod Matrix

Tested on `Hearts of Iron IV Operation Postern v1.20.2.0.25c1 (1ca0)`, comparing `vanilla_bypass` (optimization modules off, CSV recording only) against the default `turbo` (**Performance**) preset with cold checksum cache (`csum_hit=0`, days `d ≥ 2`).

| Target | Supported | Startup (Bypass → Turbo) | Boot Gain | DayAvg `d≥2` (Bypass → Turbo) | Speedup | HourAvg `d≥2` | OutsideAvg `d≥2` | FPS / 1% Low | PrivRAM MB | `error.log` Lines (B/T) | Parity / Status |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Vanilla `1.20.2`** *(SSD)* | `1.20.2` | `96.44s → 49.41s` | **`1.95×`** (`-47.0s`) | `1050.3 → 1022.4 ms` | **`1.03×`** | `35.14 → 34.01` | `206.9 → 206.2` | `25.5/19.9 → 26.9/21.3` | n/a¹ | `0 / 0` (`0 B`) | `0` / OK |
| **Road to 56** *(HDD)* | `1.20.*` | `151.67s → 75.85s` | **`2.00×`** (`-75.8s`) | `1327.7 → 1245.3 ms` | **`1.07×`** | `44.03 → 43.15` | `271.0 → 209.7` | `20.7/15.6 → 22.1/16.9` | `9602 → 9661` | `650 / 650` (`166,602 B`) | `0` / OK |
| **Kaiserreich** *(HDD)* | `1.20.1.*` | `129.25s → 57.50s` | **`2.25×`** (`-71.8s`) | `1524.8 → 1186.7 ms` | **`1.28×`** | `43.85 → 39.56` | `472.4 → 237.3` | `17.0/10.9 → 21.9/13.8` | `7677 → 7755` | `135 / 135` (`12,041 B`) | `0` / OK |
| **TNO** *(HDD)* | `1.20.*` | `>480s* → 341.98s` | **`≥1.40×`** (`-138s+`) | `n/a → 2805.1 ms` | n/a | `n/a → 107.36` | `n/a → 228.4` | `n/a → 10.0/6.5` | `n/a → 12039` | `1* / 100` | `0` / OK (`20/20d`) |
| **Millennium Dawn** *(HDD)* | `1.19.*` | `>480s* → >480s*` | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `121* / 130*` | `0` / Timeout† |
| **BlackICE** *(HDD)* | `1.19.2.0` | Crash → Crash | n/a | n/a | n/a | n/a | n/a | n/a | n/a | `31 / 31` (`4,256 B`) | Incompatible‡ |

*¹RAM was not logged in the `133417` Vanilla pass; see Table 2 below for Vanilla memory figures (`7620 → 7716 MB` avg Private Bytes).*
*\*Exceeded the 480-second first-tick timeout in that automated run.*
*†Both `vanilla_bypass` and `turbo` reached `2000.01.01.12` in `error.log` with zero crashes and zero parity trips on HDD; a longer timeout or SSD run is needed.*
*‡Outdated mod targeting HOI4 `1.19.2.0` (`Unknown modifier: sp_tag_*`); crashed identically (`0xC0000005`) with normalized-identical `error.log` in both modes.*

**Notes from the same matrix runs:**
- **Medians (`d ≥ 2`):** Vanilla `1016.84 → 961.64 ms`, Road to 56 `1268.72 → 1211.19 ms`, Kaiserreich `1493.31 → 1170.96 ms`, TNO (turbo) `2766.89 ms`.
- **Earlier Rt56 run variance:** An initial automated Road to 56 pass (`133417`) saw transient OS `outside_hour_ms` spikes (`253.1 → 408.4 ms`, `DayAvg 1260.8 → 1513.8 ms`, `0.83×`), while boot still dropped from `192.39s` to `100.23s` (`1.92×`). The clean repeat above (`140258`) showed `1.07×` and `-61.3 ms/day` outside-hour time.
- **Runtime counters (`turbo`, `0` parity trips across all completed runs):**
  - Vanilla: `dir_snap` filtered `894,723 + 147,912` probes (`2,389` positive hits), `trigger_cache inl_share=73.16%`, `dx11 skip=18.82%`.
  - Road to 56: `dir_snap` filtered `740,989 + 122,391` probes (`1,305` positive hits), `trigger_cache inl_share=59.94%`, `dx11 skip=19.20%`, `r2d culled=2,218,148`.
  - Kaiserreich: `dir_snap` filtered `828,193 + 495,993` probes (`7,811` positive hits), `trigger_cache inl_share=91.87%`, `dx11 skip=17.61%`, `r2d culled=1,942,272`.
  - TNO: `dir_snap` filtered `738,336 + 600,586` probes (`7,173` positive hits), `trigger_cache inl_share=78.35%` (`3,332,434` hits), `dx11 skip=12.65%`, `r2d culled=2,758,147`.

### 2. 1936 & 1942-Stress Comparison (SSD)

Measured on `C:` SSD (`120438`) comparing unaccelerated **Vanilla**, **ClausewitzX** (`turbo`, default settings, `0` dropped frames), and **`HOI4-Perf-Accelerator v1.2.3`** (open-source reference build with `fg_speed5_decouple=1, startup_skip_vsync=1`).

| Scenario | Build | Startup | DayAvg (all / med) | Sec / Month | vs Vanilla | FPS / 1% Low | WS MB (avg/peak) | PrivRAM MB (avg/peak) | Notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **1936** (38d) | Vanilla | `106.64s` | `1177.3 ms` (`1128.9`) | `35.3 s` | `1.00×` | `23.7 / 18.8` | `4499 / 4537` | `7620 / 7666` | Baseline (`119 B` `error.log`) |
| **1936** (38d) | **ClausewitzX** | **`49.14s`²** | `1097.2 ms` (`1033.0`) | `32.9 s` | **`1.07×`** | **`25.3 / 20.3`** | `4522 / 4546` | `7716 / 7762` | `csum_hit=1`, `Drop3D=0`, `119 B` `error.log` |
| **1936** (38d) | Ref. `v1.2.3` | `46.27s` | `954.4 ms` (`916.8`) | `28.6 s` | `1.23×` | n/a³ | `4622 / 4680` | `7829 / 7914` | `fg_speed5_decouple=1`, `startup_skip_vsync=1` |
| **1942-stress** (25d) | Vanilla | `69.59s` | `1181.4 ms` (`1138.0`) | `35.4 s` | `1.00×` | `22.8 / 18.2` | `4451 / 4482` | `7570 / 7599` | Synthetic mod over 1939 (`6,305 B` `error.log`) |
| **1942-stress** (25d) | **ClausewitzX** | **`55.30s`** | `1124.5 ms` (`1070.6`) | `33.7 s` | **`1.05×`** | **`24.4 / 19.5`** | `4518 / 4573` | `7715 / 7743` | `Drop3D=0`, `6,305 B` `error.log` |
| **1942-stress** (25d) | Ref. `v1.2.3` | `50.51s` | `934.0 ms` (`882.3`) | `28.0 s` | `1.26×` | n/a³ | `4644 / 4664` | `7846 / 7862` | `fg_speed5_decouple=1`, `startup_skip_vsync=1` |

*²Warm checksum cache (`csum_hit=1`); Vanilla ran without checksum caching.*
*³External reference build does not log our FPS metric.*
*For `d ≥ 2`: 1936 Vanilla `1146.69 ms` (`24.14/19.26 FPS`) vs ClausewitzX `1072.30 ms` (`25.77/20.74 FPS`); 1942-stress Vanilla `1149.96 ms` (`23.30/18.80 FPS`) vs ClausewitzX `1083.91 ms` (`24.98/20.07 FPS`). On average, ClausewitzX used **113–131 MB less Private Bytes** and **100–126 MB less Working Set** than `v1.2.3` (peaks: `119–152 MB` Private, `91–134 MB` WS lower), with speed-5 rendering throttle left off.*
*`error.log` checks across both tables: `Vanilla` is `0 B` in both modes; `1936` (`119 B`), `1942-stress` (`6,305 B`), and `BlackICE` (`4,256 B`) are normalized-identical (timestamps stripped). `Road to 56` (`650` lines, `166,602 B`) and `Kaiserreich` (`135` lines, `12,041 B`) matched exact line counts and byte sizes with minor parallel-load line ordering differences.*

<details>
<summary>Test hardware, software & methodology</summary>

- **CPU:** `Intel(R) Core(TM) i5-4460 CPU @ 3.20GHz` (`4C/4T`, Haswell, `6 MiB` L3)
- **RAM:** `15.9 GB`
- **GPU:** `Intel(R) HD Graphics 4600` (`20.19.15.4531`) + `NVIDIA GeForce GTX 1060 6GB` (`32.0.15.8278`) + `AnyViewerIddDriver Device` (`16.20.27.108`)
- **OS:** `Windows 10 Pro` (`10.0.19045`, Build `19045`)
- **Storage:** `C:` = `Apacer AS350 128GB SSD` (Vanilla HOI4) | `D:` = `WDC WD5000AAKX-001CA0 500GB HDD` (mod archives & temporary extraction; mod startup times are HDD-bound)
- **Game build:** `Operation Postern v1.20.2.0.25c1 (1ca0)` (`hoi4.exe` SHA-256 `7C0BE4EABF7DFF4B9F0196850587325668F383180AE27A6D50623CE307683ECF`, valid Paradox Interactive AB signature)
- **Measured vs current build:** The tables above were captured with DLL SHA-256 `85C2E4D4DBF50D4C7C5FF2B1A9252313367ECF975DF249B8BB18C04DD9BBA41B` (prior to renaming to `ClausewitzX`). In that batch, `dx11_hook.cpp` wrapped the DX11 context vtable during `vanilla_bypass`, although the filter stayed inactive (`active=0`, `0` skipped state calls, `0.00%`, `smart_vsync=0`, `vsync_skips=0`). The current release (`clausewitzx_core.dll`, SHA-256 `09344FD3F1DB842FB0CFA89C38143AFEC3CD02A7F603E82B1063A7417508C59E`) fixes that gating so `vanilla_bypass` leaves DX11 unhooked as well.
- **Note on `vanilla_bypass`:** the loader stays loaded solely to record identical CSV timings and telemetry with optimization modules turned off.

</details>

---

## Installation

### Requirements
- **Hearts of Iron IV** (`1.20.x` Windows x64). Other x64 patches are probed dynamically via 0-RVA signatures; if verification fails on an unsupported build, ClausewitzX exits safely without patching memory.

### Option A — Automatic Installer (Recommended)
1. Download the release archive from **GitHub Releases** (or build from source first) and close Hearts of Iron IV.
2. Run **`install.cmd`** (auto-detects Steam libraries via registry and `libraryfolders.vdf`, prompts if not found, or drag your `Hearts of Iron IV` folder onto `install.cmd`).
   - Checks `launcher-settings.json` version, `hoi4.exe` `FileVersion`, Authenticode signature, and `SHA-256` hash.
   - Backs up any existing third-party `version.dll` to `version.dll.bak` before copying.
   - Verifies post-copy `SHA-256` hashes and records ownership in `plugins\.clausewitzx_installed`.
3. To remove cleanly and restore any backed-up `version.dll`, run **`uninstall.cmd`**.

Read-only check without modifying files:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File app\scripts\deploy.ps1 -CheckOnly
```

### Option B — Manual Copy
```text
<HOI4_DIR>/
├── hoi4.exe
├── version.dll                 (proxy loader — back up any existing one first)
└── plugins/
    └── clausewitzx_core.dll
```

### Runtime Data & Logs
Settings, logs, caches, crash dumps, and CSV recordings live outside the game folder:
```text
%LOCALAPPDATA%\ClausewitzX\
├── config.json
├── crash_guard.json
├── logs\
│   ├── loader.log
│   └── clausewitzx.log
├── cache\
├── bench\
└── dumps\
```

### In-Game Controls
- **`Insert`** or **`F8`** — toggle the overlay (`Esc` closes it).
- Presets: **Compatibility** (multiplayer), **Balanced**, **Performance** (default single-player), **Custom**, and **Bypass** (all optimizations off).
- Restart the game after toggling startup-time modules (`mimalloc` or `DirectorySnapshot`).
- **Updates & Cache** section in the overlay:
  - checks for new releases in the background via WinHTTP (does not slow down boot);
  - checks HOI4 version compatibility before updating and shows RU/EN release notes;
  - verifies `SHA-256` hashes before replacing DLLs via `updater.ps1` and clears stale runtime cache (`sig_cache.bin`, `boot_cache\`, `updates\staging\`) while preserving `config.json`, logs, and saves;
  - **Clear cache** button lets you reset runtime caches anytime without leaving the game.
  - Set `kDefaultManifestUrl` in `app/core/updater.h` (or `update_manifest_url` in `config.json`) to `https://github.com/<owner>/<repo>/releases/latest/download/manifest.json` after creating your GitHub repository.

```json
{
  "version": "1.1.1",
  "url": "https://github.com/<owner>/<repo>/releases/download/v1.1.1/ClausewitzX-v1.1.1.zip",
  "release_page_url": "https://github.com/<owner>/<repo>/releases/tag/v1.1.1",
  "sha256_version": "<64-char hex>",
  "sha256_core": "<64-char hex>",
  "hoi4_version": "1.20.*",
  "clean_cache": true,
  "notes_ru": "- Описание изменений на русском",
  "notes_en": "- Release notes in English"
}
```

### Linux / Steam Deck (Proton)
Add to Steam launch options:
```bash
WINEDLLOVERRIDES="version=n,b" %command%
```
If startup fails under Wine/Proton, disable `safe_mimalloc_allocator` in `%LOCALAPPDATA%\ClausewitzX\config.json` (`"module_overrides": { "safe_mimalloc_allocator": false }`).

---

## Build from Source

Requires Windows x64, **CMake 3.22+**, **Ninja**, and **MinGW-w64 (GCC C++20)** or **MSVC (VS 2019/2022)**.

```powershell
cmake -S app -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

This produces `build\version.dll` and `build\plugins\clausewitzx_core.dll`, ready for `install.cmd`.

Baseline compiler flags strictly enforce x86-64 SSE2 (`-mno-avx -mno-avx2 -mno-avx512f`) with LTO on baseline translation units; CPUID-dispatched `hw_crypto_kernels`, `hw_bit_kernels`, and `avx2_kernels` compile in isolated `-fno-lto` static libraries.

---

## Repository Layout

- `install.cmd`, `uninstall.cmd` — one-click Windows installer and uninstaller.
- `app/proxy/` — `version.dll` proxy loader (forwards all 17 system exports, starts core init outside Loader Lock).
- `app/core/` — config, JSON parser, i18n (EN/RU), storage, logging, crash guard, auto-repair, profiler, and CPUID kernels.
- `app/sig/` — PE reader, x64 decoder, and 0-RVA signature scanner.
- `app/modules/` — `mimalloc`, threadpool/LPT, trigger JIT, simulation/supply/trade, boot cache & `DirectorySnapshot`, `zlib-ng`, DX11 state cache, render accel, UI throttling, and telemetry.
- `app/ui/` — DX11 hook and ImGui overlay.
- `app/scripts/deploy.ps1`, `app/scripts/updater.ps1` — PowerShell installer, uninstaller, diagnostics, and out-of-process updater.

---

## License & Third-Party Notices

ClausewitzX is licensed under the **[MIT License](LICENSE)**. No GPL-3.0 code is linked or bundled.

Bundled open-source libraries:
- **[Microsoft mimalloc v2.1.9](app/third_party/mimalloc/LICENSE)** — MIT License
- **[zlib-ng v2.2.4](app/third_party/zlib-ng/LICENSE.md)** — zlib License
- **[MinHook v1.3.4](app/third_party/minhook/LICENSE.txt)** — BSD 2-Clause License
- **[Dear ImGui v1.91.9](app/third_party/imgui/LICENSE.txt)** — MIT License

*Hearts of Iron IV and Clausewitz are trademarks of Paradox Interactive AB. ClausewitzX is an independent community project.*
