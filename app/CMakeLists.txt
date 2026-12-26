cmake_minimum_required(VERSION 3.22)
project(ClausewitzX LANGUAGES C CXX ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(MSVC)
    enable_language(ASM_MASM)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
    if(POLICY CMP0091)
        cmake_policy(SET CMP0091 NEW)
    endif()
endif()

# ==============================================================================
# Baseline compiler flags (STRICTLY NO GLOBAL /arch:AVX2 OR -mavx2!)
# ==============================================================================
add_library(turbo_baseline_opts INTERFACE)
target_compile_features(turbo_baseline_opts INTERFACE cxx_std_20)
if(MSVC)
    target_compile_options(turbo_baseline_opts INTERFACE
        /nologo /O2 /Oi /Ot /W3 /utf-8 /EHsc /fp:precise
        $<$<CONFIG:Release>:/GL>
    )
    target_link_options(turbo_baseline_opts INTERFACE
        $<$<CONFIG:Release>:/LTCG>
    )
else()
    target_compile_options(turbo_baseline_opts INTERFACE
        -O3 -fno-plt -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-parameter -fno-strict-aliasing -march=x86-64 -mno-avx -mno-avx2 -mno-avx512f
    )
endif()

# Static runtime link helper for MinGW-w64 (zero libstdc++/libgcc/libwinpthread DLL deps!)
function(turbo_apply_static_runtime target_name)
    if(MINGW)
        target_link_options(${target_name} PRIVATE
            -static-libgcc -static-libstdc++
            -Wl,--whole-archive -l:libwinpthread.a -Wl,--no-whole-archive
        )
    endif()
endfunction()

# ==============================================================================
# Third-Party Libraries (MIT / zlib / BSD-2) — ZERO GPL-3.0 code!
# ==============================================================================
# 1. Microsoft mimalloc v2.1.9 (MIT)
add_library(mimalloc_static STATIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/src/static.c")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/src/static.c" PROPERTIES LANGUAGE C)
target_include_directories(mimalloc_static PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mimalloc/include")
target_compile_definitions(mimalloc_static PRIVATE MI_DEBUG=0 MI_WIN_USE_FLS=1 MI_SKIP_COLLECT_ON_EXIT=1)
if(MSVC)
    target_compile_options(mimalloc_static PRIVATE /O2 /Oi /Ot /W0 /DNDEBUG)
else()
    target_compile_options(mimalloc_static PRIVATE -O3 -ffunction-sections -fdata-sections -w -DNDEBUG)
endif()

# 2. zlib-ng v2.2.4 (zlib) — SSE2 baseline also applies to the static codec.
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(ZLIB_COMPAT OFF CACHE BOOL "" FORCE)
set(ZLIB_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(WITH_GTEST OFF CACHE BOOL "" FORCE)
set(WITH_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(WITH_OPTIM ON CACHE BOOL "" FORCE)
set(WITH_SSE2 ON CACHE BOOL "" FORCE)
set(WITH_NATIVE_INSTRUCTIONS OFF CACHE BOOL "" FORCE)
set(WITH_RUNTIME_CPU_DETECTION ON CACHE BOOL "" FORCE)
set(WITH_SSSE3 OFF CACHE BOOL "" FORCE)
set(WITH_SSE42 OFF CACHE BOOL "" FORCE)
set(WITH_PCLMULQDQ OFF CACHE BOOL "" FORCE)
set(WITH_AVX2 OFF CACHE BOOL "" FORCE)
set(WITH_AVX512 OFF CACHE BOOL "" FORCE)
set(WITH_AVX512VNNI OFF CACHE BOOL "" FORCE)
set(WITH_VPCLMULQDQ OFF CACHE BOOL "" FORCE)
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/third_party/zlib-ng" "${CMAKE_BINARY_DIR}/zlib-ng" EXCLUDE_FROM_ALL)

# 3. MinHook v1.3.4 (BSD-2-Clause)
add_library(minhook_static STATIC
    third_party/minhook/src/buffer.c
    third_party/minhook/src/hook.c
    third_party/minhook/src/trampoline.c
    third_party/minhook/src/hde/hde64.c
)
target_include_directories(minhook_static PUBLIC third_party/minhook/include)
if(NOT MSVC)
    target_compile_options(minhook_static PRIVATE -O3 -ffunction-sections -fdata-sections -w)
endif()

# 4. Dear ImGui v1.91.9 (MIT) — Win32 + DX11 backends
add_library(imgui_static STATIC
    third_party/imgui/imgui.cpp
    third_party/imgui/imgui_draw.cpp
    third_party/imgui/imgui_tables.cpp
    third_party/imgui/imgui_widgets.cpp
    third_party/imgui/backends/imgui_impl_win32.cpp
    third_party/imgui/backends/imgui_impl_dx11.cpp
)
target_include_directories(imgui_static PUBLIC
    third_party/imgui
    third_party/imgui/backends
)
if(NOT MSVC)
    target_compile_options(imgui_static PRIVATE -O3 -ffunction-sections -fdata-sections -w -march=x86-64 -mno-avx -mno-avx2 -mno-avx512f)
endif()

# ==============================================================================
# Isolated AES-NI Crypto Hash Kernel (LEGACY SSE ENCODING ONLY — ZERO VEX/EVEX/YMM/ZMM!)
# ==============================================================================
add_library(turbo_hw_crypto_kernels STATIC
    core/hw_crypto_kernels.cpp
)
target_include_directories(turbo_hw_crypto_kernels PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(turbo_hw_crypto_kernels PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(turbo_hw_crypto_kernels PRIVATE /O2 /Oi /Ot /W3 /WX /GL-)
else()
    target_compile_options(turbo_hw_crypto_kernels PRIVATE -O2 -Wall -Wextra -Werror -march=x86-64 -maes -mno-avx -mno-avx2 -mno-avx512f -fno-lto)
endif()

# ==============================================================================
# Isolated BMI1/BMI2 Bit Kernel (ZERO VEX-SIMD/EVEX/YMM/ZMM — isolated -mbmi -mbmi2!)
# ==============================================================================
add_library(turbo_hw_bit_kernels STATIC
    core/hw_bit_kernels.cpp
)
target_include_directories(turbo_hw_bit_kernels PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(turbo_hw_bit_kernels PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(turbo_hw_bit_kernels PRIVATE /O2 /Oi /Ot /W3 /WX /GL-)
else()
    target_compile_options(turbo_hw_bit_kernels PRIVATE -O2 -Wall -Wextra -Werror -march=x86-64 -mbmi -mbmi2 -mno-avx -mno-avx2 -mno-avx512f -fno-lto)
endif()

# ==============================================================================
# Isolated AVX2 Kernel Library (LOCAL /arch:AVX2 or -mavx2 -mbmi2 -fno-lto ONLY)
# ==============================================================================
add_library(turbo_avx2_kernels STATIC
    modules/simd/avx2_kernels.cpp
)
target_include_directories(turbo_avx2_kernels PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_features(turbo_avx2_kernels PRIVATE cxx_std_20)
if(MSVC)
    # Deliberately omit /GL here so LTCG cannot merge AVX2 codegen into baseline TUs
    target_compile_options(turbo_avx2_kernels PRIVATE /O2 /Oi /Ot /arch:AVX2 /GL-)
else()
    target_compile_options(turbo_avx2_kernels PRIVATE -O2 -mavx2 -mbmi2 -fno-lto)
endif()

# ==============================================================================
# Core Testable Library (baseline x64 ONLY — NO AVX2!)
# ==============================================================================
add_library(turbo_core_lib STATIC
    core/storage.cpp
    core/logger.cpp
    core/json_mini.cpp
    core/i18n.cpp
    core/config.cpp
    core/updater.cpp
    core/auto_repair.cpp core/phase_profiler.cpp core/auto_tuner.cpp core/scratch_arena.cpp core/jit_arena.cpp core/xray_diag.cpp
    hw/cpu_runtime.cpp
    modules/supply_visit_filter.cpp modules/trade_offer_index.cpp modules/monthly_delta_batch.cpp
    modules/csr_path_cache.cpp modules/flat_trigger_eval.cpp modules/war_kernels.cpp
    core/crash_guard.cpp
    sig/safe_memory.cpp
    sig/x64_decoder.cpp
    sig/pe_view.cpp
    sig/sig_scanner.cpp
    sig/hoi4_signatures.cpp
    hw/hw_scanner.cpp
    modules/simd/simd_dispatch.cpp
    modules/hook_manager.cpp
    modules/modules_registry.cpp
    modules/safe/mod_mimalloc.cpp
    modules/safe/mod_threadpool.cpp
    modules/safe/mod_lpt_scheduler.cpp
    modules/safe/mod_scripts_mod.cpp
    modules/safe/mod_sim_math.cpp
    modules/safe/mod_save_zlib.cpp
    modules/safe/mod_boot_cache.cpp modules/safe/naval_derived_cache.cpp
    modules/render/mod_dx11_state_cache.cpp
    modules/render/mod_render_accel.cpp
    modules/balanced/mod_speed5_render.cpp
    modules/balanced/mod_bg_throttle.cpp
    modules/turbo/mod_trigger_cache.cpp
    modules/turbo/mod_minor_ai_hibernation.cpp
    modules/turbo/mod_unverified_turbo.cpp
    modules/telemetry/mod_telemetry.cpp
    modules/telemetry/step0_diag.cpp
)
target_include_directories(turbo_core_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
# Ship exactly the PowerShell protocol this core expects, including for DLL-only installs.
set(updater_source "${CMAKE_CURRENT_SOURCE_DIR}/scripts/updater.ps1")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${updater_source}")
file(READ "${updater_source}" updater_hex HEX)
string(REGEX REPLACE "(..)" "0x\\1," updater_bytes "${updater_hex}")
configure_file(core/updater_script.h.in generated/updater_script.h @ONLY)
set_property(SOURCE core/updater.cpp APPEND PROPERTY INCLUDE_DIRECTORIES "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(turbo_core_lib PUBLIC
    turbo_baseline_opts
    turbo_hw_crypto_kernels
    turbo_hw_bit_kernels
    turbo_avx2_kernels
    mimalloc_static
    zlibstatic
    minhook_static
    bcrypt version winhttp dxgi shell32 advapi32 psapi
)

# ==============================================================================
# Target 1: Proxy Loader -> build/version.dll (ALL 17 standard exports)
# ==============================================================================
if(MSVC)
    set(VERSION_THUNKS_SRC proxy/version_thunks_masm.asm)
else()
    set(VERSION_THUNKS_SRC proxy/version_thunks_gas.S)
endif()

add_library(version SHARED
    proxy/version_proxy.cpp
    proxy/version.def
    ${VERSION_THUNKS_SRC}
)
set_target_properties(version PROPERTIES
    PREFIX ""
    OUTPUT_NAME "version"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
target_compile_features(version PRIVATE cxx_std_20)
target_link_libraries(version PRIVATE kernel32)
if(MSVC)
    target_compile_options(version PRIVATE /O2 /W3 /utf-8)
    target_link_options(version PRIVATE /NOIMPLIB /NOEXP "/DEF:${CMAKE_CURRENT_SOURCE_DIR}/proxy/version.def")
else()
    target_compile_options(version PRIVATE -O2 -Wall -Wextra)
    target_link_options(version PRIVATE -Wl,--enable-stdcall-fixup -Wl,--kill-at)
endif()
turbo_apply_static_runtime(version)

# ==============================================================================
# Target 2: Core Plugin -> build/plugins/clausewitzx_core.dll
# ==============================================================================
add_library(clausewitzx_core SHARED
    core/core_entry.cpp
    ui/dx11_hook.cpp
    ui/ui_overlay.cpp
    ui/overlay_font.cpp ui/tuning_panel.cpp
)
set_target_properties(clausewitzx_core PROPERTIES
    PREFIX ""
    OUTPUT_NAME "clausewitzx_core"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/plugins"
)
target_link_libraries(clausewitzx_core PRIVATE
    turbo_core_lib
    imgui_static
    d3d11 dxgi d3dcompiler dwmapi imm32 gdi32 user32
)
if(NOT MSVC)
    # Safe LTO strictly on baseline SSE2 TUs; kernel libs keep -fno-lto!
    target_compile_options(turbo_core_lib PRIVATE -flto=auto -ffat-lto-objects)
    target_compile_options(clausewitzx_core PRIVATE -flto=auto -ffat-lto-objects)
    target_link_options(clausewitzx_core PRIVATE -flto=auto -Wl,--gc-sections)
endif()
turbo_apply_static_runtime(clausewitzx_core)
