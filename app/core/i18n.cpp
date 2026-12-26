#include "i18n.h"
#include <array>
#include <atomic>
#include <cstring>

namespace turbo::i18n {

namespace {

struct Entry {
    const char* ru;
    const char* en;
};

constexpr std::array<Entry, static_cast<size_t>(TextKey::COUNT)> kTable = {{
    // General & Window
    { "ClausewitzX", "ClausewitzX" },
    { "Оптимизация Hearts of Iron IV", "Performance plugin for Hearts of Iron IV" },
    { "Применить", "Apply" },
    { "Проверить компьютер", "Rescan hardware" },
    { "Начать замер производительности", "Start performance recording" },
    { "Остановить замер", "Stop performance recording" },
    { "Язык (RU/EN)", "Language (RU/EN)" },
    { "Открыть журнал", "Open logs" },
    { "Свернуть в игру", "Collapse to Game" },
    { "Попробовать снова", "Try Again" },
    { "Сбросить защитный режим", "Reset recovery mode" },
    { "Продолжить", "Continue" },

    // First-run Language Screen
    { "Выберите язык интерфейса", "Choose Interface Language" },
    { "Настройку можно изменить в любой момент в главном окне.", "You can change this anytime in the main window." },
    { "Русский", "Русский (Russian)" },
    { "English", "English" },

    // Calibration Screen
    { "Калибровка системы и проверка игры", "System Calibration & Game Check" },
    { "Проверка компьютера и версии игры в фоновом режиме.", "Background check of hardware and game version." },
    { "Определение процессора (CPUID)", "Detecting CPU (CPUID)" },
    { "Топология процессора (P/E)", "CPU topology (P/E)" },
    { "Размеры кэшей L1 / L2 / L3", "L1 / L2 / L3 cache sizes" },
    { "Наборы инструкций (SSE4.2 / AVX2 / BMI2)", "Instruction sets (SSE4.2 / AVX2 / BMI2)" },
    { "Микротест ОЗУ (пропускная способность и задержка)", "RAM micro-benchmark (bandwidth & latency)" },
    { "Оценка нагрузки модов", "Estimating mod workload" },
    { "Проверка совместимости с версией игры", "Checking game-version compatibility" },
    { "Калибровка завершена!", "Calibration complete!" },

    // Hardware Card
    { "Компьютер и игра", "Hardware and game" },
    { "Процессор", "CPU" },
    { "Ядра (P/E)", "Cores (P/E)" },
    { "Кэш L3", "L3 Cache" },
    { "Инструкции", "ISA" },
    { "ОЗУ", "RAM" },
    { "Видеокарта", "GPU" },
    { "Моды", "Mods" },
    { "Версия игры (EXE)", "Game build (EXE)" },
    { "Сравнивайте измеренные дни/с на одном сейве и сборке.", "Compare measured days/s on the same save and build." },
    { "Без модов", "No mods" },
    { "Лёгкие моды", "Light Mods" },
    { "Тяжёлые моды", "Heavy mods" },
    { "Неизвестно", "Unknown" },

    // Status & Badges
    { "Активно: %d / %d", "Active: %d / %d" },
    { "Активно", "Active" },
    { "Выключено пользователем", "Disabled by user" },
    { "Недоступно в этой версии игры", "Unavailable in this game build" },
    { "Требуется проверка в игре", "Requires in-game verification" },
    { "Отключено защитой от сбоев", "Disabled by crash protection" },
    { "Ошибка запуска модуля", "Module initialization failed" },
    { "Для сети", "Multiplayer" },
    { "Одиночная", "Single-player" },
    { "Проверен", "Verified" },
    { "Не проверен", "Unverified" },
    { "ПЕРЕЗАПУСК", "RESTART" },
    { "Защита от сбоев: модуль заблокирован:", "Crash protection: module blocked:" },
    { "Два незавершённых запуска. Включён защитный режим.", "Two unclean exits. Recovery mode is active." },

    // Presets
    { "Режим работы", "Performance mode" },
    { "Совместимый", "Compatibility" },
    { "Проверенные оптимизации для сетевой игры и максимальной совместимости.", "Verified optimizations for multiplayer and compatibility." },
    { "Для сетевой игры и сложных сборок модов.", "For multiplayer and heavy mod packs." },
    { "Сбалансированный", "Balanced" },
    { "Оптимизации для одиночной игры, интерфейса и отрисовки карты.", "Single-player optimizations for UI and map rendering." },
    { "Для одиночной игры; эффект зависит от нагрузки.", "For single-player. Results depend on workload." },
    { "Производительность", "Performance" },
    { "Полный набор проверенных оптимизаций для одиночной игры: память, потоки, кэш триггеров, интерфейс и отрисовка.", "Full set of verified single-player optimizations: memory, threading, trigger cache, UI, and rendering." },
    { "Эффект зависит от процессора, сохранения и списка модов.", "Results depend on CPU, save state, and mod list." },
    { "Ручная настройка", "Custom" },
    { "Выбор модулей вручную. Экспериментальные опции включаются отдельно.", "Toggle modules individually. Experimental options require separate opt-in." },
    { "Без ускорений", "Bypass" },
    { "Все оптимизации выключены; меню и запись замеров остаются доступны.", "All optimizations disabled; menu and benchmark recording stay available." },
    { "Выберите этот режим и перезапустите игру для контрольного замера.", "Select this mode and restart the game for a clean control run." },

    // Settings & Labels
    { "Назначение", "Purpose" },
    { "Ограничения", "Limitations" },
    { "Открывать меню автоматически", "Open menu automatically" },
    { "Показывать статистику в игре", "Show in-game statistics" },
    { "Сохранять отчёты о сбоях", "Save crash dumps" },
    { "Задержка экономии отрисовки (мс)", "Idle throttle delay (ms)" },
    { "Интервал обновления погоды (ч)", "Weather update interval (h)" },
    { "Интервал обновления ИИ малых стран (ч)", "Minor-country AI update interval (h)" },
    { "Статистика работы модулей", "Module performance statistics" },
    { "Открыть/скрыть меню: Insert/F8 (Esc — закрыть)", "Toggle menu: Insert/F8 (Esc to close)" },
    { "Режим", "Mode" },
    { "FPS", "FPS" },
    { "1% Low", "1% Low" },
    { "мс/игровой час", "ms/game hour" },
    { "ЗАМЕР", "REC" },
    { "ЭКОНОМИЯ GPU", "IDLE GPU" },

    // Categories
    { "Память", "Memory" },
    { "Многопоточность", "Threading" },
    { "Скрипты и триггеры", "Scripts & Triggers" },
    { "Симуляция", "Simulation" },
    { "Графика и интерфейс", "Graphics & UI" },
    { "ИИ (одиночная игра)", "AI (single-player)" },
    { "Телеметрия", "Telemetry" },

    // 1. Mimalloc
    { "Управление памятью (mimalloc)", "Memory allocator (mimalloc)" },
    { "Оптимизация выделения памяти. Большие страницы используются только при доступности и разрешении.", "Allocation optimization. Large pages are used only when available and enabled." },
    { "Снижение накладных расходов выделения памяти; эффект проверяется замером.", "Reduces allocation overhead; verify by measurement." },
    { "Изменение требует перезапуска игры.", "Changing this requires a game restart." },

    // 2. Threadpool
    { "Управление рабочими потоками", "Worker thread management" },
    { "Учитывает топологию процессора при выборе числа рабочих потоков и политики EcoQoS.", "Uses CPU topology to select worker count and EcoQoS policy." },
    { "Может уменьшать накладные расходы и задержки планирования потоков.", "May reduce scheduling overhead and latency." },
    { "Изменение требует перезапуска игры.", "Changing this requires a game restart." },

    // 3. LPT Scheduler
    { "Балансировка вычислительных задач", "Task load balancing" },
    { "Планирование задач с учётом топологии процессора и оценок нагрузки.", "Schedules tasks using CPU topology and workload estimates." },
    { "Уменьшение времени ожидания между рабочими потоками; измеряется на конкретном CPU.", "Reduces worker wait time; verify on the actual CPU." },
    { "Доступность зависит от версии игры и процессора.", "Availability depends on the game build and CPU." },

    // 4. Scripts & Modifiers
    { "Скрипты и модификаторы", "Scripts & modifiers" },
    { "Экспериментальные кэши модификаторов, локализации и переменных.", "Experimental caches for modifiers, localization and variables." },
    { "Доступно для отдельного сравнения в ручном режиме при разрешённых экспериментах.", "Available for separate A/B comparison in Custom with experiments enabled." },
    { "Выключен по умолчанию; в базовой игре заметного прироста не дал.", "Off by default; no measurable gain on vanilla." },

    // 5. Sim Math & LocHash
    { "Симуляция, снабжение и торговля", "Simulation, supply & trade" },
    { "Оптимизации торговли, расчётов ИИ, маршрутов и снабжения.", "Optimizations for trade, AI calculations, routing and supply." },
    { "Уменьшение повторных и пустых вычислений; эффект проверяется игровыми замерами.", "Reduces redundant and empty calculations; verify in-game." },
    { "Дополнительные оптимизации погоды, маршрутов и месячных пересчётов включаются отдельно.", "Additional weather, route and monthly-delta optimizations require separate opt-in." },

    // 6. Save / zlib-ng + DirectorySnapshot 2.0
    { "Загрузка и сохранения", "Loading & saving" },
    { "Ускорение контрольных сумм и индексирование каталогов при запуске.", "Faster checksums and startup directory indexing." },
    { "Может уменьшать накладные расходы файловых операций при загрузке игры и модов.", "May reduce file-operation overhead when loading the game and mods." },
    { "Асинхронная запись и отдельные файловые кэши по умолчанию выключены.", "Async writes and separate filesystem caches are off by default." },

    // 7. Speed-5 Render Decouple (manual opt-in)
    { "Экономия отрисовки на скорости 5", "Speed-5 idle rendering throttle" },
    { "Для слабых видеокарт: снижает частоту перерисовки карты в простое на скорости 5.", "For low-end GPUs: lowers map redraw rate while idle on speed 5." },
    { "Ускоряет расчёт дней при упоре в видеокарту.", "Can speed up day progression when GPU-bound." },
    { "Только одиночная игра; выключено по умолчанию.", "Single-player only; off by default." },

    // 8. Background Checks Throttle (ScriptedGUI frame-decoupling)
    { "Частота обновлений интерфейса", "Background UI refresh throttling" },
    { "Ограничивает повторные обновления скриптового интерфейса при неизменном состоянии.", "Reduces redundant scripted UI refreshes when state is unchanged." },
    { "Может уменьшать нагрузку интерфейса в крупных модах.", "May reduce UI overhead in large mods." },
    { "Только одиночная игра. Порог подбирается автоматически там, где это доступно.", "Single-player only. Threshold is tuned automatically where supported." },

    // 9. Trigger Epoch Cache (Triggers 5.1)
    { "Кэш условий и триггеров", "Trigger evaluation cache" },
    { "Кэширует и компилирует часто выполняемые условия (JIT).", "Caches and compiles frequently evaluated triggers (JIT)." },
    { "Уменьшает повторные расчёты составных условий.", "Reduces repeated composite-trigger evaluation." },
    { "Для одиночной игры. Эффект зависит от используемых триггеров.", "For single-player. Effect depends on trigger workload." },

    // 10. Minor AI Hibernation (unverified, disabled)
    { "Обновления ИИ малых стран", "Minor-country AI updates" },
    { "Выключен: не проверено влияние на марионеток и гарантии.", "Disabled: impact on subjects and guarantees is unverified." },
    { "Прирост не заявляется.", "No gain claimed." },
    { "Решения ИИ остаются штатными.", "Original AI decisions are retained." },

    // 11. AI Division Cap (unverified, disabled)
    { "Лимит дивизий ИИ", "AI division limit" },
    { "Отключён до проверки совместимости с текущей версией игры.", "Disabled pending verification on the current game build." },
    { "Лимит дивизий остаётся стандартным.", "Division counts remain unchanged." },
    { "Недоступно в этом выпуске.", "Unavailable in this release." },

    // 12. Air Wing Consolidation (unverified, disabled)
    { "Объединение авиакрыльев", "Air wing consolidation" },
    { "Отключён до проверки совместимости с текущей версией игры.", "Disabled pending verification on the current game build." },
    { "Авиакрылья не объединяются.", "Air wings remain unchanged." },
    { "Недоступно в этом выпуске.", "Unavailable in this release." },

    // 13. Telemetry
    { "Запись замеров CSV", "Benchmark recording (CSV)" },
    { "Записывает время игровых часов, суток и пауз в CSV.", "Records game hour, day, and pause timings to CSV." },
    { "Объективное сравнение пресетов и модов.", "Objective A/B comparison across presets and mods." },
    { "Пишет компактный CSV только при активной записи.", "Writes compact CSV only while recording is active." },
    { "Конфигурация восстановлена; оригинал сохранён отдельно.", "Configuration repaired; the original was backed up." },
    { "Откат из-за замедления", "Rolled back after regression" },
    { "Заблокирован защитой", "Blocked by protection" },
}};

std::atomic<Language> g_lang{Language::RU};

} // namespace

void SetLanguage(Language lang) {
    g_lang.store(lang, std::memory_order_relaxed);
}

Language GetLanguage() {
    return g_lang.load(std::memory_order_relaxed);
}

const char* Tr(TextKey key) {
    return TrFor(GetLanguage(), key);
}

const char* TrFor(Language lang, TextKey key) {
    const size_t idx = static_cast<size_t>(key);
    if (idx >= kTable.size()) return "";
    return (lang == Language::EN) ? kTable[idx].en : kTable[idx].ru;
}

const char* LanguageCode(Language lang) {
    return (lang == Language::EN) ? "en" : "ru";
}

Language LanguageFromCode(const std::string& code) {
    if (code == "en" || code == "EN") return Language::EN;
    return Language::RU;
}

bool ValidateAllKeysComplete(std::string* out_error) {
    for (size_t i = 0; i < kTable.size(); ++i) {
        if (!kTable[i].ru || kTable[i].ru[0] == '\0') {
            if (out_error) *out_error = "Missing RU string at key index " + std::to_string(i);
            return false;
        }
        if (!kTable[i].en || kTable[i].en[0] == '\0') {
            if (out_error) *out_error = "Missing EN string at key index " + std::to_string(i);
            return false;
        }
    }
    return true;
}

} // namespace turbo::i18n
