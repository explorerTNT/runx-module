/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General
 * Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "runx_limits_diag.hpp"
#include "runx_log.hpp"
#include <atomic>
#include <stratosphere.hpp>

/* Служба pmdmnt:dmnt берётся из libnx напрямую: расширение Atmosphere вызывается одной командой,
   а её результат возвращается как Result. */
extern "C" {
#include <switch/services/pm.h>
}

namespace ams::runx::limits_diag {
namespace {

/* Снимки делаются часто, пока консоль загружается и расход ресурсов меняется быстрее всего,
   и редко, когда загрузка закончилась. */
constexpr TimeSpan DensePeriod   = TimeSpan::FromMilliSeconds(250);
constexpr TimeSpan DenseDuration = TimeSpan::FromSeconds(120);
constexpr TimeSpan SparsePeriod  = TimeSpan::FromSeconds(2);

/* Ожидание разбито на короткие отрезки, чтобы поток быстро заметил просьбу остановиться. */
constexpr TimeSpan SleepSlice = TimeSpan::FromMilliSeconds(50);

constexpr size_t StackSize = 0x4000;

alignas(os::ThreadStackAlignment) constinit u8 g_stack[StackSize];
constinit os::ThreadType g_thread;
constinit bool g_thread_started = false;
constinit std::atomic<bool> g_stop_requested{false};

const char * const GroupNames[] = {"системные процессы", "игры", "апплеты"};
static_assert(util::size(GroupNames) == pm::ResourceLimitGroup_Count);

/* Длинное беззнаковое число для формата %llu. */
constexpr unsigned long long Num(u64 value) {
    return static_cast<unsigned long long>(value);
}

/* Пишет строку с расходом и пределом всех ресурсов одной группы. */
Result LogGroup(pm::ResourceLimitGroup group) {
    u64 current[svc::LimitableResource_Count]{};
    u64 limit[svc::LimitableResource_Count]{};

    for (u32 resource = 0; resource < svc::LimitableResource_Count; resource++) {
        R_TRY(pm::dmnt::AtmosphereGetCurrentLimitInfo(
            std::addressof(current[resource]), std::addressof(limit[resource]),
            group, static_cast<svc::LimitableResource>(resource)));
    }

    LogLine("Лимиты, %s: память %llu из %llu, потоки %llu из %llu, события %llu из %llu, память transfer %llu из %llu, сеансы %llu из %llu",
            GroupNames[group],
            Num(current[svc::LimitableResource_PhysicalMemoryMax]),      Num(limit[svc::LimitableResource_PhysicalMemoryMax]),
            Num(current[svc::LimitableResource_ThreadCountMax]),         Num(limit[svc::LimitableResource_ThreadCountMax]),
            Num(current[svc::LimitableResource_EventCountMax]),          Num(limit[svc::LimitableResource_EventCountMax]),
            Num(current[svc::LimitableResource_TransferMemoryCountMax]), Num(limit[svc::LimitableResource_TransferMemoryCountMax]),
            Num(current[svc::LimitableResource_SessionCountMax]),        Num(limit[svc::LimitableResource_SessionCountMax]));
    R_SUCCEED();
}

/* Ждёт duration короткими отрезками. Возвращает false, если пришла просьба остановиться. */
bool WaitFor(TimeSpan duration) {
    for (TimeSpan waited{0}; waited < duration; waited += SleepSlice) {
        if (g_stop_requested.load(std::memory_order_acquire)) {
            return false;
        }
        os::SleepThread(SleepSlice);
    }
    return !g_stop_requested.load(std::memory_order_acquire);
}

void ThreadMain(void *) {
    const Result init_result(::pmdmntInitialize());
    if (R_FAILED(init_result)) {
        LogLine("Диагностика лимитов выключена: не удалось открыть службу pmdmnt:dmnt, ошибка %u-%u. На работу модуля это не влияет",
                static_cast<unsigned>(init_result.GetModule()), static_cast<unsigned>(init_result.GetDescription()));
        return;
    }
    ON_SCOPE_EXIT { ::pmdmntExit(); };

    /* Группа, к которой служба не дала доступа, больше не запрашивается: ошибка пишется один раз. */
    bool group_available[pm::ResourceLimitGroup_Count]{};
    for (size_t i = 0; i < pm::ResourceLimitGroup_Count; i++) {
        group_available[i] = true;
    }

    const TimeSpan started = os::GetSystemTick().ToTimeSpan();
    while (true) {
        for (u32 group = 0; group < pm::ResourceLimitGroup_Count; group++) {
            if (!group_available[group]) {
                continue;
            }

            const auto name = static_cast<pm::ResourceLimitGroup>(group);
            const Result result = LogGroup(name);
            if (R_FAILED(result)) {
                group_available[group] = false;
                LogLine("Диагностика лимитов: расход группы «%s» недоступен, ошибка %u-%u",
                        GroupNames[group], static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            }
        }

        const TimeSpan elapsed = os::GetSystemTick().ToTimeSpan() - started;
        if (!WaitFor(elapsed < DenseDuration ? DensePeriod : SparsePeriod)) {
            break;
        }
    }
}

}

Result Start() {
    if (g_thread_started) {
        R_SUCCEED();
    }

    const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
    const Result result = os::CreateThread(std::addressof(g_thread), ThreadMain, nullptr, g_stack, sizeof(g_stack), priority);
    if (R_FAILED(result)) {
        return result;
    }

    os::SetThreadNamePointer(std::addressof(g_thread), "runx_module.LimitsDiag");
    g_thread_started = true;
    os::StartThread(std::addressof(g_thread));

    R_SUCCEED();
}

void Stop() {
    if (!g_thread_started) {
        return;
    }

    g_stop_requested.store(true, std::memory_order_release);
    os::WaitThread(std::addressof(g_thread));
}

}
