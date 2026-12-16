/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "runx_mitm_guard.hpp"
#include "runx_log.hpp"
#include <atomic>
#include <stratosphere.hpp>

namespace ams::runx {
namespace {

constexpr TimeSpan ClearRetryInterval = TimeSpan::FromMilliSeconds(10);

/* Снимает предварительное объявление перехвата одной службы.
   sm снимает объявление только у зарегистрированной службы. Пока служба не зарегистрирована, объявление остаётся,
   и это не ошибка: клиенты такой службы всё равно ждут её саму. */
Result TryClearFutureMitm(sm::ServiceName name, bool *out_pending) {
    *out_pending = false;

    const Result result = sm::mitm::ClearFutureMitm(name);
    if (R_SUCCEEDED(result)) {
        return ResultSuccess();
    }

    /* sm отвечает ResultNotRegistered и когда службы ещё нет, и когда объявления уже нет. Их различает наличие службы. */
    if (sm::ResultNotRegistered::Includes(result)) {
        bool has_service = true;
        const Result has_result = sm::HasService(std::addressof(has_service), name);
        if (R_FAILED(has_result)) {
            return has_result;
        }

        *out_pending = !has_service;
        return ResultSuccess();
    }

    /* Другие ошибки модуль исправить не может. ResultNotAllowed означает, что службу уже перехватывает другой процесс:
       объявление за ним снимает тот процесс, когда регистрирует перехват. */
    if (sm::ResultNotAllowed::Includes(result)) {
        return ResultSuccess();
    }

    return result;
}

/* Предохранитель. */

/* Столько сторож ждёт блокировку регистрации и столько же сброса остатка лога на карту памяти. */
constexpr TimeSpan WatchdogWait = TimeSpan::FromSeconds(2);

constexpr size_t WatchdogStackSize = 0x8000;

/* Выставляется, когда основной поток входит в цикл обслуживания, и при выходе из Main. Сторож проверяет событие перед откатом. */
os::Event g_service_loop_event(os::EventClearMode_AutoClear);

/* Момент запуска модуля, отмечается в начале InitializeSystemModule. */
constinit os::Tick g_module_start_tick{};

/* Выставляется сторожем до снятия перехвата: после этого основной поток не регистрирует перехват. */
std::atomic<bool> g_watchdog_fired{false};

/* Общая блокировка регистрации перехвата и снятия перехвата сторожем. */
constinit os::SdkMutex g_registration_mutex;

/* Столько сторожей может быть запущено за одну работу модуля. Второй запускается после отложенной активации:
   поток останавливать и создавать заново в той же памяти нельзя, поэтому для него приготовлена своя запись. */
constexpr size_t WatchdogSlots = 2;

/* Число запущенных сторожей. Меняется только основным потоком, между запуском и остановкой. */
constinit size_t g_watchdog_count = 0;

alignas(os::ThreadStackAlignment) constinit u8 g_watchdog_stacks[WatchdogSlots][WatchdogStackSize];
constinit os::ThreadType g_watchdog_threads[WatchdogSlots];

/* Итог снятия перехвата: заполняется снятием и читается строкой сторожа в лог. */
struct ReleaseReport {
    Result uninstall[2];
    Result clear[2];
};

/* Снимает перехват обеих служб и их предварительные объявления. Зависит только от sm: файловая система к этому моменту может быть неисправна. */
void ReleaseMitms(ReleaseReport &report) {
    const sm::ServiceName names[] = {MitmSslServiceName, MitmSslSystemServiceName};
    const size_t count = HasSystemMitmService() ? 2 : 1;

    for (size_t i = 0; i < 2; i++) {
        report.uninstall[i] = ResultSuccess();
        report.clear[i]     = ResultSuccess();
    }

    /* Сначала снимается перехват и только потом объявления. Клиент, разбуженный снятием объявления, не должен попасть в перехват, который уже никто не обслуживает. */
    for (size_t i = 0; i < count; i++) {
        /* Если перехват не был зарегистрирован, sm отвечает ResultNotRegistered. Это не мешает: код попадает в лог как есть. */
        report.uninstall[i] = sm::mitm::UninstallMitm(names[i]);
    }
    for (size_t i = 0; i < count; i++) {
        bool pending = false;
        report.clear[i] = TryClearFutureMitm(names[i], std::addressof(pending));
    }
}

void WatchdogThreadMain(void *) {
    /* Срок отсчитывается от запуска модуля, а не от запуска сторожа: часть срока могла уйти на инициализацию. */
    const TimeSpan elapsed = (os::GetSystemTick() - g_module_start_tick).ToTimeSpan();
    const TimeSpan timeout = elapsed < WatchdogTimeout ? WatchdogTimeout - elapsed : TimeSpan{0};

    if (g_service_loop_event.TimedWait(timeout)) {
        /* Основной поток вовремя вошёл в цикл обслуживания. */
        return;
    }

    /* Регистрация перехвата идёт под общей блокировкой: основной поток не зарегистрирует перехват после отката.
       Если он застрял внутри регистрации, сторож ждёт недолго и снимает перехват всё равно. */
    bool locked = false;
    for (TimeSpan waited{0}; !locked && waited < WatchdogWait; waited += ClearRetryInterval) {
        locked = g_registration_mutex.TryLock();
        if (!locked) {
            os::SleepThread(ClearRetryInterval);
        }
    }

    /* Пока сторож ждал блокировку, основной поток мог успеть войти в цикл обслуживания. Тогда откат не нужен. */
    if (g_service_loop_event.TryWait()) {
        if (locked) {
            g_registration_mutex.Unlock();
        }
        return;
    }

    /* С этого момента основной поток не регистрирует перехват. */
    g_watchdog_fired.store(true);

    /* Сначала снимается перехват: только это возвращает систему в исходное состояние. Запись в лог идёт позже. */
    ReleaseReport report{};
    ReleaseMitms(report);

    if (!locked) {
        /* Основной поток застрял внутри регистрации и может завершить её в любой момент. Процесс завершается сразу,
           строка в лог не пишется: иначе перехват успел бы зарегистрироваться повторно. */
        svc::ExitProcess();
    }

    g_registration_mutex.Unlock();

    /* Строка только кладётся в буфер лога и ничего не ждёт. Остаток буфера сбрасывает на карту памяти поток
       журнала, и сторож ждёт его недолго: файловая система может зависнуть, а процесс должен завершиться
       в любом случае. */
    const auto module      = [](Result result) { return static_cast<unsigned>(result.GetModule()); };
    const auto description = [](Result result) { return static_cast<unsigned>(result.GetDescription()); };
    LogLine("Предохранитель: модуль не вошёл в цикл обслуживания за %d секунд. Перехват снят, ssl: %u-%u, ssl:s: %u-%u. Предварительные объявления сняты, ssl: %u-%u, ssl:s: %u-%u. Модуль завершается, новые подключения идут к настоящей службе",
            static_cast<int>(WatchdogTimeout.GetSeconds()),
            module(report.uninstall[0]), description(report.uninstall[0]),
            module(report.uninstall[1]), description(report.uninstall[1]),
            module(report.clear[0]), description(report.clear[0]),
            module(report.clear[1]), description(report.clear[1]));
    StopLogThread(WatchdogWait);

    /* Процесс завершается сразу, без деструкторов: иначе они попытались бы снять перехват повторно. */
    svc::ExitProcess();
}

}

bool HasSystemMitmService() {
    return hos::GetVersion() >= hos::Version_15_0_0;
}

Result DeclareFutureMitms() {
    const sm::ServiceName names[] = {MitmSslServiceName, MitmSslSystemServiceName};
    const size_t count = HasSystemMitmService() ? 2 : 1;

    /* Объявляются обе службы, даже если первая не объявилась: по ошибке основной поток решает, что делать,
       а объявление второй снимается на выходе без перехвата. */
    Result result = ResultSuccess();
    for (size_t i = 0; i < count; i++) {
        const Result declare_result = sm::mitm::DeclareFutureMitm(names[i]);
        if (R_FAILED(declare_result) && R_SUCCEEDED(result)) {
            result = declare_result;
        }
    }
    return result;
}

FutureMitmClearReport ClearFutureMitmDeclarations(TimeSpan retry_budget) {
    const sm::ServiceName names[] = {MitmSslServiceName, MitmSslSystemServiceName};
    const size_t count = HasSystemMitmService() ? 2 : 1;

    FutureMitmClearReport report{};
    for (size_t i = 0; i < 2; i++) {
        report.results[i] = ResultSuccess();
        report.pending[i] = false;
    }

    TimeSpan waited{0};
    while (true) {
        bool any_pending = false;
        for (size_t i = 0; i < count; i++) {
            report.results[i] = TryClearFutureMitm(names[i], std::addressof(report.pending[i]));
            any_pending = any_pending || report.pending[i];
        }

        /* Повтор нужен, только пока какая-то из служб не зарегистрирована в sm. */
        if (!any_pending || waited >= retry_budget) {
            break;
        }

        os::SleepThread(ClearRetryInterval);
        waited += ClearRetryInterval;
    }

    return report;
}

void LogFutureMitmClearReport(const FutureMitmClearReport &report, bool log_success) {
    constexpr const char * const Names[] = {"ssl", "ssl:s"};
    const size_t count = HasSystemMitmService() ? 2 : 1;

    const bool all_cleared = !report.pending[0] && !report.pending[1] && R_SUCCEEDED(report.results[0]) && R_SUCCEEDED(report.results[1]);
    if (all_cleared) {
        if (log_success) {
            if (count == 2) {
                LogLine("Предварительные объявления перехвата ssl и ssl:s сняты: ожидающие клиенты идут к настоящей службе");
            } else {
                LogLine("Предварительное объявление перехвата ssl снято: ожидающие клиенты идут к настоящей службе");
            }
        }
        return;
    }

    for (size_t i = 0; i < count; i++) {
        if (R_FAILED(report.results[i])) {
            LogLine("Не удалось снять предварительное объявление перехвата %s: ошибка %u-%u", Names[i], static_cast<unsigned>(report.results[i].GetModule()), static_cast<unsigned>(report.results[i].GetDescription()));
        } else if (report.pending[i]) {
            /* Пока служба не зарегистрирована в sm, её клиенты ждут саму службу, а не модуль. */
            LogLine("Служба %s ещё не зарегистрирована в sm: её предварительное объявление перехвата осталось. Попытка снять его повторяется позже", Names[i]);
        }
    }
}

Result StartWatchdog() {
    if (g_watchdog_count >= WatchdogSlots) {
        R_THROW(os::ResultOutOfResource());
    }

    const size_t index = g_watchdog_count;
    const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
    const Result result = os::CreateThread(std::addressof(g_watchdog_threads[index]), WatchdogThreadMain, nullptr, g_watchdog_stacks[index], WatchdogStackSize, priority);
    if (R_FAILED(result)) {
        return result;
    }

    os::SetThreadNamePointer(std::addressof(g_watchdog_threads[index]), "runx_module.Watchdog");
    g_watchdog_count++;
    os::StartThread(std::addressof(g_watchdog_threads[index]));

    R_SUCCEED();
}

void MarkModuleStart() {
    g_module_start_tick = os::GetSystemTick();
}

void NotifyServiceLoopEntered() {
    g_service_loop_event.Signal();
}

void StopWatchdog() {
    /* Сигнал выводит сторожа из ожидания, если он ещё ждёт. Дождавшись потоков, основной поток может спокойно
       разбирать лог, sm и кучу файловой системы. Уже остановленный сторож дожидается мгновенно. */
    g_service_loop_event.Signal();
    for (size_t i = 0; i < g_watchdog_count; i++) {
        os::WaitThread(std::addressof(g_watchdog_threads[i]));
    }
}

bool LockMitmRegistration() {
    g_registration_mutex.Lock();

    /* Сторож уже снимает перехват: регистрировать его нельзя. */
    if (g_watchdog_fired.load()) {
        g_registration_mutex.Unlock();
        return false;
    }

    return true;
}

void UnlockMitmRegistration() {
    g_registration_mutex.Unlock();
}

}
