/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * Copyright (c) Mary Guillemard <mary@mary.zone>
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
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
#include "runx_host_rules.hpp"
#include "runx_log.hpp"
#include "runx_ssl_for_system_service_impl.hpp"
#include "runx_ssl_service_impl.hpp"
#include <runx_version.h>
#include <stratosphere.hpp>

namespace ams {
namespace impl {
#define AMS_DEFINE_SYSTEM_THREAD(__AMS_THREAD_PRIORITY__, __AMS_MODULE__,      \
                                 __AMS_THREAD_NAME__)                          \
    constexpr inline const ::ams::impl::SystemThreadDefinition                 \
        SystemThreadDefinition_##__AMS_MODULE__##_##__AMS_THREAD_NAME__ = {    \
            __AMS_THREAD_PRIORITY__,                                           \
            "ams." #__AMS_MODULE__ "." #__AMS_THREAD_NAME__}

AMS_DEFINE_SYSTEM_THREAD(10, runx_module, Main);

#undef AMS_DEFINE_SYSTEM_THREAD
} // namespace impl

namespace ssl {

constinit u8 g_fs_heap_memory[32_KB];
constinit lmem::HeapHandle g_fs_heap_handle;

void *AllocateForFs(size_t size) {
    return lmem::AllocateFromExpHeap(g_fs_heap_handle, size);
}

void DeallocateForFs(void *p, size_t size) {
    AMS_UNUSED(size);
    return lmem::FreeToExpHeap(g_fs_heap_handle, p);
}

void InitializeFsHeap() {
    g_fs_heap_handle = lmem::CreateExpHeap(
        g_fs_heap_memory, sizeof(g_fs_heap_memory), lmem::CreateOption_None);
}

void FinalizeFsHeap() { lmem::DestroyExpHeap(g_fs_heap_handle); }
} // namespace ssl

namespace {
/* Буфер кучи для стандартного аллокатора. */
constexpr size_t MallocBufferSize = 1_MB;
alignas(os::MemoryPageSize) constinit u8 g_malloc_buffer[MallocBufferSize];
} // namespace

namespace init {

void InitializeSystemModule() {
    /* Инициализируем кучу файловой системы. */
    ssl::InitializeFsHeap();

    /* Инициализируем соединение с sm. */
    R_ABORT_UNLESS(sm::Initialize());

    /* Инициализируем файловую систему. */
    fs::InitializeForSystem();
    fs::SetAllocator(ssl::AllocateForFs, ssl::DeallocateForFs);
    fs::SetEnabledAutoAbort(false);

    cfg::WaitSdCardInitialized();

    R_ABORT_UNLESS(fs::MountSdCard(ams::fs::impl::SdCardFileSystemMountName));

    /* Лог открывается до чтения конфигурации: всё дальнейшее записывается в файл. */
    runx::InitializeLog();
}

void FinalizeSystemModule() {
    runx::FinalizeLog();

    /* Закрываем sm. */
    R_ABORT_UNLESS(sm::Finalize());

    /* Освобождаем кучу файловой системы. */
    ssl::FinalizeFsHeap();
}

void Startup() {
    /* Инициализируем глобальный аллокатор. */
    init::InitializeAllocator(g_malloc_buffer, sizeof(g_malloc_buffer));
}

} // namespace init

namespace ssl::sf::impl {

enum PortIndex {
    PortIndex_SslMitm,
    PortIndex_SslSystemMitm,
    PortIndex_Count,
};

constexpr sm::ServiceName MitmSslServiceName = sm::ServiceName::Encode("ssl");
constexpr sm::ServiceName MitmSslSystemServiceName =
    sm::ServiceName::Encode("ssl:s");

struct ServerOptions {
    static constexpr size_t PointerBufferSize = 0x10000;
    static constexpr size_t MaxDomains = 0x40;
    static constexpr size_t MaxDomainObjects = 0x4000;
    static constexpr bool CanDeferInvokeRequest = false;
    static constexpr bool CanManageMitmServers = true;
};

class ServerManager final
    : public ams::sf::hipc::ServerManager<PortIndex_Count, ServerOptions> {
  private:
    virtual Result OnNeedsToAccept(int port_index, Server *server) override;
};

ServerManager g_server_manager_for_user;
ServerManager g_server_manager_for_system;

Result ServerManager::OnNeedsToAccept(int port_index, Server *server) {
    /* Подтверждаем mitm-сессию. */
    std::shared_ptr<::Service> forward_service;
    sm::MitmProcessInfo client_info;
    server->AcknowledgeMitmSession(std::addressof(forward_service),
                                   std::addressof(client_info));

    switch (port_index) {
    case PortIndex_SslMitm:
        runx::LogLine("Процесс %016lx подключился к службе ssl", static_cast<unsigned long>(client_info.program_id.value));
        R_RETURN(this->AcceptMitmImpl(
            server,
            ams::sf::CreateSharedObjectEmplaced<ISslService, SslServiceImpl>(
                decltype(forward_service)(forward_service), client_info),
            forward_service));
    case PortIndex_SslSystemMitm:
        runx::LogLine("Процесс %016lx подключился к службе ssl:s", static_cast<unsigned long>(client_info.program_id.value));
        R_RETURN(this->AcceptMitmImpl(
            server,
            ams::sf::CreateSharedObjectEmplaced<ISslServiceForSystem,
                                                SslServiceForSystemImpl>(
                decltype(forward_service)(forward_service), client_info),
            forward_service));
        AMS_UNREACHABLE_DEFAULT_CASE();
    }
}

constexpr size_t TotalThreads = 5;
static_assert(TotalThreads >= 1, "TotalThreads");
constexpr size_t NumExtraThreads = TotalThreads - 1;
constexpr size_t ThreadStackSize = 0x8000;
alignas(os::MemoryPageSize) u8
    g_extra_thread_stacks[NumExtraThreads][ThreadStackSize];

os::ThreadType g_extra_threads[NumExtraThreads];

void LoopServerThreadForUser(void *) {
    /* Бесконечно обслуживаем службу для приложений. */
    g_server_manager_for_user.LoopProcess();
}

void LoopServerThreadForSystem(void *) {
    /* Бесконечно обслуживаем системную службу. */
    g_server_manager_for_system.LoopProcess();
}

void ProcessForServerOnAllThreads() {
    bool has_system_manager = hos::GetVersion() >= hos::Version_15_0_0;

    /* Создаём дополнительные потоки. */
    if constexpr (NumExtraThreads > 0) {
        const s32 priority =
            os::GetThreadCurrentPriority(os::GetCurrentThread());
        for (size_t i = 0; i < NumExtraThreads; i++) {
            if (has_system_manager) {
                R_ABORT_UNLESS(os::CreateThread(
                    g_extra_threads + i,
                    i % 2 ? LoopServerThreadForUser : LoopServerThreadForSystem,
                    nullptr, g_extra_thread_stacks[i], ThreadStackSize,
                    priority));
            } else {
                R_ABORT_UNLESS(os::CreateThread(
                    g_extra_threads + i, LoopServerThreadForUser, nullptr,
                    g_extra_thread_stacks[i], ThreadStackSize, priority));
            }
        }
    }

    /* Запускаем дополнительные потоки. */
    if constexpr (NumExtraThreads > 0) {
        for (size_t i = 0; i < NumExtraThreads; i++) {
            os::StartThread(g_extra_threads + i);
        }
    }

    /* Обслуживаем запросы в этом потоке. */
    if (has_system_manager)
        LoopServerThreadForSystem(nullptr);
    else
        LoopServerThreadForUser(nullptr);

    /* Дожидаемся завершения дополнительных потоков. */
    if constexpr (NumExtraThreads > 0) {
        for (size_t i = 0; i < NumExtraThreads; i++) {
            os::WaitThread(g_extra_threads + i);
        }
    }
}

} // namespace ssl::sf::impl

namespace {

/* Аварийный выключатель: если на карте есть этот файл, модуль завершается, ничего не перехватывая. */
constexpr const char *DisableFlagPathFormat = "%s:/atmosphere/config/runx-module/disable.flag";

bool IsDisabledByFlag() {
    char path[0x80];
    util::SNPrintf(path, sizeof(path), DisableFlagPathFormat, ams::fs::impl::SdCardFileSystemMountName);

    fs::FileHandle handle;
    const Result result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_FAILED(result)) {
        return false;
    }

    fs::CloseFile(handle);
    return true;
}

}

void Main() {
    /* Задаём имя потока. */
    os::SetThreadNamePointer(os::GetCurrentThread(),
                             AMS_GET_SYSTEM_THREAD_NAME(runx_module, Main));
    AMS_ASSERT(os::GetThreadPriority(os::GetCurrentThread()) ==
               AMS_GET_SYSTEM_THREAD_PRIORITY(runx_module, Main));

    using namespace ssl::sf::impl;

    /* Аварийный выключатель проверяется первым: с ним модуль ничего не перехватывает. */
    if (IsDisabledByFlag()) {
        runx::LogLine("Найден файл disable.flag: модуль выключен, перехват не регистрируется");
        return;
    }

    runx::LogLine("Модуль RunX %d.%d.%d запущен: перехват ssl и ssl:s включён для всех процессов", RUNX_MODULE_VERSION_MAJOR, RUNX_MODULE_VERSION_MINOR, RUNX_MODULE_VERSION_MICRO);

    /* Правила читаются один раз при старте. */
    runx::g_host_rules.Load();

    /* Регистрируем перехват. При неудаче модуль записывает причину и завершается без аварийного отчёта:
       чаще всего перехват уже занят другим модулем. */
    const Result user_result = g_server_manager_for_user.RegisterMitmServer<SslServiceImpl>(
        PortIndex_SslMitm, MitmSslServiceName);
    if (R_FAILED(user_result)) {
        runx::LogLine("Не удалось зарегистрировать перехват ssl: ошибка %u-%u. Возможно, его уже перехватывает другой модуль. Модуль завершается",
                      static_cast<unsigned>(user_result.GetModule()), static_cast<unsigned>(user_result.GetDescription()));
        return;
    }

    if (hos::GetVersion() >= hos::Version_15_0_0) {
        const Result system_result = g_server_manager_for_system.RegisterMitmServer<SslServiceImpl>(
            PortIndex_SslSystemMitm, MitmSslSystemServiceName);
        if (R_FAILED(system_result)) {
            /* Перехват ssl уже работает, поэтому модуль продолжает обслуживать его один. */
            runx::LogLine("Не удалось зарегистрировать перехват ssl:s: ошибка %u-%u. Модуль работает только с ssl",
                          static_cast<unsigned>(system_result.GetModule()), static_cast<unsigned>(system_result.GetDescription()));
        }
    }

    /* Бесконечно обслуживаем запросы. */
    runx::LogLine("Модуль готов принимать запросы");
    ProcessForServerOnAllThreads();
}

} // namespace ams
