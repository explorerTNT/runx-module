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
#include "runx_activate_delay.hpp"
#include "runx_applet_impl.hpp"
#include "runx_device_cert.hpp"
#include "runx_host_rules.hpp"
#include "runx_lease_file.hpp"
#include "runx_link_code_file.hpp"
#include "runx_limits_diag.hpp"
#include "runx_log.hpp"
#include "runx_mitm_guard.hpp"
#include "runx_process_filter.hpp"
#include "runx_sf_guard.hpp"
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
/* Буфер кучи для стандартного аллокатора. Статическая память модуля входит в общий лимит памяти системных
   процессов, поэтому буфер рассчитан на одну игру: объекты службы и контексты соединений весят килобайты. */
constexpr size_t MallocBufferSize = 256_KB;
alignas(os::MemoryPageSize) constinit u8 g_malloc_buffer[MallocBufferSize];
} // namespace

namespace init {

void InitializeSystemModule() {
    /* Момент запуска модуля: с него отсчитывается срок предохранителя. */
    runx::MarkModuleStart();

    /* Инициализируем кучу файловой системы. */
    ssl::InitializeFsHeap();

    /* Инициализируем соединение с sm. */
    R_ABORT_UNLESS(sm::Initialize());

    /* Первым делом снимаем предварительные объявления перехвата ssl и ssl:s, раньше ожидания карты памяти, чтения
       конфигурации и открытия лога. Эти объявления делает boot2 по mitm.lst, и, пока они стоят, каждый клиент служб
       ждёт. Объявление не привязано к процессу и не снимается само, если модуль выключен, завис или упал.
       Для снятия нужны только sm: ни карта памяти, ни лог не требуются. После этого момента система в безопасности,
       что бы модуль дальше ни сделал: без объявления клиенты попадают к настоящей службе.
       sm снимает объявление только у зарегистрированной службы, поэтому попытка повторяется ограниченное время. */
    const auto clear_report = runx::ClearFutureMitmDeclarations(runx::InitClearBudget);

    /* Инициализируем файловую систему. */
    fs::InitializeForSystem();
    fs::SetAllocator(ssl::AllocateForFs, ssl::DeallocateForFs);
    fs::SetEnabledAutoAbort(false);

    cfg::WaitSdCardInitialized();

    R_ABORT_UNLESS(fs::MountSdCard(ams::fs::impl::SdCardFileSystemMountName));

    /* Лог открывается до чтения конфигурации: всё дальнейшее записывается в файл. */
    runx::InitializeLog();

    /* Итог снятия объявлений пишется в лог, как только лог открыт. */
    runx::LogFutureMitmClearReport(clear_report, true);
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

/* Менеджеры серверов разделены по времени регистрации. Службы ssl и ssl:s перехватываются сразу после
   их появления в sm: системные процессы обращаются к ним на 14-21-й секундах загрузки и не должны получить
   прямой сеанс. Служба appletAE появляется позже, её регистрирует менеджер апплетов, который сам обращается
   к службе ssl при запуске. Её перехват нужен только диагностике веб-апплета, поэтому ставится отдельным
   менеджером и отдельным потоком после запуска обслуживания ssl. Ждать appletAE перед регистрацией ssl
   нельзя: при раннем объявлении перехвата менеджер апплетов ждёт ssl, модуль ждёт appletAE, и обе стороны
   отпускает только истечение 30-секундного ожидания (сборка 0.2.3). */
enum PortIndex {
    PortIndex_SslMitm,
    PortIndex_SslSystemMitm,
    PortIndex_Count,
};

constexpr size_t SslPortCount = static_cast<size_t>(PortIndex_Count);

/* В менеджере апплетов порт один. */
constexpr int AppletPortIndex        = 0;
constexpr size_t AppletPortCount     = 1;

/* Имена перехватываемых служб общие для всего модуля: они нужны и при запуске, и предохранителю. */
using runx::MitmSslServiceName;
using runx::MitmSslSystemServiceName;
using runx::MitmAppletServiceName;

/* Память менеджера пропорциональна этим числам, и вся она входит в общий лимит памяти системных процессов.
   Поэтому размеры рассчитаны на одну игру, а не с запасом на всю систему: с прежними значениями модуль
   занимал 11 МБ статической памяти, и на консоли с исчерпанным лимитом из-за этого аварийно завершался
   домашнее меню. */
struct ServerOptions {
    /* Буфер одного сеанса. Он обязан быть не меньше буфера настоящей службы ssl. Настоящая служба сообщает
       нулевой размер (строка «Буфер настоящей службы ssl» в логе), значит клиентам буфер не нужен.
       При нулевом размере библиотека буферы не выделяет, а клиенты передают данные напрямую. */
    static constexpr size_t PointerBufferSize = 0;

    /* Домены и их объекты заводятся на сеансы и контексты соединений игры. Число объектов общее с проверкой
       обёртки апплета (runx_server_limits.hpp): объект настоящей службы ставится в домен под своим номером. */
    static constexpr size_t MaxDomains = 0x10;
    static constexpr size_t MaxDomainObjects = runx::DomainObjectsMax;
    static constexpr bool CanDeferInvokeRequest = false;
    static constexpr bool CanManageMitmServers = true;
};

/* Менеджер апплета обслуживает только браузер привязки и обработчик его страниц. Запас записей домена
   тот же, что у менеджеров ssl: на нём построена проверка номера объекта в обёртке. */
struct AppletServerOptions {
    static constexpr size_t PointerBufferSize = 0;
    static constexpr size_t MaxDomains = 0x4;
    static constexpr size_t MaxDomainObjects = runx::DomainObjectsMax;
    static constexpr bool CanDeferInvokeRequest = false;
    static constexpr bool CanManageMitmServers = true;
};

/* Одновременные сеансы на одну службу. Игра открывает у службы ssl один-два сеанса. Для перехвата
   отдельных системных процессов запас нужен больше: каждый из них держит свой сеанс службы ssl:s.
   Память менеджера растёт с числом сеансов, но буфер сеанса нулевой, поэтому сеанс стоит немного.
   Если сеанс закончился во время приёма подключения, модуль завершается аварийно, поэтому запас
   держится кратным ожидаемому числу клиентов. */
constexpr size_t MaxSessionsPerManager = 32;
static_assert(PortIndex_Count + MaxSessionsPerManager <= 64, "Предел числа сеансов менеджера в библиотеке");

/* Одновременные сеансы менеджера апплета: браузер привязки держит один-два сеанса службы appletAE. */
constexpr size_t MaxSessionsPerAppletManager = 8;
static_assert(AppletPortCount + MaxSessionsPerAppletManager <= 64, "Предел числа сеансов менеджера в библиотеке");

/* Сеанс в списке ожидания помечен этим значением. Перечисление меток закрыто в базовом классе библиотеки,
   значение сверено с ним по исходникам (UserDataTag::Session). */
constexpr uintptr_t SessionHolderTag = 2;

void LogUnansweredRequest();
bool HasSentReply();
void LogAppletExchange(const ams::sf::cmif::PointerAndSize &saved_message);
void ForgetExchangeRepeat();
void LogClosedObject();

/* Менеджер серверов модуля. Для служб ssl он принимает две службы, для апплета одну; цикл обслуживания
   и приём сеанса общие. */
template<bool ForApplet>
class RunxServerManager final
    : public ams::sf::hipc::ServerManager<ForApplet ? AppletPortCount : SslPortCount,
                                                std::conditional_t<ForApplet, AppletServerOptions, ServerOptions>,
                                                ForApplet ? MaxSessionsPerAppletManager : MaxSessionsPerManager> {
  private:
    using BaseType = ams::sf::hipc::ServerManager<ForApplet ? AppletPortCount : SslPortCount,
                                                   std::conditional_t<ForApplet, AppletServerOptions, ServerOptions>,
                                                   ForApplet ? MaxSessionsPerAppletManager : MaxSessionsPerManager>;
    using Server = typename BaseType::Server;

    /* Имя службы для строки журнала при приёме подключения. */
    static constexpr const char *ServiceNameForPort(int port_index) {
        if constexpr (ForApplet) {
            AMS_UNUSED(port_index);
            return "appletAE";
        } else {
            return port_index == PortIndex_SslSystemMitm ? "ssl:s" : "ssl";
        }
    }

    virtual Result OnNeedsToAccept(int port_index, Server *server) override;
  public:
    void LoopProcessSafely();
};

using ServerManager       = RunxServerManager<false>;
using AppletServerManager = RunxServerManager<true>;

/* Цикл обслуживания, который не завершает процесс на ошибке обработки запроса. Штатный цикл библиотеки
   любую ошибку превращает в аварийное завершение модуля, а после него диспетчер служб запускает модуль
   заново, и все подключённые клиенты теряют сеансы. Здесь ошибка на сеансе закрывает только этот сеанс:
   его клиент получает «сеанс закрыт», остальные клиенты работают. Ошибки приёма подключения, как и раньше,
   завершают модуль: не принятый сеанс перехвата иначе остался бы ждать клиента бесконечно. */
template<bool ForApplet>
void RunxServerManager<ForApplet>::LoopProcessSafely() {
    while (auto *holder = this->WaitSignaled()) {
        const bool is_session = os::GetMultiWaitHolderUserData(holder) == SessionHolderTag;

        if (is_session) {
            /* Буфер потока очищается до приёма запроса: после обработки по нему видно, построен ли новый ответ.
               Без очистки закрытие сеанса клиентом оставляло бы в буфере прежний ответ. */
            std::memset(ams::sf::hipc::GetMessageBufferOnTls(), 0, ams::sf::hipc::TlsMessageBufferSize);
        }

        const Result result = this->Process(holder);

        if (R_FAILED(result)) {
            if (!is_session) {
                R_ABORT_UNLESS(result);
            }

            runx::LogLine("Сеанс закрыт: библиотека не обработала запрос, ошибка %u-%u",
                          static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            this->CloseSessionImpl(static_cast<ams::sf::hipc::ServerSession *>(holder));
            continue;
        }

        if (is_session) {
            LogUnansweredRequest();
            if constexpr (ForApplet) {
                auto *session = static_cast<ams::sf::hipc::ServerSession *>(holder);
                if (HasSentReply()) {
                    LogAppletExchange(this->GetSessionSavedMessageBuffer(session));
                } else {
                    ForgetExchangeRepeat();
                    LogClosedObject();
                }
            }
        }
    }
}

/* Библиотека закрывает сеанс без ответа, когда запрос не разобран: он не совпал с описанием команды или
   его не удалось передать настоящей службе. Сама библиотека причину никуда не передаёт, но запрос остаётся
   в буфере потока, и по нему видно, что прислал клиент. Пишутся только служебные поля: команда, объект
   домена, буферы, дескрипторы. Данные запроса не пишутся. */
void LogUnansweredRequest() {
    const ams::sf::cmif::PointerAndSize message(ams::sf::hipc::GetMessageBufferOnTls(), ams::sf::hipc::TlsMessageBufferSize);
    const auto *header = static_cast<const ::HipcHeader *>(message.GetPointer());

    /* После ответа в буфере лежит ответ с заголовком SFCO; после закрытия сеанса клиентом: пустой заголовок
       или команда закрытия. Не разобранный запрос остаётся на месте. */
    switch (header->type) {
        case ::CmifCommandType_Request:
        case ::CmifCommandType_RequestWithContext:
        case ::CmifCommandType_Control:
        case ::CmifCommandType_ControlWithContext:
            break;
        default:
            return;
    }

    const ::HipcParsedRequest request = ::hipcParseRequest(message.GetPointer());

    /* Данные расположены так же, как при разборе в библиотеке. */
    const uintptr_t end   = message.GetAddress() + message.GetSize();
    const uintptr_t words = reinterpret_cast<uintptr_t>(request.data.data_words);
    const size_t raw_size = request.meta.num_data_words * sizeof(u32);
    if (raw_size < 0x10 || words + raw_size > end) {
        return;
    }

    const uintptr_t raw = util::AlignUp(words, 0x10);
    const auto Read32 = [](uintptr_t address) -> u32 {
        u32 value;
        std::memcpy(std::addressof(value), reinterpret_cast<const void *>(address), sizeof(value));
        return value;
    };

    /* Заголовок запроса CMIF: на сеансе-домене перед ним стоит заголовок сообщения домена. */
    constexpr u32 CmifInHeaderMagic = util::FourCC<'S', 'F', 'C', 'I'>::Code;
    const bool is_domain = raw + 0x20 <= end && Read32(raw + 0x10) == CmifInHeaderMagic;
    const uintptr_t cmif = is_domain ? raw + 0x10 : raw;
    if (Read32(cmif) != CmifInHeaderMagic) {
        return;
    }

    /* Закрытие объекта домена библиотека подтверждает самим запросом: заголовка ответа нет, сеанс жив. */
    if (is_domain && (Read32(raw) & 0xFF) == ::CmifDomainRequestType_Close) {
        return;
    }

    char shape[0x180];
    char buffers[0x180];
    runx::sf::impl::DescribeRequestShape(shape, sizeof(shape), request);
    runx::sf::impl::DescribeRequestBuffers(buffers, sizeof(buffers), request);

    runx::LogLine("Сеанс закрыт без ответа: библиотека не разобрала запрос. Команда %u, объект домена %u. %s%s%s",
                  static_cast<unsigned>(Read32(cmif + 8)), is_domain ? static_cast<unsigned>(Read32(raw + 4)) : 0,
                  shape, buffers[0] != '\0' ? " Буферы запроса: " : "", buffers);
}

namespace {

    /* Вид ответа, лежащего в буфере потока. valid ложно, если ответа нет: буфер очищен или в нём запрос. */
    struct ReplyView {
        bool   valid;
        bool   is_domain;
        Result result;
        u32    object_count;
        u32    object_ids[8];
        s64    data_bytes;
        u32    copy_handles;
        u32    move_handles;
    };

    ReplyView ParseSentReply() {
        ReplyView view{};
        void *tls = ams::sf::hipc::GetMessageBufferOnTls();
        if (static_cast<const ::HipcHeader *>(tls)->type != ::CmifCommandType_Invalid) {
            return view;
        }

        const ::HipcResponse response = ::hipcParseResponse(tls);
        const u32 words               = response.num_data_words;

        /* Поля ответа читаются только внутри буфера потока. */
        const uintptr_t start = reinterpret_cast<uintptr_t>(::cmifGetAlignedDataStart(response.data_words, tls));
        const uintptr_t end   = reinterpret_cast<uintptr_t>(tls) + ams::sf::hipc::TlsMessageBufferSize;
        if (words < 4 || start > end || words > (end - start) / sizeof(u32)) {
            return view;
        }

        const auto *out_header    = reinterpret_cast<const ::CmifOutHeader *>(start);
        const auto *domain_header = reinterpret_cast<const ::CmifDomainOutHeader *>(start);
        view.is_domain = out_header->magic != CMIF_OUT_HEADER_MAGIC;
        if (view.is_domain) {
            out_header = reinterpret_cast<const ::CmifOutHeader *>(start + sizeof(::CmifDomainOutHeader));
            if (out_header->magic != CMIF_OUT_HEADER_MAGIC) {
                return view;
            }
        }

        view.result       = Result(out_header->result);
        view.object_count = view.is_domain ? domain_header->num_out_objects : response.num_move_handles;
        view.copy_handles = response.num_copy_handles;
        view.move_handles = response.num_move_handles;

        /* Номера объектов читаются только на сеансе-домене; без домена объекты уходят дескрипторами. */
        const u32 ids_count = view.is_domain ? std::min<u32>(view.object_count, 8) : 0;
        if (words < (view.is_domain ? 8u : 4u) + 4 * ids_count) {
            return view;
        }
        for (u32 i = 0; i < ids_count; i++) {
            std::memcpy(std::addressof(view.object_ids[i]), reinterpret_cast<const u32 *>(out_header + 1) + i, sizeof(u32));
        }

        view.data_bytes = static_cast<s64>(words) * 4
                        - static_cast<s64>(view.is_domain ? sizeof(::CmifDomainOutHeader) : 0)
                        - static_cast<s64>(sizeof(::CmifOutHeader)) - static_cast<s64>(ids_count) * 4;
        view.valid = true;
        return view;
    }

    /* Вид запроса из сохранённой копии сеанса: объект, команда, размер данных, объекты входа, дескрипторы.
       Содержимое данных не читается. */
    struct RequestView {
        bool valid;
        bool is_domain;
        u32  domain_type;
        u32  object_id;
        u32  command_id;
        u32  data_bytes;
        u32  in_object_count;
        u32  in_object_ids[8];
        u32  words;
        u32  copy_handles;
        u32  move_handles;
    };

    RequestView ParseSavedRequest(const ams::sf::cmif::PointerAndSize &saved) {
        RequestView view{};
        if (saved.GetPointer() == nullptr) {
            return view;
        }

        const uintptr_t base = saved.GetAddress();
        const uintptr_t end  = base + saved.GetSize();
        const ::HipcParsedRequest request = ::hipcParseRequest(saved.GetPointer());
        const uintptr_t words = reinterpret_cast<uintptr_t>(request.data.data_words);
        const size_t raw_size = request.meta.num_data_words * sizeof(u32);
        view.copy_handles = request.meta.num_copy_handles;
        view.move_handles = request.meta.num_move_handles;
        view.words        = request.meta.num_data_words;
        if (raw_size < 0x10 || words < base || words + raw_size > end) {
            return view;
        }

        const uintptr_t raw = util::AlignUp(words, 0x10);
        const auto Read32 = [](uintptr_t address) -> u32 {
            u32 value;
            std::memcpy(std::addressof(value), reinterpret_cast<const void *>(address), sizeof(value));
            return value;
        };

        /* Заголовок запроса CMIF: на сеансе-домене перед ним стоит заголовок сообщения домена. */
        constexpr u32 CmifInHeaderMagic = util::FourCC<'S', 'F', 'C', 'I'>::Code;
        view.is_domain = raw + 0x20 <= end && Read32(raw + 0x10) == CmifInHeaderMagic;
        if (view.is_domain) {
            /* Заголовок домена: тип (байт), число объектов входа (байт), размер сообщения (2 байта), объект (4 байта). */
            const u32 head = Read32(raw);
            view.domain_type    = head & 0xFF;
            view.in_object_count = (head >> 8) & 0xFF;
            const u32 data_size  = (head >> 16) & 0xFFFF;
            view.object_id = Read32(raw + 4);
            view.command_id = Read32(raw + 0x18);
            view.data_bytes = data_size >= sizeof(::CmifInHeader) ? data_size - sizeof(::CmifInHeader) : 0;

            /* Объекты входа перечислены сразу за сообщением команды. */
            const uintptr_t ids_address = raw + sizeof(::CmifDomainInHeader) + data_size;
            const u32 count = std::min<u32>(view.in_object_count, 8);
            if (ids_address + 4 * count <= end) {
                for (u32 i = 0; i < count; i++) {
                    view.in_object_ids[i] = Read32(ids_address + 4 * i);
                }
            }
        } else {
            view.command_id = Read32(raw + 8);
            view.data_bytes = raw_size >= 0x20 ? static_cast<u32>(raw_size - 0x20) : 0;
        }
        view.valid = true;
        return view;
    }

    /* Дописывает к строке номера объектов. */
    size_t AppendIds(char *text, size_t size, size_t used, const char *title, const u32 *ids, u32 count) {
        used += static_cast<size_t>(util::SNPrintf(text + used, size - used, "%s", title));
        used = std::min(used, size - 1);
        for (u32 i = 0; i < count && i < 8; i++) {
            used += static_cast<size_t>(util::SNPrintf(text + used, size - used, "%s%u", i == 0 ? " " : ", ", static_cast<unsigned>(ids[i])));
            used = std::min(used, size - 1);
        }
        return used;
    }

    /* Сжатие потока одинаковых строк: браузер опрашивает службу каждые 16 мс, и без сжатия журнал в 1 МБ
       заполняется меньше чем за минуту (проверка 0.2.14). */
    constinit char g_last_exchange[0x300];
    constinit u32 g_exchange_repeat;

}

bool HasSentReply() {
    if (!runx::IsCommandTraceEnabled()) {
        return false;
    }
    return ParseSentReply().valid;
}

/* Обмен с клиентом службы appletAE: запрос (объект, команда, размеры) и ответ (результат, объекты, размеры),
   в одной строке. Запрос читается из сохранённой копии сеанса: она действительна, пока сеанс жив и не принял
   следующий запрос. Вызывается только после отправки ответа, когда сеанс жив. Номера команд, ушедших без
   обработки, видны здесь, а не в трассировке обработчиков. */
void LogAppletExchange(const ams::sf::cmif::PointerAndSize &saved_message) {
    const ReplyView reply = ParseSentReply();
    if (!reply.valid) {
        return;
    }
    const RequestView request = ParseSavedRequest(saved_message);

    char line[0x300];
    size_t used = 0;
    if (request.valid) {
        if (request.is_domain) {
            used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, "Служба appletAE: объект %u, команда %u, данных %u байт, слов %u",
                                                        static_cast<unsigned>(request.object_id), static_cast<unsigned>(request.command_id),
                                                        static_cast<unsigned>(request.data_bytes), static_cast<unsigned>(request.words)));
        } else {
            used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, "Служба appletAE: без домена, команда %u, данных %u байт",
                                                        static_cast<unsigned>(request.command_id), static_cast<unsigned>(request.data_bytes)));
        }
        used = std::min(used, sizeof(line) - 1);
        if (request.in_object_count > 0) {
            used = AppendIds(line, sizeof(line), used, ", объекты входа", request.in_object_ids, request.in_object_count);
        }
        if (request.copy_handles > 0 || request.move_handles > 0) {
            used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, ", дескрипторы %u и %u",
                                                        static_cast<unsigned>(request.copy_handles), static_cast<unsigned>(request.move_handles)));
            used = std::min(used, sizeof(line) - 1);
        }
        used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, " -> "));
    } else {
        used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, "Служба appletAE: запрос не разобран -> "));
    }
    used = std::min(used, sizeof(line) - 1);

    used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, "ответ %u-%u, объектов %u",
                                                static_cast<unsigned>(reply.result.GetModule()), static_cast<unsigned>(reply.result.GetDescription()),
                                                static_cast<unsigned>(reply.object_count)));
    used = std::min(used, sizeof(line) - 1);
    if (reply.is_domain && reply.object_count > 0) {
        used = AppendIds(line, sizeof(line), used, ":", reply.object_ids, reply.object_count);
    }
    used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, ", данных %lld байт", static_cast<long long>(reply.data_bytes)));
    used = std::min(used, sizeof(line) - 1);
    if (reply.copy_handles > 0 || reply.move_handles > 0) {
        used += static_cast<size_t>(util::SNPrintf(line + used, sizeof(line) - used, ", дескрипторы %u и %u",
                                                    static_cast<unsigned>(reply.copy_handles), static_cast<unsigned>(reply.move_handles)));
        used = std::min(used, sizeof(line) - 1);
    }

    if (std::strcmp(line, g_last_exchange) == 0) {
        g_exchange_repeat++;
        return;
    }

    ForgetExchangeRepeat();
    runx::LogLine("%s", line);
    std::memcpy(g_last_exchange, line, std::min(used + 1, sizeof(g_last_exchange)));
}

/* Закрытие объекта домена клиентом: запрос остаётся в буфере потока, ответа на него библиотека не строит.
   По этим строкам видно, когда апплет освобождает объекты (номера объектов служба переиспользует). */
void LogClosedObject() {
    if (!runx::IsCommandTraceEnabled()) {
        return;
    }
    void *tls = ams::sf::hipc::GetMessageBufferOnTls();
    if (static_cast<const ::HipcHeader *>(tls)->type != ::CmifCommandType_Request) {
        return;
    }
    const RequestView view = ParseSavedRequest(ams::sf::cmif::PointerAndSize(tls, ams::sf::hipc::TlsMessageBufferSize));
    if (!view.valid || !view.is_domain || view.domain_type != ::CmifDomainRequestType_Close) {
        return;
    }
    runx::LogLine("Служба appletAE: закрыт объект %u", static_cast<unsigned>(view.object_id));
}

/* Закрывает серию одинаковых обменов: счётчик пишется в журнал, если серия была. */
void ForgetExchangeRepeat() {
    if (g_exchange_repeat > 0) {
        runx::LogLine("Служба appletAE: предыдущий обмен повторён ещё %u раз", static_cast<unsigned>(g_exchange_repeat));
    }
    g_exchange_repeat  = 0;
    g_last_exchange[0] = '\0';
}

ServerManager g_server_manager_for_user;
ServerManager g_server_manager_for_system;
AppletServerManager g_server_manager_for_applet;

template<bool ForApplet>
Result RunxServerManager<ForApplet>::OnNeedsToAccept(int port_index, Server *server) {
    const char *service_name = RunxServerManager::ServiceNameForPort(port_index);

    /* Строка пишется до обращения к sm: по ней видно, что подключение дошло до модуля. */
    runx::LogLine("Подключение к службе %s принимается", service_name);

    /* Подтверждаем mitm-сессию. При ошибке вызов завершает процесс, поэтому после него пишется только успех. */
    std::shared_ptr<::Service> forward_service;
    sm::MitmProcessInfo client_info{};
    server->AcknowledgeMitmSession(std::addressof(forward_service),
                                   std::addressof(client_info));
    runx::LogLine("Сеанс перехвата службы %s подтверждён", service_name);

    /* Размер буфера настоящей службы: буфер сеанса модуля обязан быть не меньше него, а память модуля входит
       в общий лимит системы. Строка нужна, чтобы выбрать наименьший допустимый размер. Опрос не меняет состояние
       службы: это то же обращение, которое клиентские библиотеки делают при подключении. */
    {
        u16 pointer_buffer_size = 0;
        const Result query_result(::cmifQueryPointerBufferSize(forward_service->session, std::addressof(pointer_buffer_size)));
        if (R_SUCCEEDED(query_result)) {
            runx::LogLine("Буфер настоящей службы %s: %u байт", service_name, static_cast<unsigned>(pointer_buffer_size));
        } else {
            runx::LogLine("Не удалось узнать размер буфера настоящей службы %s: ошибка %u-%u", service_name,
                          static_cast<unsigned>(query_result.GetModule()), static_cast<unsigned>(query_result.GetDescription()));
        }
    }

    if constexpr (ForApplet) {
        AMS_UNUSED(port_index);
        runx::LogLine("Процесс %016lx подключился к службе appletAE", static_cast<unsigned long>(client_info.program_id.value));
        const Result accept_result = this->AcceptMitmImpl(
            server,
            ams::sf::CreateSharedObjectEmplaced<ams::runx::applet::sf::IAppletProxiesService,
                                                ams::runx::applet::sf::impl::AppletProxiesServiceImpl>(
                decltype(forward_service)(forward_service), client_info),
            forward_service);
        if (R_SUCCEEDED(accept_result)) {
            runx::LogLine("Сеанс службы appletAE зарегистрирован: запросы процесса %016lx принимает модуль",
                          static_cast<unsigned long>(client_info.program_id.value));
        }
        R_RETURN(accept_result);
    } else {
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
}

/* Потоки обслуживания: основной поток и дополнительные. Основной поток обслуживает ssl:s (или ssl, если
   ssl:s в этой версии системы нет), четыре дополнительных чередуют ssl:s и ssl, ещё один обслуживает
   перехват апплета. */
constexpr size_t SslExtraThreads = 4;
constexpr size_t AppletThreadIndex = SslExtraThreads;
constexpr size_t NumExtraThreads = SslExtraThreads + 1;
constexpr size_t TotalThreads = NumExtraThreads + 1;
static_assert(TotalThreads >= 1, "TotalThreads");
constexpr size_t ThreadStackSize = 0x8000;
alignas(os::MemoryPageSize) u8
    g_extra_thread_stacks[NumExtraThreads][ThreadStackSize];

os::ThreadType g_extra_threads[NumExtraThreads];

/* Поток апплета запускается позже остальных, после регистрации перехвата appletAE. */
constinit bool g_applet_thread_started = false;

void LoopServerThreadForUser(void *) {
    /* Бесконечно обслуживаем службу для приложений. */
    g_server_manager_for_user.LoopProcessSafely();
}

void LoopServerThreadForSystem(void *) {
    /* Бесконечно обслуживаем системную службу. */
    g_server_manager_for_system.LoopProcessSafely();
}

void LoopServerThreadForApplet(void *) {
    /* Бесконечно обслуживаем перехват апплета. */
    g_server_manager_for_applet.LoopProcessSafely();
}

/* Создаёт дополнительные потоки обслуживания, не запуская их. Вызывается до регистрации перехвата:
   если поток создать не удалось, ошибка возвращается как Result, и модуль завершается, ничего не перехватывая. */
Result CreateServerThreads() {
    const bool has_system_manager = runx::HasSystemMitmService();
    const s32 priority =
        os::GetThreadCurrentPriority(os::GetCurrentThread());
    for (size_t i = 0; i < NumExtraThreads; i++) {
        /* Потоки с чётным номером обслуживают ssl:s, с нечётным ssl. Без ssl:s все потоки обслуживают ssl.
           Последний дополнительный поток обслуживает перехват апплета. */
        const bool serves_system = has_system_manager && i % 2 == 0;
        const auto entry = i == AppletThreadIndex ? LoopServerThreadForApplet
                          : serves_system           ? LoopServerThreadForSystem
                                                    : LoopServerThreadForUser;
        const Result result = os::CreateThread(
            g_extra_threads + i,
            entry,
            nullptr, g_extra_thread_stacks[i], ThreadStackSize,
            priority);
        if (R_FAILED(result)) {
            return result;
        }
    }

    R_SUCCEED();
}

/* Запускает потоки обслуживания ssl. Вызывается сразу после регистрации перехвата: регистрация
   рассчитана на то, что цикл ещё не работает, а после неё запросы должны обслуживаться без промедления. */
void StartServerThreads() {
    for (size_t i = 0; i < SslExtraThreads; i++) {
        os::StartThread(g_extra_threads + i);
    }
}

/* Запускает поток перехвата апплета. Вызывается сразу после регистрации этого перехвата. */
void StartAppletServerThread() {
    os::StartThread(g_extra_threads + AppletThreadIndex);
    g_applet_thread_started = true;
}

/* Останавливает обслуживание и ждёт потоки. Вызывается при выходе из Main после запуска потоков:
   дальше основной поток разбирает sm и кучу файловой системы, а потоки ими пользуются. Поток апплета
   ждёт только запущенным: поток, который создан и не запущен, никогда не завершается. */
void StopServerThreads() {
    g_server_manager_for_user.RequestStopProcessing();
    g_server_manager_for_system.RequestStopProcessing();
    g_server_manager_for_applet.RequestStopProcessing();

    for (size_t i = 0; i < SslExtraThreads; i++) {
        os::WaitThread(g_extra_threads + i);
    }

    if (g_applet_thread_started) {
        os::WaitThread(g_extra_threads + AppletThreadIndex);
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

/* Завершает работу без перехвата. Объявления перехвата снимаются ещё раз: при первом снятии, в самом начале запуска,
   служба могла быть ещё не зарегистрирована в sm. */
void FinishWithoutMitm() {
    runx::LogFutureMitmClearReport(runx::ClearFutureMitmDeclarations(runx::ExitClearBudget), false);
}

/* Читает файл аренды и списывает одну загрузку. Возвращает true, только если аренда выдана и списана.
   Без файла аренды модуль выключен. */
bool TryAcquireLease() {
    runx::lease::Decision decision{};
    const Result read_result = runx::ReadEnableFile(std::addressof(decision));
    if (R_FAILED(read_result)) {
        if (fs::ResultPathNotFound::Includes(read_result)) {
            runx::LogLine("Файл atmosphere/config/runx-module/enable.txt не найден: модуль выключен, перехват не регистрируется");
        } else {
            runx::LogLine("Не удалось прочитать atmosphere/config/runx-module/enable.txt: ошибка %u-%u. Модуль выключен",
                          static_cast<unsigned>(read_result.GetModule()), static_cast<unsigned>(read_result.GetDescription()));
        }
        return false;
    }

    switch (decision.verdict) {
        case runx::lease::Verdict::Enabled:
            break;
        case runx::lease::Verdict::Empty:
            runx::LogLine("Файл enable.txt пуст: модуль выключен, перехват не регистрируется");
            return false;
        case runx::lease::Verdict::NotANumber:
            runx::LogLine("В файле enable.txt нет десятичного числа от 0 до 255: модуль выключен, перехват не регистрируется");
            return false;
        case runx::lease::Verdict::TooLarge:
            runx::LogLine("В файле enable.txt число больше 255: модуль выключен, перехват не регистрируется");
            return false;
        case runx::lease::Verdict::Exhausted:
            runx::LogLine("В файле enable.txt число 0, аренда исчерпана: модуль выключен, перехват не регистрируется");
            return false;
    }

    /* Аренда списывается до регистрации перехвата, то есть до любой операции, которая может остановить загрузку. */
    const Result write_result = runx::WriteEnableFile(decision.boots - 1);
    if (R_FAILED(write_result)) {
        runx::LogLine("Не удалось списать аренду в enable.txt: ошибка %u-%u. Модуль выключен, перехват не регистрируется",
                      static_cast<unsigned>(write_result.GetModule()), static_cast<unsigned>(write_result.GetDescription()));
        return false;
    }

    /* Число загрузок, на которое выдана аренда, включая текущую. */
    runx::LogLine("Аренда: осталось загрузок: %u", decision.boots);
    return true;
}

}

/* Ждёт, пока настоящая служба ssl (и ssl:s, если она есть в этой версии системы) не зарегистрируется в sm.
   Boot2 запускает модуль раньше, чем успевает зарегистрироваться сама служба, а перехват ставится только на
   зарегистрированную службу. Пока модуль ждёт, клиенты работают с настоящей службой напрямую. */
bool WaitForMitmServices() {
    constexpr TimeSpan WaitBudget = TimeSpan::FromSeconds(30);
    constexpr TimeSpan PollPeriod = TimeSpan::FromMilliSeconds(200);

    TimeSpan waited = TimeSpan::FromSeconds(0);
    while (true) {
        bool has_ssl = false;
        bool has_ssl_system = true;
        const Result user_result = sm::HasService(std::addressof(has_ssl), runx::MitmSslServiceName);
        Result system_result = ResultSuccess();
        if (runx::HasSystemMitmService()) {
            system_result = sm::HasService(std::addressof(has_ssl_system), runx::MitmSslSystemServiceName);
        }

        if (has_ssl && has_ssl_system) {
            return true;
        }
        if (waited >= WaitBudget) {
            runx::LogLine("Служба ssl не зарегистрировалась в sm за 30 секунд (ошибки проверки: %u-%u, %u-%u). Модуль выключен, перехват не регистрируется",
                          static_cast<unsigned>(user_result.GetModule()), static_cast<unsigned>(user_result.GetDescription()),
                          static_cast<unsigned>(system_result.GetModule()), static_cast<unsigned>(system_result.GetDescription()));
            return false;
        }

        os::SleepThread(PollPeriod);
        waited += PollPeriod;
    }
}

/* Ждёт, пока настоящая служба appletAE не зарегистрируется в sm, но не дольше 30 секунд. Модуль запускается раньше,
   чем менеджер апплетов успевает объявить эту службу. Пока модуль ждёт, клиенты работают с настоящей службой напрямую. */
bool WaitForAppletService() {
    constexpr TimeSpan WaitBudget = TimeSpan::FromSeconds(30);
    constexpr TimeSpan PollPeriod = TimeSpan::FromMilliSeconds(200);

    TimeSpan waited = TimeSpan::FromSeconds(0);
    while (true) {
        bool registered = false;
        const Result result = sm::HasService(std::addressof(registered), runx::MitmAppletServiceName);
        if (R_SUCCEEDED(result) && registered) {
            return true;
        }
        if (waited >= WaitBudget) {
            runx::LogLine("Служба appletAE не зарегистрировалась в sm за 30 секунд (ошибка проверки: %u-%u). Перехват для веб-апплета не ставится",
                          static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return false;
        }

        os::SleepThread(PollPeriod);
        waited += PollPeriod;
    }
}

/* Флаги пропуска перехвата: с ними соответствующая служба не перехватывается, модуль работает с остальными. */
constexpr const char *SkipFlagPathFormat = "%s:/atmosphere/config/runx-module/%s";

bool HasConfigFlag(const char *file_name) {
    char path[0x80];
    util::SNPrintf(path, sizeof(path), SkipFlagPathFormat, ams::fs::impl::SdCardFileSystemMountName, file_name);

    fs::FileHandle handle;
    const Result result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_FAILED(result)) {
        return false;
    }

    fs::CloseFile(handle);
    return true;
}

/* Файл отсрочки: с ним перехват регистрируется не при загрузке, а через указанное число миллисекунд после
   запуска модуля. Пока идёт отсрочка, модуль ничего не перехватывает. */
constexpr const char *ActivateDelayPathFormat = "%s:/atmosphere/config/runx-module/activate-delay.txt";

/* Само число занимает немного места, остальное в файле могут занимать комментарии. */
constexpr size_t ActivateDelayFileLengthMax = 256;

/* Отсрочка проходит отрезками не длиннее секунды: для системы это одно ожидание. */
constexpr unsigned ActivateDelaySliceMs = 1000;

enum class DelayReading {
    Immediate, /* Файла нет или в нём 0: перехват регистрируется сразу. */
    Delayed,   /* Перехват регистрируется через delay_ms после запуска модуля. */
    Damaged,   /* Файл не читается или повреждён: модуль выключен, как при повреждённом файле аренды. */
};

DelayReading ReadActivateDelay(unsigned *out_delay_ms) {
    *out_delay_ms = 0;

    char path[0x80];
    util::SNPrintf(path, sizeof(path), ActivateDelayPathFormat, ams::fs::impl::SdCardFileSystemMountName);

    fs::FileHandle handle;
    const Result open_result = fs::OpenFile(std::addressof(handle), path, fs::OpenMode_Read);
    if (R_FAILED(open_result)) {
        if (fs::ResultPathNotFound::Includes(open_result)) {
            return DelayReading::Immediate;
        }

        runx::LogLine("Не удалось прочитать atmosphere/config/runx-module/activate-delay.txt: ошибка %u-%u. Модуль выключен, перехват не регистрируется",
                      static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
        return DelayReading::Damaged;
    }
    ON_SCOPE_EXIT { fs::CloseFile(handle); };

    /* Читается на байт больше допустимого, чтобы заметить лишние данные. */
    char data[ActivateDelayFileLengthMax + 1];
    size_t read_size = 0;
    const Result read_result = fs::ReadFile(std::addressof(read_size), handle, 0, data, sizeof(data));
    if (R_FAILED(read_result)) {
        runx::LogLine("Не удалось прочитать atmosphere/config/runx-module/activate-delay.txt: ошибка %u-%u. Модуль выключен, перехват не регистрируется",
                      static_cast<unsigned>(read_result.GetModule()), static_cast<unsigned>(read_result.GetDescription()));
        return DelayReading::Damaged;
    }

    /* Файл длиннее допустимого считается повреждённым: его содержимое не разбирается. */
    if (read_size > ActivateDelayFileLengthMax) {
        runx::LogLine("Файл atmosphere/config/runx-module/activate-delay.txt длиннее %u байт. Модуль выключен, перехват не регистрируется",
                      static_cast<unsigned>(ActivateDelayFileLengthMax));
        return DelayReading::Damaged;
    }

    const runx::activate_delay::Decision decision = runx::activate_delay::Decide(data, read_size);
    switch (decision.verdict) {
        case runx::activate_delay::Verdict::Immediate:
            return DelayReading::Immediate;
        case runx::activate_delay::Verdict::Delayed:
            *out_delay_ms = decision.delay_ms;
            return DelayReading::Delayed;
        case runx::activate_delay::Verdict::NotANumber:
            runx::LogLine("В файле activate-delay.txt нет десятичного числа от 0 до %u: модуль выключен, перехват не регистрируется",
                          static_cast<unsigned>(runx::activate_delay::DelayMsMax));
            return DelayReading::Damaged;
        case runx::activate_delay::Verdict::TooLarge:
            runx::LogLine("В файле activate-delay.txt число больше %u: модуль выключен, перехват не регистрируется",
                          static_cast<unsigned>(runx::activate_delay::DelayMsMax));
            return DelayReading::Damaged;
        AMS_UNREACHABLE_DEFAULT_CASE();
    }
}

void WaitActivateDelay(unsigned delay_ms) {
    for (unsigned waited = 0; waited < delay_ms; waited += ActivateDelaySliceMs) {
        const unsigned slice = std::min(ActivateDelaySliceMs, delay_ms - waited);
        os::SleepThread(TimeSpan::FromMilliSeconds(static_cast<s64>(slice)));
    }
}

void Main() {
    /* Задаём имя потока. */
    os::SetThreadNamePointer(os::GetCurrentThread(),
                             AMS_GET_SYSTEM_THREAD_NAME(runx_module, Main));
    AMS_ASSERT(os::GetThreadPriority(os::GetCurrentThread()) ==
               AMS_GET_SYSTEM_THREAD_PRIORITY(runx_module, Main));

    using namespace ssl::sf::impl;

    /* Предохранитель запускается первым, до аренды: без сторожа модуль не включается, и аренда не тратится. */
    const Result watchdog_result = runx::StartWatchdog();
    if (R_FAILED(watchdog_result)) {
        runx::LogLine("Не удалось запустить предохранитель: ошибка %u-%u. Модуль выключен, перехват не регистрируется",
                      static_cast<unsigned>(watchdog_result.GetModule()), static_cast<unsigned>(watchdog_result.GetDescription()));
        FinishWithoutMitm();
        return;
    }

    /* При выходе из Main сторож останавливается и дожидается: модуль завершается сам, и снимать за ним перехват не нужно. */
    ON_SCOPE_EXIT { runx::StopWatchdog(); };

    /* Аварийный выключатель проверяется первым: с ним модуль ничего не перехватывает. */
    if (IsDisabledByFlag()) {
        runx::LogLine("Найден файл disable.flag: модуль выключен, перехват не регистрируется");
        FinishWithoutMitm();
        return;
    }

    /* Выключатель главнее аренды. Без действующей аренды модуль тоже выключен. */
    if (!TryAcquireLease()) {
        FinishWithoutMitm();
        return;
    }

    runx::LogLine("Модуль RunX %d.%d.%d запущен: перехват ssl и ssl:s включён для процессов из списка", RUNX_MODULE_VERSION_MAJOR, RUNX_MODULE_VERSION_MINOR, RUNX_MODULE_VERSION_MICRO);

    /* Отсрочка читается до объявления перехвата: с отсрочкой клиенты обязаны работать с настоящей службой,
       пока перехвата нет. */
    unsigned delay_ms = 0;
    if (ReadActivateDelay(std::addressof(delay_ms)) == DelayReading::Damaged) {
        FinishWithoutMitm();
        return;
    }

    /* Перехват объявляется заранее, сразу после списания аренды: сейчас службы ssl ещё нет в sm, и ни один
       процесс не успел получить их прямой сеанс. Служба appletAE появляется в sm позже, чем процессы
       обращаются к ssl (на 14-21-й секундах загрузки), а регистрация перехвата идёт после ожидания appletAE.
       Без объявления эти процессы получают прямой сеанс настоящей службы и работают мимо модуля всю загрузку:
       так было в сборках 0.2.1 и 0.2.2 (ошибка 2123-0011 от процесса account без подмены сертификата).
       С отсрочкой активации объявления нет: клиенты не должны ждать окончания отсрочки. С флагом skip-ssl.flag
       перехват службы ssl не регистрируется, поэтому и не объявляется. */
    if (delay_ms == 0 && !HasConfigFlag("skip-ssl.flag")) {
        const Result declare_result = runx::DeclareFutureMitms();
        if (R_SUCCEEDED(declare_result)) {
            runx::LogLine("Перехват служб ssl и ssl:s объявлен заранее: их клиенты ждут, пока модуль зарегистрирует перехват");
        } else {
            runx::LogLine("Не удалось объявить перехват заранее: ошибка %u-%u. Клиенты, обратившиеся к службам раньше регистрации, работают с настоящими службами",
                          static_cast<unsigned>(declare_result.GetModule()), static_cast<unsigned>(declare_result.GetDescription()));
        }
    }

    /* Диагностика лимитов запускается сразу после аренды, раньше любого шага, который может повлиять на систему:
       в лог попадает расход ресурсов и до регистрации перехвата, и после неё. Неудача запуска меняет только
       состав лога. */
    {
        const Result diag_result = runx::limits_diag::Start();
        if (R_FAILED(diag_result)) {
            runx::LogLine("Диагностика лимитов не запущена: не удалось создать поток, ошибка %u-%u. На работу модуля это не влияет",
                          static_cast<unsigned>(diag_result.GetModule()), static_cast<unsigned>(diag_result.GetDescription()));
        }
    }
    ON_SCOPE_EXIT { runx::limits_diag::Stop(); };

    /* Отложенная активация: пока идёт отсрочка, модуль ничего не перехватывает. */
    if (delay_ms > 0) {
        runx::LogLine("Отложенная активация: перехват регистрируется через %u мс. До этого момента модуль ничего не перехватывает", delay_ms);

        /* Сторож останавливается на время ожидания: его срок отсчитывается от запуска модуля и вышел бы,
           пока перехвата ещё нет. После ожидания срок отсчитывается заново. */
        runx::StopWatchdog();
        WaitActivateDelay(delay_ms);

        runx::LogLine("Отложенная активация: время ожидания вышло, перехват регистрируется");
        runx::MarkModuleStart();
        const Result restart_result = runx::StartWatchdog();
        if (R_FAILED(restart_result)) {
            runx::LogLine("Не удалось повторно запустить предохранитель: ошибка %u-%u. Модуль выключен, перехват не регистрируется",
                          static_cast<unsigned>(restart_result.GetModule()), static_cast<unsigned>(restart_result.GetDescription()));
            FinishWithoutMitm();
            return;
        }
    }

    /* Список процессов и правила читаются до запуска обслуживания и до регистрации перехвата:
       запросы не обрабатываются по неполным правилам. */
    runx::g_process_filter.Load();

    /* Настоящая служба должна быть зарегистрирована в sm, иначе перехват не поставится. */
    if (!WaitForMitmServices()) {
        FinishWithoutMitm();
        return;
    }

    /* Потоки обслуживания создаются до регистрации перехвата: если их создать не удалось, модуль завершается,
       пока клиенты от него не зависят. */
    const Result threads_result = CreateServerThreads();
    if (R_FAILED(threads_result)) {
        runx::LogLine("Не удалось создать потоки обслуживания: ошибка %u-%u. Модуль завершается, перехват не регистрируется",
                      static_cast<unsigned>(threads_result.GetModule()), static_cast<unsigned>(threads_result.GetDescription()));
        FinishWithoutMitm();
        return;
    }

    runx::g_host_rules.Load();

    /* Код привязки читается здесь же, до цикла обслуживания: на пути запроса обращений к карте нет. */
    runx::link_code::Load();

    /* Фоновое перечитывание кода: домашняя программа RunX Link записывает код на карту во время работы
       консоли. Поток не лежит на пути запросов, обращений к карте на этом пути по-прежнему нет. */
    if (R_FAILED(runx::link_code::StartRefreshThread())) {
        runx::LogLine("Поток перечитывания кода привязки не создан: код действует только прочитанный при запуске");
    }

    /* Обслуживание запускается только после регистрации перехвата, как в network_mitm: регистрация
       присоединяет сервер к объекту ожидания напрямую и рассчитана на то, что цикл ещё не работает. */

    runx::device_cert::SetFallbackEnabled(HasConfigFlag("device-cert-fallback.flag"));
    if (runx::device_cert::IsFallbackEnabled()) {
        runx::LogLine("Флаг device-cert-fallback.flag: пустой сертификат устройства заменяется сгенерированным при сборке");
    }

    /* Регистрируем перехват ssl и ssl:s сразу после появления служб в sm, не дожидаясь службы appletAE.
       Системные процессы обращаются к службам на 14-21-й секундах загрузки. Ожидание appletAE перед
       регистрацией (сборки 0.2.1-0.2.2) оставляло их мимо перехвата, а вместе с ранним объявлением
       (сборка 0.2.3) задерживало и запуск менеджера апплетов: он ждёт службу ssl.
       При неудаче модуль записывает причину и завершается без аварийного отчёта: чаще всего перехват
       уже занят другим модулем. */
    Result user_result = ResultSuccess();
    Result system_result = ResultSuccess();
    {
        /* Регистрация идёт под общей с предохранителем блокировкой. */
        if (!runx::LockMitmRegistration()) {
            /* Предохранитель уже сработал и завершит процесс сам. */
            return;
        }
        ON_SCOPE_EXIT { runx::UnlockMitmRegistration(); };

        const bool skip_user_mitm = HasConfigFlag("skip-ssl.flag");
        if (skip_user_mitm) {
            runx::LogLine("Флаг skip-ssl.flag: перехват ssl не регистрируется");
        } else {
            user_result = g_server_manager_for_user.RegisterMitmServer<SslServiceImpl>(
                PortIndex_SslMitm, MitmSslServiceName);
        }
        if (R_SUCCEEDED(user_result) && runx::HasSystemMitmService()) {
            system_result = g_server_manager_for_system.RegisterMitmServer<SslServiceImpl>(
                PortIndex_SslSystemMitm, MitmSslSystemServiceName);
        }
    }

    if (R_FAILED(user_result)) {
        runx::LogLine("Не удалось зарегистрировать перехват ssl: ошибка %u-%u. Возможно, его уже перехватывает другой модуль. Модуль завершается",
                      static_cast<unsigned>(user_result.GetModule()), static_cast<unsigned>(user_result.GetDescription()));
        FinishWithoutMitm();
        return;
    }

    if (R_FAILED(system_result)) {
        /* Перехват ssl уже работает, поэтому модуль продолжает обслуживать его один. Заранее данное объявление
           ssl:s снимается: иначе клиенты этой службы ждали бы перехвата, которого не будет. */
        runx::LogLine("Не удалось зарегистрировать перехват ssl:s: ошибка %u-%u. Модуль работает только с ssl",
                      static_cast<unsigned>(system_result.GetModule()), static_cast<unsigned>(system_result.GetDescription()));

        const Result clear_result = sm::mitm::ClearFutureMitm(runx::MitmSslSystemServiceName);
        if (R_FAILED(clear_result) && !sm::ResultNotRegistered::Includes(clear_result)) {
            runx::LogLine("Не удалось снять предварительное объявление ssl:s: ошибка %u-%u",
                          static_cast<unsigned>(clear_result.GetModule()), static_cast<unsigned>(clear_result.GetDescription()));
        }
    }

    /* Обслуживание ssl запускается сразу после регистрации. Вопросы диспетчера служб до этого момента
       принимает отдельный поток библиотеки, он запускается при регистрации. */
    StartServerThreads();
    ON_SCOPE_EXIT { StopServerThreads(); };

    runx::LogLine("Перехват ssl зарегистрирован%s", runx::HasSystemMitmService() ? ", перехват ssl:s обрабатывается отдельно" : "");

    /* Перехват службы appletAE для веб-апплета включается только флагом web-applet.flag: без флага модуль
       не задаёт диспетчеру служб ни одного лишнего вопроса, домашнее меню и остальные апплеты работают
       как без модуля. Служба появляется в sm позже ssl, поэтому ждём её, но не дольше 30 секунд, и ставим
       перехват отдельным менеджером, поток которого запускается тут же. Регистрация идёт под общей
       блокировкой с предохранителем. Неудача не мешает перехвату ssl: данные запуска веб-апплета просто
       не разбираются. */
    if (HasConfigFlag("web-applet.flag")) {
        /* Сторож останавливается на время ожидания, как при отложенной активации: его срок отсчитывается
           от запуска модуля и вышел бы, пока основной поток не дошёл до цикла. После ожидания срок
           отсчитывается заново. Обслуживание ssl в это время уже работает. */
        runx::StopWatchdog();
        const bool has_applet_service = WaitForAppletService();

        runx::MarkModuleStart();
        const Result restart_result = runx::StartWatchdog();
        if (R_FAILED(restart_result)) {
            /* Обслуживание ssl работает, а путь до цикла короткий: модуль продолжает без сторожа. */
            runx::LogLine("Не удалось повторно запустить предохранитель: ошибка %u-%u. Модуль продолжает работу без сторожа",
                          static_cast<unsigned>(restart_result.GetModule()), static_cast<unsigned>(restart_result.GetDescription()));
        }

        if (has_applet_service) {
            if (runx::LockMitmRegistration()) {
                ON_SCOPE_EXIT { runx::UnlockMitmRegistration(); };

                const Result applet_result = g_server_manager_for_applet.RegisterMitmServer<ams::runx::applet::sf::impl::AppletProxiesServiceImpl>(
                    AppletPortIndex, MitmAppletServiceName);
                if (R_FAILED(applet_result)) {
                    runx::LogLine("Не удалось зарегистрировать перехват appletAE: ошибка %u-%u. Данные запуска веб-апплета не разбираются",
                                  static_cast<unsigned>(applet_result.GetModule()), static_cast<unsigned>(applet_result.GetDescription()));
                } else {
                    StartAppletServerThread();
                    runx::LogLine("Флаг web-applet.flag: служба appletAE перехватывается для веб-апплета, при первом чтении данных запуска имя сервера в адресе страницы заменяется по правилу из hosts.txt");
                }
            }
        }
    }

    /* Сообщаем сторожу, что основной поток входит в цикл обслуживания. */
    runx::NotifyServiceLoopEntered();

    /* Бесконечно обслуживаем запросы. */
    runx::LogLine("Модуль готов принимать запросы");
    if (runx::HasSystemMitmService())
        LoopServerThreadForSystem(nullptr);
    else
        LoopServerThreadForUser(nullptr);
}

} // namespace ams
