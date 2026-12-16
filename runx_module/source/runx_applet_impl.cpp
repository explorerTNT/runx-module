/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#include "runx_applet_impl.hpp"
#include "shim/applet_shim.h"
#include "runx_process_filter.hpp"
#include <stratosphere.hpp>

/* Трассировка команд включается файлом log-commands.flag. Пока она выключена, макрос сводится к одной проверке флага. */
#define RUNX_TRACE(OBJECT, COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, OBJECT, COMMAND)

namespace ams::runx::applet::sf::impl {

bool AppletProxiesServiceImpl::IsWebApplet(ncm::ProgramId program_id) {
    /* Браузер привязки аккаунта и процесс, который загружает для него страницы. */
    return program_id.value == 0x0100000000001013ul || program_id.value == 0x0100000000001042ul;
}

const char *LayoutName(runx::web_arg::Layout layout) {
    switch (layout) {
        case runx::web_arg::Layout::Ok:                 return "записи уложились в блок";
        case runx::web_arg::Layout::TooSmallForHeader:  return "блок короче заголовка аргументов";
        case runx::web_arg::Layout::EntryHeaderOutside: return "заголовок записи выходит за границы блока";
        case runx::web_arg::Layout::EntryDataOutside:   return "данные записи выходят за границы блока";
        case runx::web_arg::Layout::TooManyEntries:     return "записей больше, чем разобрано";
        AMS_UNREACHABLE_DEFAULT_CASE();
    }
}

void LogStorage(u64 program_id, StorageOrigin origin, const u8 *data, size_t size) {
    const auto pid = static_cast<unsigned long>(program_id);
    const auto bytes = static_cast<unsigned>(size);

    /* Первый блок у библиотечного апплета: общие аргументы, 0x20 байт. */
    constexpr size_t CommonArgumentsSize = 0x20;
    if (size == CommonArgumentsSize) {
        ams::runx::LogLine("Процесс %016lx, %s блок: общие аргументы апплета, версия %u, размер %u, версия API %u",
                           pid, StorageOriginName(origin),
                           static_cast<unsigned>(runx::web_arg::Read32(data)),
                           static_cast<unsigned>(runx::web_arg::Read32(data + 4)),
                           static_cast<unsigned>(runx::web_arg::Read32(data + 8)));
        return;
    }

    const runx::web_arg::Block block = runx::web_arg::Parse(data, size);
    ams::runx::LogLine("Процесс %016lx, %s блок: %u байт, аргументы запуска: записей объявлено %u, вид апплета %u, разбор: %s",
                       pid, StorageOriginName(origin), bytes,
                       static_cast<unsigned>(block.declared_count), static_cast<unsigned>(block.kind),
                       LayoutName(block.layout));

    for (size_t index = 0; index < block.entry_count; index++) {
        const runx::web_arg::Entry &entry = block.entries[index];
        char text[runx::web_arg::AddressTextMax];
        switch (runx::web_arg::Describe(data + entry.offset, entry.size, text, sizeof(text))) {
            case runx::web_arg::Text::Address:
                ams::runx::LogLine("Процесс %016lx, запись %u: тип 0x%x, размер %u, адрес без параметров запроса: %s",
                                   pid, static_cast<unsigned>(index + 1), static_cast<unsigned>(entry.type),
                                   static_cast<unsigned>(entry.size), text);
                break;
            case runx::web_arg::Text::NotAddress:
                ams::runx::LogLine("Процесс %016lx, запись %u: тип 0x%x, размер %u, текст без схемы адреса (не записывается)",
                                   pid, static_cast<unsigned>(index + 1), static_cast<unsigned>(entry.type),
                                   static_cast<unsigned>(entry.size));
                break;
            case runx::web_arg::Text::NotPrintable:
                ams::runx::LogLine("Процесс %016lx, запись %u: тип 0x%x, размер %u, бинарные данные (не записываются)",
                                   pid, static_cast<unsigned>(index + 1), static_cast<unsigned>(entry.type),
                                   static_cast<unsigned>(entry.size));
                break;
            case runx::web_arg::Text::Empty:
                ams::runx::LogLine("Процесс %016lx, запись %u: тип 0x%x, размер %u, пусто",
                                   pid, static_cast<unsigned>(index + 1), static_cast<unsigned>(entry.type),
                                   static_cast<unsigned>(entry.size));
                break;
        }
    }
}

namespace {

    /* Результат своего запроса к настоящей службе. Ошибка пишется в журнал и превращается в передачу запроса
       клиента службе без обработки: у этих команд нет дескрипторов, библиотека передаёт сохранённую копию
       запроса, и браузер получает данные настоящей службы. Так ошибка в чтении блока не закрывает сеанс
       и не роняет апплет (в сборке 0.2.7 отказ на чтении уронил браузер). */
    constexpr Result ShimResult(u64 program_id, const char *command, Result result) {
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx, доступ к блоку: настоящий запрос команды %s не удался, ошибка %u-%u. Запрос клиента передаётся службе без обработки",
                               static_cast<unsigned long>(program_id), command,
                               static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return sm::mitm::ResultShouldForwardToSession();
        }
        return ResultSuccess();
    }

}

Result StorageAccessorImpl::GetSize(ams::sf::Out<s64> out) {
    RUNX_TRACE("доступ к блоку", "GetSize");

    s64 size = 0;
    R_TRY(ShimResult(m_client_info.program_id.value, "GetSize", runxStorageGetSize_sfMitm(std::addressof(m_object), std::addressof(size))));
    out.SetValue(size);
    R_SUCCEED();
}

Result StorageAccessorImpl::Write(s64 offset, const ams::sf::InAutoSelectBuffer &buffer) {
    RUNX_TRACE("доступ к блоку", "Write");

    /* После записи копия устарела: следующие чтения идут настоящей службе. */
    m_snapshot.reset();
    m_snapshot_size = 0;

    R_TRY(ShimResult(m_client_info.program_id.value, "Write", runxStorageWrite_sfMitm(std::addressof(m_object), offset, buffer.GetPointer(), buffer.GetSize())));
    R_SUCCEED();
}

Result StorageAccessorImpl::Read(s64 offset, const ams::sf::OutAutoSelectBuffer &buffer) {
    RUNX_TRACE("доступ к блоку", "Read");

    /* Запрос с буфером вида «указатель» модулю не подать: буфер сеанса нулевой. Пустой буфер нечем
       заполнять. В обоих случаях запрос передаётся настоящей службе без обработки. */
    if (buffer.GetPointer() == nullptr || buffer.GetSize() == 0) {
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    /* Чтение из копии. Выход за её границы передаётся настоящей службе: она вернёт свой отказ. */
    if (m_snapshot) {
        const bool inside = offset >= 0 && static_cast<u64>(offset) <= m_snapshot_size
                            && buffer.GetSize() <= m_snapshot_size - static_cast<u64>(offset);
        if (inside) {
            std::memcpy(buffer.GetPointer(), m_snapshot.get() + offset, buffer.GetSize());
            R_SUCCEED();
        }

        m_snapshot.reset();
        m_snapshot_size = 0;
    }

    /* Первое чтение: небольшой блок копируется целиком и один раз разбирается для журнала.
       Копия не понадобилась (памяти нет или блок крупнее лимита): чтение идёт настоящей службе. */
    s64 total = 0;
    R_TRY(ShimResult(m_client_info.program_id.value, "GetSize", runxStorageGetSize_sfMitm(std::addressof(m_object), std::addressof(total))));
    if (total >= 0 && static_cast<u64>(total) <= SnapshotSizeMax && static_cast<u64>(total) > 0) {
        std::unique_ptr<u8[]> snapshot = std::make_unique<u8[]>(static_cast<size_t>(total));
        if (snapshot) {
            R_TRY(ShimResult(m_client_info.program_id.value, "Read", runxStorageRead_sfMitm(std::addressof(m_object), 0, snapshot.get(), static_cast<size_t>(total))));
            LogStorage(m_client_info.program_id.value, m_origin, snapshot.get(), static_cast<size_t>(total));
            m_snapshot_size = static_cast<size_t>(total);
            m_snapshot = std::move(snapshot);

            const bool inside = offset >= 0 && static_cast<u64>(offset) <= m_snapshot_size
                                && buffer.GetSize() <= m_snapshot_size - static_cast<u64>(offset);
            if (inside) {
                std::memcpy(buffer.GetPointer(), m_snapshot.get() + offset, buffer.GetSize());
                R_SUCCEED();
            }
        }
    }

    R_TRY(ShimResult(m_client_info.program_id.value, "Read", runxStorageRead_sfMitm(std::addressof(m_object), offset, buffer.GetPointer(), buffer.GetSize())));
    R_SUCCEED();
}

Result StorageImpl::Open(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out) {
    RUNX_TRACE("блок данных", "Open");

    /* Команда без отказа «нет данных»: любой отказ настоящей службы здесь неожидан и пишется в журнал. */
    R_RETURN((ForwardAndWrapObject<IStorageAccessor, StorageAccessorImpl>(out, m_client_info.program_id.value, "блок данных", "Open",
                                                                          m_session, std::addressof(m_object), m_client_info, m_origin)));
}

Result LibraryAppletSelfAccessorImpl::PopInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::InData, "PopInData"));
}

Result LibraryAppletSelfAccessorImpl::PopInteractiveInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::Interactive, "PopInteractiveInData"));
}

Result LibraryAppletSelfAccessorImpl::PopExtraStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::Extra, "PopExtraStorage"));
}

Result LibraryAppletSelfAccessorImpl::PopStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out, StorageOrigin origin, const char *command) {
    RUNX_TRACE("доступ апплета", command);

    /* Пока данных нет, апплет получает отказ и ждёт события. Такой отказ закономерен и в журнал не пишется:
       в подробном режиме он виден по отсутствию строки о полученном блоке. */
    const auto pid = static_cast<unsigned long>(m_client_info.program_id.value);
    R_TRY(ForwardCurrentRequest(pid, "доступ апплета", command, std::addressof(m_object), ams::runx::g_process_filter.ShouldLogAllQueries()));

    ::Service out_tmp;
    R_TRY(ReadForwardedObjectResponse(std::addressof(out_tmp), std::addressof(m_object)));

    ams::runx::LogLine("Процесс %016lx: получен %s блок данных апплета, содержимое будет разобрано при первом чтении",
                       pid, StorageOriginName(origin));

    if (!EmplaceWrappedObject<IStorage, StorageImpl>(out, std::addressof(out_tmp), m_session, m_client_info, origin)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

Result LibraryAppletProxyImpl::OpenLibraryAppletSelfAccessor(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out) {
    RUNX_TRACE("прокси апплета", "OpenLibraryAppletSelfAccessor");

    R_RETURN((ForwardAndWrapObject<ILibraryAppletSelfAccessor, LibraryAppletSelfAccessorImpl>(out, m_client_info.program_id.value, "прокси апплета", "OpenLibraryAppletSelfAccessor",
                                                                                              m_session, std::addressof(m_object), m_client_info)));
}

Result ReadForwardedObjectResponse(::Service *out_object, ::Service *parent) {
    /* Сеанс доменный, если у объекта есть номер: и у корневого объекта, и у объектов-подслужб.
       Функция serviceIsDomain признаёт доменом только корневой объект. */
    const bool is_domain = parent->object_id != 0;

    /* Расположение ответа то же, что в cmifParseResponse библиотеки libnx: для сеанса-домена перед заголовком
       ответа стоит заголовок домена. Читается только внутри буфера потока. */
    const ::HipcResponse header      = ::hipcParseResponse(::armGetTls());
    const auto *data_start           = static_cast<const u8 *>(::cmifGetAlignedDataStart(header.data_words, ::armGetTls()));
    const auto *domain_header        = reinterpret_cast<const ::CmifDomainOutHeader *>(data_start);
    const auto *out_header           = reinterpret_cast<const ::CmifOutHeader *>(is_domain ? data_start + sizeof(::CmifDomainOutHeader) : data_start);

    if (out_header->magic != CMIF_OUT_HEADER_MAGIC) {
        ams::runx::LogLine("Ответ настоящей службы appletAE не разобран: нет заголовка ответа");
        R_RETURN(ams::sf::cmif::ResultInvalidInHeader());
    }

    /* Отказ службы клиенту как есть: например, код «занята» клиент повторяет сам. */
    if (R_FAILED(out_header->result)) {
        R_RETURN(out_header->result);
    }

    /* Служба согласна: в ответе обязан быть ровно один объект, иначе номер объекта читался бы из чужих данных. */
    if (is_domain) {
        if (domain_header->num_out_objects != 1) {
            ams::runx::LogLine("Ответ настоящей службы appletAE содержит %u объектов вместо одного и не разбирается",
                               static_cast<unsigned>(domain_header->num_out_objects));
            R_RETURN(ams::sf::cmif::ResultInvalidInHeader());
        }

        /* У этих команд нет выходных данных: номера объектов идут сразу за заголовком ответа. */
        ::serviceCreateDomainSubservice(out_object, parent, *reinterpret_cast<const u32 *>(out_header + 1));
    } else {
        if (header.num_move_handles != 1) {
            ams::runx::LogLine("Ответ настоящей службы appletAE содержит %u дескрипторов вместо одного и не разбирается",
                               static_cast<unsigned>(header.num_move_handles));
            R_RETURN(ams::sf::cmif::ResultInvalidInHeader());
        }

        ::serviceCreateNonDomainSubservice(out_object, parent, header.move_handles[0]);
    }

    R_UNLESS(::serviceIsActive(out_object), ams::sf::cmif::ResultInvalidInHeader());

    /* Дескрипторы копии в ответе остаются модулю, использовать их некому. */
    for (u32 i = 0; i < header.num_copy_handles; i++) {
        ::svcCloseHandle(header.copy_handles[i]);
    }

    R_SUCCEED();
}

Result ForwardCurrentRequest(u64 program_id, const char *object_name, const char *command, ::Service *session, bool log_failure) {
    const ams::sf::cmif::ServiceDispatchContext *ctx = ams::runx::sf::impl::GetDispatchContext();
    R_UNLESS(ctx != nullptr, ams::sf::cmif::ResultInvalidInHeader());

    /* То же преобразование, которое библиотека применяет к запросу перед передачей без обработки. */
    auto * const message_buffer = reinterpret_cast<u8 *>(ams::sf::hipc::GetMessageBufferOnTls());

    if (ctx->request.meta.send_pid) {
        /* Идентификатор процесса в запросе помечается: ядро подменяет его на идентификатор процесса модуля,
           а по отметке служба получает идентификатор клиента. */
        constexpr u64 MitmProcessIdTag = 0xFFFE000000000000ul;
        constexpr u64 OldProcessIdMask = 0x0000FFFFFFFFFFFFul;
        u64 *process_id = reinterpret_cast<u64 *>(message_buffer + sizeof(::HipcHeader) + sizeof(::HipcSpecialHeader));
        *process_id = (MitmProcessIdTag) | (*process_id & OldProcessIdMask);
    }

    if (ctx->request.meta.num_recv_statics) {
        /* Список приёма запроса переставляется на буфер сеанса модуля: он нулевой. */
        reinterpret_cast<::HipcHeader *>(message_buffer)->recv_static_mode = 2;
        const uintptr_t old_recv_list_entry = reinterpret_cast<uintptr_t>(ctx->request.data.recv_list);
        const size_t old_recv_list_offset = old_recv_list_entry - util::AlignDown(old_recv_list_entry, ams::sf::hipc::TlsMessageBufferSize);
        *reinterpret_cast<::HipcRecvListEntry *>(message_buffer + old_recv_list_offset) = ::hipcMakeRecvStatic(const_cast<void *>(ctx->pointer_buffer.GetPointer()), ctx->pointer_buffer.GetSize());
    }

    const Result result = svc::SendSyncRequest(session->session);
    if (R_FAILED(result) && log_failure) {
        ams::runx::LogLine("Процесс %016lx, %s: настоящая служба не приняла команду %s, ошибка %u-%u. Ответ уходит клиенту",
                           static_cast<unsigned long>(program_id), object_name, command,
                           static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
    }
    R_RETURN(result);
}

Result AppletProxiesServiceImpl::OpenLibraryAppletProxy(const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out) {
    AMS_UNUSED(client_pid, process_handle, attribute);
    RUNX_TRACE("служба appletAE", "OpenLibraryAppletProxy");

    /* Запрос клиента уходит настоящей службе без изменений, до любых исходящих запросов с этого потока:
       буфер потока хранит его ровно до первого такого запроса. Запрос, собранный заново, служба не принимает:
       в сборке 0.2.6 она ответила «занята» (128-201) и закрыла сеанс. Отказ службы возвращается клиенту как есть:
       код «занята» клиент повторяет сам, как и без модуля. */
    const auto pid = static_cast<unsigned long>(m_client_info.program_id.value);
    R_TRY(ForwardCurrentRequest(pid, "служба appletAE", "OpenLibraryAppletProxy", m_forward_service.get(), true));

    ::Service proxy;
    R_TRY(ReadForwardedObjectResponse(std::addressof(proxy), m_forward_service.get()));

    ams::runx::LogLine("Процесс %016lx: открыт прокси библиотечного апплета, номер объекта у настоящей службы %u, данные запуска разбираются для журнала",
                       pid, static_cast<unsigned>(::serviceGetObjectId(std::addressof(proxy))));

    /* Здесь запрос нельзя передать настоящей службе без обработки: она уже получила его. Возвращается отказ. */
    if (!EmplaceWrappedObject<ILibraryAppletProxy, LibraryAppletProxyImpl>(out, std::addressof(proxy), m_forward_service, m_client_info)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

} // namespace ams::runx::applet::sf::impl
