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

/* Размер структуры атрибута апплета по открытому описанию. */
constexpr size_t AppletAttributeSize = 0x80;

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

Result StorageAccessorImpl::GetSize(ams::sf::Out<s64> out) {
    RUNX_TRACE("доступ к блоку", "GetSize");
    R_RETURN(runxStorageGetSize_sfMitm(std::addressof(m_object), out.GetPointer()));
}

Result StorageAccessorImpl::Write(s64 offset, const ams::sf::InAutoSelectBuffer &buffer) {
    RUNX_TRACE("доступ к блоку", "Write");

    /* После записи копия устарела: следующие чтения идут настоящей службе. */
    m_snapshot.reset();
    m_snapshot_size = 0;

    R_RETURN(runxStorageWrite_sfMitm(std::addressof(m_object), offset, buffer.GetPointer(), buffer.GetSize()));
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
    R_TRY(runxStorageGetSize_sfMitm(std::addressof(m_object), std::addressof(total)));
    if (total >= 0 && static_cast<u64>(total) <= SnapshotSizeMax && static_cast<u64>(total) > 0) {
        std::unique_ptr<u8[]> snapshot = std::make_unique<u8[]>(static_cast<size_t>(total));
        if (snapshot) {
            R_TRY(runxStorageRead_sfMitm(std::addressof(m_object), 0, snapshot.get(), static_cast<size_t>(total)));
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

    R_RETURN(runxStorageRead_sfMitm(std::addressof(m_object), offset, buffer.GetPointer(), buffer.GetSize()));
}

Result StorageImpl::Open(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out) {
    RUNX_TRACE("блок данных", "Open");

    Service out_tmp;
    const Result open_result = runxStorageOpen_sfMitm(std::addressof(m_object), std::addressof(out_tmp));
    if (R_FAILED(open_result)) {
        ams::runx::LogLine("Процесс %016lx: настоящая служба не открыла доступ к %s блоку данных, ошибка %u-%u",
                           static_cast<unsigned long>(m_client_info.program_id.value), StorageOriginName(m_origin),
                           static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
    }
    R_TRY(open_result);

    if (!EmplaceWrappedObject<IStorageAccessor, StorageAccessorImpl>(out, std::addressof(out_tmp), m_session, m_client_info, m_origin)) {
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    R_SUCCEED();
}

Result LibraryAppletSelfAccessorImpl::PopInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::InData, "PopInData", runxAppletPopInData_sfMitm));
}

Result LibraryAppletSelfAccessorImpl::PopInteractiveInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::Interactive, "PopInteractiveInData", runxAppletPopInteractiveInData_sfMitm));
}

Result LibraryAppletSelfAccessorImpl::PopExtraStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    R_RETURN(this->PopStorage(out, StorageOrigin::Extra, "PopExtraStorage", runxAppletPopExtraStorage_sfMitm));
}

Result LibraryAppletSelfAccessorImpl::PopStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out, StorageOrigin origin, const char *command, ::Result (*pop)(::Service *, ::Service *)) {
    RUNX_TRACE("доступ апплета", command);

    Service out_tmp;
    const Result pop_result = pop(std::addressof(m_object), std::addressof(out_tmp));
    if (R_FAILED(pop_result)) {
        /* Пока данных нет, апплет получает отказ и ждёт события: в обычном режиме такие отказы в журнал не пишутся. */
        if (ams::runx::g_process_filter.ShouldLogAllQueries()) {
            ams::runx::LogLine("Процесс %016lx: настоящая служба не отдала %s блок данных (%s), ошибка %u-%u",
                               static_cast<unsigned long>(m_client_info.program_id.value), StorageOriginName(origin), command,
                               static_cast<unsigned>(pop_result.GetModule()), static_cast<unsigned>(pop_result.GetDescription()));
        }
    }
    R_TRY(pop_result);

    ams::runx::LogLine("Процесс %016lx: получен %s блок данных апплета, содержимое будет разобрано при первом чтении",
                       static_cast<unsigned long>(m_client_info.program_id.value), StorageOriginName(origin));

    if (!EmplaceWrappedObject<IStorage, StorageImpl>(out, std::addressof(out_tmp), m_session, m_client_info, origin)) {
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    R_SUCCEED();
}

Result LibraryAppletProxyImpl::OpenLibraryAppletSelfAccessor(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out) {
    RUNX_TRACE("прокси апплета", "OpenLibraryAppletSelfAccessor");

    Service out_tmp;
    const Result open_result = runxAppletOpenLibraryAppletSelfAccessor_sfMitm(std::addressof(m_object), std::addressof(out_tmp));
    if (R_FAILED(open_result)) {
        ams::runx::LogLine("Процесс %016lx: настоящая служба не открыла собственный доступ апплета, ошибка %u-%u",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
    }
    R_TRY(open_result);

    if (!EmplaceWrappedObject<ILibraryAppletSelfAccessor, LibraryAppletSelfAccessorImpl>(out, std::addressof(out_tmp), m_session, m_client_info)) {
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    R_SUCCEED();
}

Result AppletProxiesServiceImpl::OpenLibraryAppletProxy(const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out) {
    RUNX_TRACE("служба appletAE", "OpenLibraryAppletProxy");

    /* Атрибут апплета уходит настоящей службе, только если клиент его прислал. Если настоящая служба
       отказала, запрос повторяется другим видом: в открытых данных расходится, обязателен ли атрибут.
       Отказ ничего не создаёт у настоящей службы, поэтому повтор ничего не портит. */
    const auto pid                  = static_cast<unsigned long>(m_client_info.program_id.value);
    const u64 client_process_id     = static_cast<u64>(client_pid.GetValue());
    const Handle process            = process_handle.GetOsHandle();
    const bool has_attribute        = attribute.GetPointer() != nullptr && attribute.GetSize() != 0;

    ::Service proxy;
    Result open_result;
    if (has_attribute) {
        open_result = runxAppletOpenLibraryAppletProxy_sfMitm(m_forward_service.get(), client_process_id, process,
                                                              attribute.GetPointer(), attribute.GetSize(), std::addressof(proxy));
        if (R_FAILED(open_result)) {
            ams::runx::LogLine("Процесс %016lx: настоящая служба не открыла прокси апплета с атрибутом апплета, ошибка %u-%u. Повтор без атрибута",
                               pid, static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
            open_result = runxAppletOpenLibraryAppletProxyWithoutAttribute_sfMitm(m_forward_service.get(), client_process_id, process, std::addressof(proxy));
        }
    } else {
        open_result = runxAppletOpenLibraryAppletProxyWithoutAttribute_sfMitm(m_forward_service.get(), client_process_id, process, std::addressof(proxy));
        if (R_FAILED(open_result)) {
            ams::runx::LogLine("Процесс %016lx: настоящая служба не открыла прокси апплета без атрибута апплета, ошибка %u-%u. Повтор с нулевым атрибутом",
                               pid, static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));

            /* Атрибут апплета по открытому описанию: структура 128 байт. Нулевой атрибут соответствует
               старой команде 200, которая подаёт нули. */
            u8 zero_attribute[AppletAttributeSize] = {};
            open_result = runxAppletOpenLibraryAppletProxy_sfMitm(m_forward_service.get(), client_process_id, process,
                                                                  zero_attribute, sizeof(zero_attribute), std::addressof(proxy));
        }
    }

    if (R_FAILED(open_result)) {
        ams::runx::LogLine("Процесс %016lx: настоящая служба не открыла прокси апплета ни с атрибутом, ни без него, ошибка %u-%u",
                           pid, static_cast<unsigned>(open_result.GetModule()), static_cast<unsigned>(open_result.GetDescription()));
        R_RETURN(open_result);
    }

    ams::runx::LogLine("Процесс %016lx: открыт прокси библиотечного апплета (запрос %s атрибута апплета), данные запуска разбираются для журнала",
                       pid, has_attribute ? "с буфером" : "без буфера");

    /* Здесь запрос нельзя передать настоящей службе без обработки: библиотека уже закрыла полученный
       дескриптор процесса, а в сохранённом запросе он остался. Возвращается отказ, клиент получает его
       как обычный ответ на команду. */
    if (!EmplaceWrappedObject<ILibraryAppletProxy, LibraryAppletProxyImpl>(out, std::addressof(proxy), m_forward_service, m_client_info)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

} // namespace ams::runx::applet::sf::impl
