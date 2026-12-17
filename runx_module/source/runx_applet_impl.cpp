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
#include "runx_host_rules.hpp"
#include <stratosphere.hpp>

/* Трассировка команд включается файлом log-commands.flag. Пока она выключена, макрос сводится к одной проверке флага. */
#define RUNX_TRACE(OBJECT, COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, OBJECT, COMMAND)

namespace ams::runx::applet::sf::impl {

bool AppletProxiesServiceImpl::IsWebApplet(ncm::ProgramId program_id) {
    /* Только веб-апплет (systemWeb): он показывает страницу входа. Апплет страницы пользователя
       (0100000000001013, myPage) странице входа не служит, и с 0.2.11 его сеанс не перехватывается:
       при открытии профиля он дважды падал с фатальной ошибкой через несколько секунд после старта,
       и перехват его сеанса не нужен. */
    return program_id.value == 0x0100000000001042ul;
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

namespace {

    /* Схема адреса в тексте, если она есть: знаки до «://». Сам текст в журнал не пишется. */
    bool CopyScheme(const uint8_t *data, size_t length, char *out, size_t out_size) {
        if (out_size < 2) {
            return false;
        }
        out[0] = '\0';
        for (size_t i = 1; i + 2 < length && i < out_size - 1; i++) {
            if (data[i] != ':' || data[i + 1] != '/' || data[i + 2] != '/') {
                continue;
            }
            for (size_t j = 0; j < i; j++) {
                const char symbol = static_cast<char>(data[j]);
                const bool letter = (symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z') || (symbol >= '0' && symbol <= '9');
                if (!letter && symbol != '+' && symbol != '-' && symbol != '.') {
                    return false;
                }
                out[j] = symbol;
            }
            out[i] = '\0';
            return true;
        }
        return false;
    }

    /* Описание текстовых данных для журнала без их содержимого: адрес пишется до знака вопроса,
       для прочего текста указывается только схема. */
    void DescribeText(const uint8_t *text, size_t size, char *out, size_t out_size) {
        char address[runx::web_arg::AddressTextMax];
        char scheme[24];
        const size_t length = runx::web_arg::TextLength(text, size);
        const char *ending = length < size ? "" : ", строка не закончена нулём";
        const runx::web_arg::Text kind = runx::web_arg::Describe(text, size, address, sizeof(address));

        if (kind == runx::web_arg::Text::Address) {
            size_t query = 0;
            while (query < length && text[query] != '?') {
                query++;
            }
            if (query < length) {
                util::SNPrintf(out, out_size, "адрес %u знаков, адрес без параметров запроса: %s, параметров запроса %u знаков (не записываются)%s",
                               static_cast<unsigned>(length), address, static_cast<unsigned>(length - query - 1), ending);
            } else {
                util::SNPrintf(out, out_size, "адрес %u знаков, адрес без параметров запроса: %s%s",
                               static_cast<unsigned>(length), address, ending);
            }
        } else if (length >= 4 && CopyScheme(text, length, scheme, sizeof(scheme))) {
            util::SNPrintf(out, out_size, "текст %u знаков со схемой «%s» (не записывается)%s",
                           static_cast<unsigned>(length), scheme, ending);
        } else if (length == 0) {
            util::SNPrintf(out, out_size, "пусто");
        } else if (kind == runx::web_arg::Text::NotAddress) {
            util::SNPrintf(out, out_size, "текст %u знаков без схемы адреса (не записывается)%s",
                           static_cast<unsigned>(length), ending);
        } else {
            util::SNPrintf(out, out_size, "бинарные данные (не записываются)");
        }
    }

    void LogEntry(u64 program_id, size_t index, const runx::web_arg::Entry &entry, const u8 *data) {
        char description[224];
        DescribeText(data + entry.offset, entry.size, description, sizeof(description));
        ams::runx::LogLine("Процесс %016lx, запись %u: тип 0x%x, размер %u, %s",
                           static_cast<unsigned long>(program_id), static_cast<unsigned>(index + 1),
                           static_cast<unsigned>(entry.type), static_cast<unsigned>(entry.size), description);
    }

    void LogTextRun(u64 program_id, size_t index, const runx::web_arg::TextRun &run, const u8 *data) {
        /* За фрагментом в блоке нуль: он показывается как конец строки, но в длину не входит. */
        const size_t size = run.length + (run.terminated ? 1 : 0);
        char description[224];
        DescribeText(data + run.offset, size, description, sizeof(description));
        ams::runx::LogLine("Процесс %016lx, текст блока, фрагмент %u: смещение %u, %s",
                           static_cast<unsigned long>(program_id), static_cast<unsigned>(index + 1),
                           static_cast<unsigned>(run.offset), description);
    }

    /* Решение по имени сервера из адреса страницы. Сначала правило адреса страницы из hosts.txt (строка
       с префиксом «web:»): браузер консоли пускает только адреса из собственного списка, и правило
       переводит адрес на разрешённый вид. Затем правило замены имени, то же, по которому служба TLS
       меняет имя. */
    runx::web_arg::PageDecision ResolvePage(void *, const char *host, size_t host_size) {
        runx::web_arg::PageTail tail = runx::web_arg::PageTail::None;
        const runx::HostDecision page = runx::g_host_rules.DecidePage(host, host_size, std::addressof(tail));
        if (page.type == runx::HostDecisionType::Replace) {
            return runx::web_arg::PageDecision{true, runx::web_arg::PageRule::Template, tail, page.replacement};
        }

        const runx::HostDecision name = runx::g_host_rules.Decide(host, host_size);
        if (name.type == runx::HostDecisionType::Replace) {
            return runx::web_arg::PageDecision{true, runx::web_arg::PageRule::Host, runx::web_arg::PageTail::None, name.replacement};
        }
        return runx::web_arg::PageDecision{false, runx::web_arg::PageRule::Host, runx::web_arg::PageTail::None, nullptr};
    }

    /* true, когда данные запуска текущего апплета переведены в системный режим: тогда апплет отвечает
       списком записей, а вызывающему нужна структура вида «вход в аккаунт». Сбрасывается на каждом
       новом запуске апплета. */
    bool g_reply_needs_conversion = false;

    bool IsHttpsTemplate(const char *template_text) {
        return template_text != nullptr && std::strncmp(template_text, "https://", 8) == 0;
    }

    /* Системный режим и преобразование ответа выключены, пока вид запросов цепочки ответа не сверён
       с настоящими: сборка наблюдательная. Вид апплета остаётся «вход в аккаунт», апплет отказывает адрес
       на чужом имени до сети, как в сборке 0.2.11, и возвращает вызывающему обычную структуру. */
    constexpr bool kSystemWebModeEnabled = false;

    /* Адрес страницы переведён на HTTPS-шаблон с чужим именем: собственный список апплета такое имя
       не пускает, поэтому данные запуска принимают вид официального системного запуска с флагом новостей
       (открытое описание, libnx webNewsCreate): вид апплета «общая страница», домен входного адреса
       разрешается автоматически. Ответ такого апплета список записей; он превращается в структуру, когда
       апплет закрывает доступ к своему блоку ответа. */
    [[maybe_unused]] void SwitchToSystemWebMode(u64 program_id, uint8_t *data, size_t size, uint32_t kind_before) {
        const auto pid = static_cast<unsigned long>(program_id);
        struct Flag {
            uint16_t type;
            const char *name;
        };
        constexpr Flag flags[] = {
            {runx::web_arg::UidIsNoneEntryType, "признак отсутствия учётной записи"},
            {runx::web_arg::NewsFlagEntryType, "флаг новостей"},
            {runx::web_arg::EcClientCertEntryType, "сертификат клиента магазина"},
            {runx::web_arg::ShopJumpEntryType, "переход в магазин"},
        };

        runx::web_arg::SetAppletKind(data, size, runx::web_arg::AppletKindWeb);
        ams::runx::LogLine("Процесс %016lx, адрес страницы открыт по HTTPS на чужом имени: данные запуска переведены в системный режим. Вид апплета %u заменён на %u, домен страницы разрешается автоматически",
                           pid, static_cast<unsigned>(kind_before), static_cast<unsigned>(runx::web_arg::AppletKindWeb));

        /* Список записей меняется, поэтому перед каждой записью блок разбирается заново. */
        for (const Flag &flag : flags) {
            const runx::web_arg::Block current = runx::web_arg::Parse(data, size);
            const runx::web_arg::ByteEntryReport report = runx::web_arg::SetOrAppendByteEntry(data, size, current, flag.type, 1);
            const char *what = report.status == runx::web_arg::ByteEntryStatus::Updated ? "изменена"
                             : report.status == runx::web_arg::ByteEntryStatus::Appended ? "добавлена"
                             : "не поставлена (нет места), данные ушли бы апплету прежними";
            ams::runx::LogLine("Процесс %016lx, запись 0x%x (%s): %s, записей %u",
                               pid, static_cast<unsigned>(flag.type), flag.name, what, static_cast<unsigned>(report.count));
        }

        g_reply_needs_conversion = true;
        ams::runx::LogLine("Процесс %016lx: ответ апплета будет преобразован из списка записей в структуру вида «вход в аккаунт»", pid);
    }

    /* Читает ответ апплета через доступ к его блоку, превращает список записей в структуру и записывает
       её обратно. Возвращает true, если ответ изменён. Содержимое адреса возврата в журнал не пишется:
       в нём код авторизации. */
    bool ConvertReplyByAccess(u64 program_id, ::Service &accessor) {
        const auto pid = static_cast<unsigned long>(program_id);

        s64 size = 0;
        Result result = runxStorageGetSize_sfMitm(std::addressof(accessor), std::addressof(size));
        if (R_FAILED(result) || size <= 0 || static_cast<u64>(size) > 2 * runx::web_arg::CommonReplySize) {
            return false;
        }

        const size_t length = static_cast<size_t>(size);
        std::unique_ptr<u8[]> reply = std::make_unique<u8[]>(length);
        std::unique_ptr<u8[]> common = std::make_unique<u8[]>(length);
        result = runxStorageRead_sfMitm(std::addressof(accessor), 0, reply.get(), length);
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx: не прочитался блок ответа апплета, ошибка %u-%u. Ответ оставлен прежним",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return false;
        }

        runx::web_arg::TlvReply parsed{};
        if (!runx::web_arg::ParseTlvReply(reply.get(), length, std::addressof(parsed))) {
            return false;
        }

        runx::web_arg::BuildCommonReply(common.get(), length, parsed.exit_reason, parsed.has_url ? reply.get() + parsed.url_offset : nullptr, parsed.url_size);
        result = runxStorageWrite_sfMitm(std::addressof(accessor), 0, common.get(), length);
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx: не записался преобразованный ответ апплета, ошибка %u-%u. Ответ оставлен прежним",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return false;
        }

        ams::runx::LogLine("Процесс %016lx: ответ апплета преобразован из списка записей в структуру: причина выхода %u, адрес возврата %s",
                           pid, static_cast<unsigned>(parsed.exit_reason), parsed.has_url ? "передан" : "отсутствует");
        return true;
    }

    /* Меняет адрес страницы по правилам из hosts.txt и пишет итог: адреса без параметров запроса. */
    void RewritePageAddress(u64 program_id, uint8_t *data, size_t size, const runx::web_arg::Block &block) {
        const auto pid = static_cast<unsigned long>(program_id);
        char host[runx::web_arg::HostTextMax];
        if (!runx::web_arg::CopyHost(data, size, block, host, sizeof(host))) {
            return;
        }

        const runx::web_arg::PageDecision decision = ResolvePage(nullptr, host, std::strlen(host));
        const char *rule_name = decision.rule == runx::web_arg::PageRule::Template ? "правило адреса страницы" : "правило замены имени";
        const runx::web_arg::ReplaceReport report = runx::web_arg::ReplacePageAddress(data, size, block, ResolvePage, nullptr);

        char address[runx::web_arg::AddressTextMax];
        const runx::web_arg::Entry *entry = runx::web_arg::FindUrlEntry(block);
        runx::web_arg::CopyAddressHead(entry != nullptr ? data + entry->offset : nullptr, entry != nullptr ? entry->size : 0, address, sizeof(address));
        const auto old_length = static_cast<unsigned>(report.old_length);
        const auto capacity = static_cast<unsigned>(report.capacity);

        switch (report.status) {
            case runx::web_arg::ReplaceStatus::Replaced:
                if (decision.replace && decision.rule == runx::web_arg::PageRule::Template && IsHttpsTemplate(decision.replacement)) {
                    if constexpr (kSystemWebModeEnabled) {
                        SwitchToSystemWebMode(program_id, data, size, block.kind);
                    } else {
                        ams::runx::LogLine("Процесс %016lx: наблюдательная сборка, вид апплета не меняется, ответ апплета не преобразуется", pid);
                    }
                }
                ams::runx::LogLine("Процесс %016lx, адрес страницы заменён по правилу из hosts.txt (%s). Адрес без параметров запроса: %s. Адрес был %u знаков, стал %u, запись %u знаков, запас %u",
                                   pid, rule_name, address, old_length, static_cast<unsigned>(report.new_length), capacity,
                                   static_cast<unsigned>(capacity > report.new_length + 1 ? capacity - report.new_length - 1 : 0));
                break;
            case runx::web_arg::ReplaceStatus::TooLong:
                ams::runx::LogLine("Процесс %016lx, адрес страницы не заменён: новый адрес не помещается в запись %u знаков (прежний адрес %u знаков). Адрес передан апплету прежним",
                                   pid, capacity, old_length);
                break;
            case runx::web_arg::ReplaceStatus::Kept:
                ams::runx::LogLine("Процесс %016lx, адрес страницы: имя сервера %s оставлено прежним, правила для него в hosts.txt нет", pid, host);
                break;
            case runx::web_arg::ReplaceStatus::NoTerminator:
                ams::runx::LogLine("Процесс %016lx, адрес страницы не менялся: строка адреса не закончена нулём в записи", pid);
                break;
            case runx::web_arg::ReplaceStatus::NotStorage:
            case runx::web_arg::ReplaceStatus::NotAddress:
                /* Структура уже описана строками выше. */
                break;
        }
    }

}

StorageAccessorImpl::~StorageAccessorImpl() {
    /* Доступ не закрывали командой (апплет просто освободил объект): ответ меняется здесь,
       пока объект настоящей службы ещё открыт. */
    if (m_origin == StorageOrigin::AppletOut && !m_reply_converted && g_reply_needs_conversion) {
        if (ConvertReplyByAccess(m_client_info.program_id.value, m_object)) {
            ams::runx::LogLine("Процесс %016lx: ответ апплета преобразован при освобождении доступа к блоку", static_cast<unsigned long>(m_client_info.program_id.value));
        }
    }
    serviceClose(std::addressof(m_object));
}

/* Пишет в журнал структуру блока данных апплета и возвращает разбор. Адреса записываются без параметров
   запроса, остальные данные не записываются: в блоке могут лежать идентификаторы пользователя консоли. */
runx::web_arg::Block LogStorage(u64 program_id, StorageOrigin origin, const u8 *data, size_t size) {
    const auto pid = static_cast<unsigned long>(program_id);
    const auto bytes = static_cast<unsigned>(size);

    /* Первый блок у библиотечного апплета: общие аргументы, 0x20 байт. */
    constexpr size_t CommonArgumentsSize = 0x20;
    runx::web_arg::Block block{};
    block.layout = runx::web_arg::Layout::TooSmallForHeader;
    if (size == CommonArgumentsSize) {
        ams::runx::LogLine("Процесс %016lx, %s блок: общие аргументы апплета, версия %u, размер %u, версия API %u",
                           pid, StorageOriginName(origin),
                           static_cast<unsigned>(runx::web_arg::Read32(data)),
                           static_cast<unsigned>(runx::web_arg::Read32(data + 4)),
                           static_cast<unsigned>(runx::web_arg::Read32(data + 8)));
        return block;
    }

    block = runx::web_arg::Parse(data, size);
    if (block.layout != runx::web_arg::Layout::Ok) {
        /* Блок не читается как хранилище аргументов веб-апплета: у браузера привязки (0100000000001013) свой
           формат (проверка 0.2.8: 4264 байт, первая запись вышла за границы). Описывается только структура:
           где лежат строки и какова их схема. Замена в таком блоке не делается. */
        ams::runx::LogLine("Процесс %016lx, %s блок: %u байт, это не хранилище аргументов веб-апплета: первые 8 байт как поля %u и %u, разбор остановлен на записи %u (тип 0x%x, размер 0x%x, смещение заголовка %u)",
                           pid, StorageOriginName(origin), bytes,
                           static_cast<unsigned>(runx::web_arg::Read16(data)), static_cast<unsigned>(runx::web_arg::Read32(data + 4)),
                           static_cast<unsigned>(block.stop_index), static_cast<unsigned>(block.stop_type),
                           static_cast<unsigned>(block.stop_size), static_cast<unsigned>(block.stop_offset));
        runx::web_arg::TextRun runs[runx::web_arg::TextRunMax];
        const size_t count = runx::web_arg::FindTextRuns(data, size, runs, runx::web_arg::TextRunMax);
        for (size_t index = 0; index < count; index++) {
            LogTextRun(program_id, index, runs[index], data);
        }
        if (count == runx::web_arg::TextRunMax) {
            ams::runx::LogLine("Процесс %016lx, текст блока: описаны первые %u фрагментов, остальные не описываются", pid, static_cast<unsigned>(count));
        }
        return block;
    }

    ams::runx::LogLine("Процесс %016lx, %s блок: %u байт, аргументы запуска: записей %u, вид апплета %u, разбор: записи уложились в блок",
                       pid, StorageOriginName(origin), bytes,
                       static_cast<unsigned>(block.declared_count), static_cast<unsigned>(block.kind));

    for (size_t index = 0; index < block.entry_count; index++) {
        LogEntry(program_id, index, block.entries[index], data);
    }
    return block;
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
    if (m_origin == StorageOrigin::AppletOut) {
        ams::runx::LogLine("Процесс %016lx: размер ответного блока по запросу апплета %lld",
                           static_cast<unsigned long>(m_client_info.program_id.value), static_cast<long long>(size));
    }
    out.SetValue(size);
    R_SUCCEED();
}

Result StorageAccessorImpl::Close() {
    RUNX_TRACE("доступ к блоку", "Close");

    /* Системный режим: апплет записал ответ списком записей и закрывает доступ. Ответ превращается
       в структуру, пока доступ открыт, то есть до того, как апплет передаст блок вызывающему. */
    if (m_origin == StorageOrigin::AppletOut && g_reply_needs_conversion && !m_reply_converted) {
        m_reply_converted = ConvertReplyByAccess(m_client_info.program_id.value, m_object);
        if (!m_reply_converted) {
            ams::runx::LogLine("Процесс %016lx: ответ апплета в закрываемом блоке не похож на список записей, оставлен прежним",
                               static_cast<unsigned long>(m_client_info.program_id.value));
        }
    }

    if (m_origin == StorageOrigin::AppletOut) {
        ams::runx::LogLine("Процесс %016lx: апплет закрыл доступ к ответному блоку командой", static_cast<unsigned long>(m_client_info.program_id.value));
    }
    R_RETURN(runxAccessorClose_sfMitm(std::addressof(m_object)));
}

Result StorageAccessorImpl::Write(s64 offset, const ams::sf::InAutoSelectBuffer &buffer) {
    RUNX_TRACE("доступ к блоку", "Write");

    /* После записи копия устарела: следующие чтения идут настоящей службе. */
    m_snapshot.reset();
    m_snapshot_size = 0;

    if (m_origin == StorageOrigin::AppletOut) {
        ams::runx::LogLine("Процесс %016lx: апплет записал в ответный блок %u байт со смещением %lld (содержимое не записывается)",
                           static_cast<unsigned long>(m_client_info.program_id.value), static_cast<unsigned>(buffer.GetSize()), static_cast<long long>(offset));
    }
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

    /* Ответный блок (создан самим апплетом) не разбирается и не меняется: чтение идёт настоящей службе. */
    if (m_origin == StorageOrigin::AppletOut) {
        R_TRY(ShimResult(m_client_info.program_id.value, "Read", runxStorageRead_sfMitm(std::addressof(m_object), offset, buffer.GetPointer(), buffer.GetSize())));
        R_SUCCEED();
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
            /* Блок разобран для журнала, и в копии имя сервера в адресе страницы заменено по правилам hosts.txt.
               Апплет читает дальше уже из копии. */
            const size_t total_size = static_cast<size_t>(total);
            const runx::web_arg::Block block = LogStorage(m_client_info.program_id.value, m_origin, snapshot.get(), total_size);
            RewritePageAddress(m_client_info.program_id.value, snapshot.get(), total_size, block);
            m_snapshot_size = total_size;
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
    const Result result = ForwardAndWrapObject<IStorageAccessor, StorageAccessorImpl>(out, m_client_info.program_id.value, "блок данных", "Open",
                                                                                       m_session, std::addressof(m_object), m_client_info, m_origin);
    if (R_SUCCEEDED(result)) {
        ams::runx::LogLine("Процесс %016lx: открыт доступ к %s блоку, объект обёрнут",
                           static_cast<unsigned long>(m_client_info.program_id.value), StorageOriginName(m_origin));
    }
    R_RETURN(result);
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

Result LibraryAppletSelfAccessorImpl::PushOutData() {
    RUNX_TRACE("доступ апплета", "PushOutData");

    /* Наблюдатель. Настоящий запрос несёт объект входа (блок ответа), защита его не принимает и передаёт
       запрос настоящей службе до обработчика. Обработчик достаётся только запросу без объекта входа. */
    ams::runx::LogLine("Процесс %016lx: апплет передаёт блок ответа собственным доступом. Запрос передан настоящей службе без обработки",
                       static_cast<unsigned long>(m_client_info.program_id.value));
    R_RETURN(sm::mitm::ResultShouldForwardToSession());
}

Result LibraryAppletSelfAccessorImpl::PopStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out, StorageOrigin origin, const char *command) {
    RUNX_TRACE("доступ апплета", command);

    /* Пока данных нет, апплет получает отказ и ждёт события. Такой отказ закономерен и в журнал не пишется:
       в подробном режиме он виден по отсутствию строки о полученном блоке. */
    const auto pid = static_cast<unsigned long>(m_client_info.program_id.value);
    R_TRY(ForwardCurrentRequest(pid, "доступ апплета", command, std::addressof(m_object), ams::runx::g_process_filter.ShouldLogAllQueries()));

    ::Service out_tmp;
    R_TRY(ReadForwardedObjectResponse(std::addressof(out_tmp), std::addressof(m_object), command, true));

    ams::runx::LogLine("Процесс %016lx: получен %s блок данных апплета, при первом чтении блок разбирается для журнала, имя сервера в адресе страницы заменяется по правилам hosts.txt",
                       pid, StorageOriginName(origin));

    if (!EmplaceWrappedObject<IStorage, StorageImpl>(out, std::addressof(out_tmp), m_session, m_client_info, origin)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

Result LibraryAppletProxyImpl::OpenLibraryAppletSelfAccessor(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out) {
    RUNX_TRACE("прокси апплета", "OpenLibraryAppletSelfAccessor");

    const Result result = ForwardAndWrapObject<ILibraryAppletSelfAccessor, LibraryAppletSelfAccessorImpl>(out, m_client_info.program_id.value, "прокси апплета", "OpenLibraryAppletSelfAccessor",
                                                                                                          m_session, std::addressof(m_object), m_client_info);
    if (R_SUCCEEDED(result)) {
        ams::runx::LogLine("Процесс %016lx: открыт собственный доступ апплета, объект обёрнут",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    }
    R_RETURN(result);
}

Result LibraryAppletProxyImpl::GetLibraryAppletCreator(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletCreator>> out) {
    RUNX_TRACE("прокси апплета", "GetLibraryAppletCreator");

    const Result result = ForwardAndWrapObject<ILibraryAppletCreator, LibraryAppletCreatorImpl>(out, m_client_info.program_id.value, "прокси апплета", "GetLibraryAppletCreator",
                                                                                                   m_session, std::addressof(m_object), m_client_info);
    if (R_SUCCEEDED(result)) {
        ams::runx::LogLine("Процесс %016lx: открыт создатель апплетов, объект обёрнут", static_cast<unsigned long>(m_client_info.program_id.value));
    }
    R_RETURN(result);
}

Result ReadForwardedObjectResponse(::Service *out_object, ::Service *parent, const char *command, bool may_forward) {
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
        ams::runx::LogLine("Ответ настоящей службы appletAE на команду %s не разобран: нет заголовка ответа", command);
        R_RETURN(ams::sf::cmif::ResultInvalidInHeader());
    }

    /* Отказ службы клиенту как есть: например, код «занята» клиент повторяет сам. */
    if (R_FAILED(out_header->result)) {
        const Result service_result(out_header->result);
        ams::runx::LogLine("Ответ настоящей службы appletAE на команду %s с объектом содержит отказ %u-%u, он возвращён клиенту как есть",
                           command,
                           static_cast<unsigned>(service_result.GetModule()), static_cast<unsigned>(service_result.GetDescription()));
        R_RETURN(out_header->result);
    }

    /* Дескрипторы копии в ответе остаются модулю, использовать их некому. */
    for (u32 i = 0; i < header.num_copy_handles && i < 8; i++) {
        ::svcCloseHandle(header.copy_handles[i]);
    }

    /* Служба согласна: в ответе обязан быть ровно один объект, иначе номер объекта читался бы из чужих данных.
       У этих команд нет выходных данных: номера объектов идут сразу за заголовком ответа. */
    bool unexpected = false;
    u32 object_count = 0;
    if (is_domain) {
        object_count = domain_header->num_out_objects;
        if (object_count == 1) {
            ::serviceCreateDomainSubservice(out_object, parent, *reinterpret_cast<const u32 *>(out_header + 1));
        } else {
            unexpected = true;
            for (u32 i = 0; i < object_count && i < 8; i++) {
                ::Service extra;
                ::serviceCreateDomainSubservice(std::addressof(extra), parent, reinterpret_cast<const u32 *>(out_header + 1)[i]);
                ::serviceClose(std::addressof(extra));
            }
        }
    } else {
        object_count = header.num_move_handles;
        if (object_count == 1) {
            ::serviceCreateNonDomainSubservice(out_object, parent, header.move_handles[0]);
        } else {
            unexpected = true;
            for (u32 i = 0; i < object_count && i < 8; i++) {
                ::svcCloseHandle(header.move_handles[i]);
            }
        }
    }

    if (unexpected) {
        const s64 data_bytes = static_cast<s64>(header.num_data_words) * 4
                             - static_cast<s64>(is_domain ? sizeof(::CmifDomainOutHeader) : 0)
                             - static_cast<s64>(sizeof(::CmifOutHeader)) - static_cast<s64>(object_count) * 4;
        ams::runx::LogLine("Ответ настоящей службы appletAE на команду %s не похож на ответ с одним объектом: объектов %u, данных %lld байт. Полученное закрыто",
                           command, static_cast<unsigned>(object_count), static_cast<long long>(data_bytes));
        if (!may_forward) {
            R_RETURN(ams::sf::cmif::ResultInvalidInHeader());
        }

        /* Запрос уже выполнен службой, а собрать такой ответ клиенту модулю нечем. Запрос передаётся службе
           ещё раз без обработки, и клиент получает её собственный ответ. Команда выполняется дважды, поэтому
           способ годится только для команд без дескрипторов на входе. */
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    R_UNLESS(::serviceIsActive(out_object), ams::sf::cmif::ResultInvalidInHeader());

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

Result LibraryAppletCreatorImpl::CreateStorage(s64 size, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out) {
    RUNX_TRACE("создатель апплетов", "CreateStorage");

    /* Блок, который апплет создаёт для своего ответа: он оборачивается, чтобы видеть цепочку ответа
       (открытие доступа, запись, закрытие) и чтобы при закрытии доступа ответ списком записей мог
       превратиться в структуру. */
    const Result result = ForwardAndWrapObject<IStorage, StorageImpl>(out, m_client_info.program_id.value, "создатель апплетов", "CreateStorage",
                                                                       m_session, std::addressof(m_object), m_client_info, StorageOrigin::AppletOut);
    if (R_SUCCEEDED(result)) {
        ams::runx::LogLine("Процесс %016lx: апплет создал блок ответа размером %lld, объект обёрнут",
                           static_cast<unsigned long>(m_client_info.program_id.value), static_cast<long long>(size));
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
    R_TRY(ReadForwardedObjectResponse(std::addressof(proxy), m_forward_service.get(), "OpenLibraryAppletProxy", false));

    /* Новый запуск апплета: ответ его предыдущего запуска больше не ждёт преобразования. */
    g_reply_needs_conversion = false;

    ams::runx::LogLine("Процесс %016lx: открыт прокси библиотечного апплета, номер объекта у настоящей службы %u, данные запуска разбираются для журнала",
                       pid, static_cast<unsigned>(::serviceGetObjectId(std::addressof(proxy))));

    /* Здесь запрос нельзя передать настоящей службе без обработки: она уже получила его. Возвращается отказ. */
    if (!EmplaceWrappedObject<ILibraryAppletProxy, LibraryAppletProxyImpl>(out, std::addressof(proxy), m_forward_service, m_client_info)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

} // namespace ams::runx::applet::sf::impl
