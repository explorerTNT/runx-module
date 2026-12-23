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
#include "runx_link_code_file.hpp"
#include "runx_results.hpp"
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

    /* Привязка по коду: вид апплета остаётся «вход в аккаунт», страница не открывается, и когда апплет
       передаёт блок ответа, модуль подменяет его структурой с причиной выхода «последний адрес» и адресом
       возврата с кодом привязки в строке запроса. Адрес возврата и параметр state берутся из данных
       запуска при их чтении. Сбрасывается на каждом новом запуске апплета. */
    bool g_link_reply_allowed = false;
    char g_link_callback[runx::web_arg::CallbackTextMax];
    char g_link_state[runx::web_arg::QueryValueTextMax];

    bool IsHttpsTemplate(const char *template_text) {
        return template_text != nullptr && std::strncmp(template_text, "https://", 8) == 0;
    }

    /* Системный режим выключен и закрыт: вид «общая страница» роняет апплет в этом контексте и с флагом
       новостей, и без него (проверки 0.2.10 и 0.2.16, одно место падения). Механизм замены ответа при
       передаче блока остаётся: он служит привязке по коду. */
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

    /* Буферы ответа апплета: его список записей и структура для вызывающего процесса. Статические: на пути
       запроса память не выделяется, а 12 КБ в статической памяти в пределы укладываются. */
    uint8_t g_applet_reply[runx::web_arg::TlvStorageSize];
    uint8_t g_common_reply[runx::web_arg::CommonReplySize];

    /* Создатель апплетов текущего запуска: у него создаётся собственный блок ответа. */
    ::Service *g_reply_creator = nullptr;

    struct ReplyStorageEntry {
        u32 object_id;
        StorageImpl *storage;
    };

    constexpr size_t ReplyStorageMax = 8;
    ReplyStorageEntry g_reply_storages[ReplyStorageMax];

    struct ReplyAccessorEntry {
        StorageImpl *storage;
        ::Service *accessor;
    };

    constexpr size_t ReplyAccessorMax = 8;
    ReplyAccessorEntry g_reply_accessors[ReplyAccessorMax];

    Result WriteReplyStorage(u64 program_id, ::Service *out_replacement);

    /* Готовит ответ вызывающему процессу вместо ответа апплета. Читает список записей из блока апплета,
       собирает структуру вида «вход в аккаунт» и записывает её в новый блок, созданный у создателя
       апплетов. Новый объект настоящей службы возвращается открытым: вызывающий код передаёт его
       собственным доступом и закрывает. Содержимое адреса возврата в журнал не пишется: в нём код
       авторизации. */
    Result SubstituteReply(u64 program_id, StorageImpl &storage, ::Service *out_replacement) {
        const auto pid = static_cast<unsigned long>(program_id);
        ::Service &real = storage.Object();

        /* Сначала свой доступ к блоку. Если служба не открывает второй доступ, читается через доступ
           апплета, пока тот его не освободил: копия описателя, закрывать её нельзя. */
        ::Service access{};
        bool own_access = true;
        Result result = runxStorageOpen_sfMitm(std::addressof(real), std::addressof(access));
        if (R_FAILED(result)) {
            ::Service *live = FindReplyAccessor(std::addressof(storage));
            if (live == nullptr) {
                ams::runx::LogLine("Процесс %016lx: не открылся доступ к блоку ответа апплета, ошибка %u-%u",
                                   pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
                return result;
            }
            access      = *live;
            own_access  = false;
            ams::runx::LogLine("Процесс %016lx: свой доступ к блоку ответа не открылся (ошибка %u-%u), ответ читается через доступ апплета",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
        }

        s64 size = 0;
        result = runxStorageGetSize_sfMitm(std::addressof(access), std::addressof(size));
        size_t length = 0;
        if (R_SUCCEEDED(result) && size > 0) {
            length = std::min<size_t>(static_cast<u64>(size), sizeof(g_applet_reply));
            result = runxStorageRead_sfMitm(std::addressof(access), 0, g_applet_reply, length);
        }
        if (own_access) {
            serviceClose(std::addressof(access));
        }
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx: не прочитался блок ответа апплета, ошибка %u-%u",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return result;
        }
        if (length == 0) {
            ams::runx::LogLine("Процесс %016lx: блок ответа апплета пуст, ответ не заменён", pid);
            return runx::ResultAppletReplyNotRecognized();
        }

        runx::web_arg::TlvReply parsed{};
        if (!runx::web_arg::ParseTlvReply(g_applet_reply, length, std::addressof(parsed))) {
            ams::runx::LogLine("Процесс %016lx: ответ апплета не похож на список записей, ответ не заменён", pid);
            return runx::ResultAppletReplyNotRecognized();
        }

        const size_t url_length = parsed.has_url ? runx::web_arg::TextLength(g_applet_reply + parsed.url_offset, parsed.url_size) : 0;
        ams::runx::LogLine("Процесс %016lx: ответ апплета разобран: причина выхода %u, адрес возврата %s (%u знаков, не записывается)",
                           pid, static_cast<unsigned>(parsed.exit_reason), parsed.has_url ? "есть" : "нет", static_cast<unsigned>(url_length));
        runx::web_arg::BuildCommonReply(g_common_reply, sizeof(g_common_reply), parsed.exit_reason,
                                        parsed.has_url ? g_applet_reply + parsed.url_offset : nullptr, parsed.url_size);

        R_RETURN(WriteReplyStorage(pid, out_replacement));
    }

    /* Записывает собранную структуру g_common_reply в новый блок, созданный у создателя апплетов. Новый объект
       настоящей службы возвращается открытым: вызывающий код передаёт его собственным доступом и закрывает. */
    Result WriteReplyStorage(u64 program_id, ::Service *out_replacement) {
        const auto pid = static_cast<unsigned long>(program_id);

        if (g_reply_creator == nullptr) {
            ams::runx::LogLine("Процесс %016lx: создатель апплетов текущего запуска не известен, собственный блок не создан", pid);
            return runx::ResultAppletReplyNotRecognized();
        }

        ::Service replacement{};
        Result result = runxCreatorCreateStorage_sfMitm(g_reply_creator, static_cast<s64>(sizeof(g_common_reply)), std::addressof(replacement));
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx: настоящая служба не создала собственный блок ответа, ошибка %u-%u",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            return result;
        }

        ::Service write_access{};
        result = runxStorageOpen_sfMitm(std::addressof(replacement), std::addressof(write_access));
        if (R_SUCCEEDED(result)) {
            result = runxStorageWrite_sfMitm(std::addressof(write_access), 0, g_common_reply, sizeof(g_common_reply));
            serviceClose(std::addressof(write_access));
        }
        if (R_FAILED(result)) {
            ams::runx::LogLine("Процесс %016lx: не записался собственный блок ответа, ошибка %u-%u. Блок закрыт",
                               pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
            serviceClose(std::addressof(replacement));
            return result;
        }

        *out_replacement = replacement;
        ams::runx::LogLine("Процесс %016lx: собственный блок ответа создан размером %u и записан, номер объекта у настоящей службы %u",
                           pid, static_cast<unsigned>(sizeof(g_common_reply)), static_cast<unsigned>(::serviceGetObjectId(out_replacement)));
        R_SUCCEED();
    }

    /* Запоминает для ответа привязки по коду адрес возврата (запись 0x3) и параметр state из адреса страницы. */
    void CaptureLinkReplyParameters(u64 program_id, uint8_t *data, size_t size, const runx::web_arg::Block &block) {
        const auto pid = static_cast<unsigned long>(program_id);

        util::Strlcpy(g_link_callback, "nintendo://account.nx.sys", sizeof(g_link_callback));
        for (size_t index = 0; index < block.entry_count; index++) {
            const runx::web_arg::Entry &entry = block.entries[index];
            if (entry.type != runx::web_arg::CallbackUrlEntryType || entry.size < 2 || entry.offset >= size) {
                continue;
            }
            const size_t length = runx::web_arg::TextLength(data + entry.offset, entry.size);
            /* Адрес возврата меняется только на адрес той же схемы nintendo и только строкой с нулём в записи. */
            if (length > 0 && length + 1 <= entry.size && length < sizeof(g_link_callback) && runx::web_arg::HasScheme(data + entry.offset, length, "nintendo")) {
                std::memcpy(g_link_callback, data + entry.offset, length + 1);
            }
        }

        g_link_state[0] = '\0';
        const runx::web_arg::Entry *url = runx::web_arg::FindUrlEntry(block);
        if (url != nullptr && url->offset < size) {
            runx::web_arg::CopyQueryParameter(data + url->offset, url->size, "state", g_link_state, sizeof(g_link_state));
        }

        g_link_reply_allowed = true;
        ams::runx::LogLine("Процесс %016lx: привязка по коду включена для этого запуска: ответ апплета заменится успешным адресом возврата. Параметр state %s",
                           pid, g_link_state[0] != '\0' ? "перенесён из адреса страницы" : "в адресе страницы отсутствует");
    }

    /* Собирает ответ привязки по коду: причина выхода «последний адрес» и адрес возврата, в строке
       запроса которого параметры code (код привязки) и state. Их содержимое в журнал не пишется. */
    Result SubstituteLinkReply(u64 program_id, ::Service *out_replacement) {
        const auto pid = static_cast<unsigned long>(program_id);

        static char url[runx::web_arg::CommonReplyUrlSize];
        /* Код читается снимком: поток перечитывания может заменить его в этот момент. */
        const runx::link_code::Code code = runx::link_code::Snapshot();
        const size_t used = runx::web_arg::BuildCallback(url, sizeof(url), g_link_callback, code.text, g_link_state);
        if (used == 0) {
            ams::runx::LogLine("Процесс %016lx: адрес возврата с кодом привязки не собран: адрес возврата, код или параметры не годятся либо не помещаются в структуру ответа",
                               pid);
            return runx::ResultAppletReplyNotRecognized();
        }

        runx::web_arg::BuildCommonReply(g_common_reply, sizeof(g_common_reply), runx::web_arg::ExitReasonLastUrl,
                                        reinterpret_cast<const uint8_t *>(url), used + 1);
        ams::runx::LogLine("Процесс %016lx: ответ привязки по коду собран: причина выхода «последний адрес», адрес возврата %u знаков со схемой nintendo, в строке запроса адреса параметры code%s",
                           pid, static_cast<unsigned>(used), g_link_state[0] != '\0' ? ", state" : "");
        R_RETURN(WriteReplyStorage(pid, out_replacement));
    }

    /* Меняет адрес страницы по правилам из hosts.txt и пишет итог: адреса без параметров запроса.
       Для вида «магазин» адрес берётся из записи типа 0x2 и заменяется только целиком, шаблоном правила. */
    void RewritePageAddress(u64 program_id, uint8_t *data, size_t size, const runx::web_arg::Block &block) {
        const auto pid = static_cast<unsigned long>(program_id);
        char host[runx::web_arg::HostTextMax];
        if (!runx::web_arg::CopyHost(data, size, block, host, sizeof(host))) {
            /* Адрес в записи есть, но имени сервера из него не получить: описывается вид текста, без значений. */
            const runx::web_arg::Entry *page = runx::web_arg::FindPageEntry(block);
            char shape[256];
            if (page != nullptr && page->offset <= size && size - page->offset >= page->size
                && runx::web_arg::DescribeShape(data + page->offset, page->size, shape, sizeof(shape))) {
                ams::runx::LogLine("Процесс %016lx, адрес страницы не разобран: запись типа 0x%x размером %u знаков, вид текста: %s",
                                   pid, static_cast<unsigned>(page->type), static_cast<unsigned>(page->size), shape);
            }
            return;
        }

        const runx::web_arg::PageDecision decision = ResolvePage(nullptr, host, std::strlen(host));
        const char *rule_name = decision.rule == runx::web_arg::PageRule::Template ? "правило адреса страницы" : "правило замены имени";
        const runx::web_arg::ReplaceReport report = runx::web_arg::ReplacePageAddress(data, size, block, ResolvePage, nullptr);

        char address[runx::web_arg::AddressTextMax];
        char parameters[runx::web_arg::QueryDescriptionMax];
        char query_note[runx::web_arg::QueryDescriptionMax + 96];
        const char *query_text = "нет";
        const runx::web_arg::Entry *entry = runx::web_arg::FindPageEntry(block);
        runx::web_arg::CopyAddressHead(entry != nullptr ? data + entry->offset : nullptr, entry != nullptr ? entry->size : 0, address, sizeof(address));
        /* Имена параметров и длины значений: по ним видно, какими параметрами консоль запрашивает вход.
           Сами значения (идентификаторы запроса консоли) остаются за пределами журнала. */
        const size_t parameter_count = runx::web_arg::DescribeQueryParameters(entry != nullptr ? data + entry->offset : nullptr,
                                                                              entry != nullptr ? entry->size : 0, parameters, sizeof(parameters));
        if (parameters[0] != '\0') {
            util::SNPrintf(query_note, sizeof(query_note), "параметров %u (имена и длины значений, значения не записываются): %s",
                           static_cast<unsigned>(parameter_count), parameters);
            query_text = query_note;
        }
        ams::runx::LogLine("Процесс %016lx, строка запроса адреса страницы: %s", pid, query_text);
        const auto old_length = static_cast<unsigned>(report.old_length);
        const auto capacity = static_cast<unsigned>(report.capacity);

        switch (report.status) {
            case runx::web_arg::ReplaceStatus::Replaced:
                if (decision.replace && decision.rule == runx::web_arg::PageRule::Template && IsHttpsTemplate(decision.replacement)) {
                    /* Системный режим закрыт: вид апплета не меняется, адрес на чужом имени апплет откажет до сети. */
                }
                ams::runx::LogLine("Процесс %016lx, адрес страницы заменён по правилу из hosts.txt (%s). Адрес без параметров запроса: %s. Адрес был %u знаков, стал %u, запись %u знаков, запас %u",
                                   pid, rule_name, address, old_length, static_cast<unsigned>(report.new_length), capacity,
                                   static_cast<unsigned>(capacity > report.new_length + 1 ? capacity - report.new_length - 1 : 0));

                /* Привязка по коду действует для запуска вида «вход в аккаунт», только когда код задан. */
                if (runx::link_code::IsPresent() && block.kind == runx::web_arg::AppletKindLogin) {
                    CaptureLinkReplyParameters(program_id, data, size, block);
                }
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

StorageAccessorImpl::StorageAccessorImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, StorageOrigin origin, StorageImpl *owner, ::Service object)
    : m_session(session), m_client_info(c), m_origin(origin), m_snapshot(), m_snapshot_size(0), m_object(object)
{
    if (m_origin == StorageOrigin::AppletOut) {
        RegisterReplyAccessor(owner, std::addressof(m_object));
    }
}

StorageAccessorImpl::~StorageAccessorImpl() {
    if (m_origin == StorageOrigin::AppletOut) {
        UnregisterReplyAccessor(std::addressof(m_object));
    }
    serviceClose(std::addressof(m_object));
}

StorageImpl::StorageImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, StorageOrigin origin, u32 object_id, ::Service object)
    : m_session(session), m_client_info(c), m_origin(origin), m_object_id(object_id), m_object(object)
{
    if (m_origin == StorageOrigin::AppletOut) {
        RegisterReplyStorage(this, m_object_id);
    }
}

StorageImpl::~StorageImpl() {
    if (m_origin == StorageOrigin::AppletOut) {
        UnregisterReplyStorage(this);
    }
    serviceClose(std::addressof(m_object));
}

void RegisterReplyStorage(StorageImpl *storage, u32 object_id) {
    for (size_t index = 0; index < ReplyStorageMax; index++) {
        if (g_reply_storages[index].storage == nullptr) {
            g_reply_storages[index] = ReplyStorageEntry{object_id, storage};
            return;
        }
    }
    ams::runx::LogLine("Реестр блоков ответа полон: блок %u не записан в него", static_cast<unsigned>(object_id));
}

void UnregisterReplyStorage(StorageImpl *storage) {
    for (size_t index = 0; index < ReplyStorageMax; index++) {
        if (g_reply_storages[index].storage == storage) {
            g_reply_storages[index] = ReplyStorageEntry{0, nullptr};
            return;
        }
    }
}

StorageImpl *FindReplyStorage(u32 object_id) {
    for (size_t index = 0; index < ReplyStorageMax; index++) {
        if (g_reply_storages[index].storage != nullptr && g_reply_storages[index].object_id == object_id) {
            return g_reply_storages[index].storage;
        }
    }
    return nullptr;
}

void RegisterReplyAccessor(StorageImpl *storage, ::Service *accessor) {
    for (size_t index = 0; index < ReplyAccessorMax; index++) {
        if (g_reply_accessors[index].accessor == nullptr) {
            g_reply_accessors[index] = ReplyAccessorEntry{storage, accessor};
            return;
        }
    }
}

void UnregisterReplyAccessor(::Service *accessor) {
    for (size_t index = 0; index < ReplyAccessorMax; index++) {
        if (g_reply_accessors[index].accessor == accessor) {
            g_reply_accessors[index] = ReplyAccessorEntry{nullptr, nullptr};
            return;
        }
    }
}

::Service *FindReplyAccessor(const StorageImpl *storage) {
    for (size_t index = 0; index < ReplyAccessorMax; index++) {
        if (g_reply_accessors[index].accessor != nullptr && g_reply_accessors[index].storage == storage) {
            return g_reply_accessors[index].accessor;
        }
    }
    return nullptr;
}

void NoteReplyCreator(::Service *creator) {
    g_reply_creator = creator;
}

void ForgetReplyCreator(::Service *creator) {
    if (g_reply_creator == creator) {
        g_reply_creator = nullptr;
    }
}

Result WriteEmptyReply(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx) {
    R_UNLESS(ctx.processor != nullptr, ams::sf::hipc::ResultTargetNotDomain());

    using EmptyMeta = ams::sf::impl::CommandMetaInfo<>;
    ams::sf::impl::HipcCommandProcessor<EmptyMeta> impl_processor;
    ctx.processor->SetImplementationProcessor(std::addressof(impl_processor));
    const auto runtime_metadata = ctx.processor->GetRuntimeMetadata();
    ams::sf::cmif::PointerAndSize out_raw_data;
    ctx.processor->PrepareForReply(ctx, out_raw_data, runtime_metadata);
    R_RETURN(ams::sf::impl::GetCmifOutHeaderPointer(out_header_ptr, out_raw_data));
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
                                                                                       m_session, std::addressof(m_object), m_client_info, m_origin, this);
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

    const auto pid = static_cast<unsigned long>(m_client_info.program_id.value);
    ::CmifOutHeader **out_header = ams::runx::sf::impl::g_push_out_header;
    const u32 storage_id         = ams::runx::sf::impl::g_push_out_storage_id;
    ams::runx::sf::impl::g_push_out_header = nullptr;

    /* Запрос без объекта входа: ему неоткуда знать место заголовка ответа, запрос передаётся службе. */
    if (out_header == nullptr) {
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    StorageImpl *storage = FindReplyStorage(storage_id);
    if (storage == nullptr) {
        ams::runx::LogLine("Процесс %016lx: апплет передаёт блок %u собственным доступом: это не блок ответа, созданный при этом запуске через модуль. Запрос передан настоящей службе без обработки",
                           pid, static_cast<unsigned>(storage_id));
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    const bool link_reply = g_link_reply_allowed && runx::link_code::IsPresent();
    if (!g_reply_needs_conversion && !link_reply) {
        ams::runx::LogLine("Процесс %016lx: апплет передаёт блок ответа %u собственным доступом, ответ не заменяется. Запрос передан настоящей службе без обработки",
                           pid, static_cast<unsigned>(storage_id));
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    /* Модуль передаёт вызывающему собственный блок вместо блока апплета: в системном режиме (закрыт)
       это структура из списка записей, при привязке по коду успешный адрес возврата с кодом привязки.
       При любой ошибке апплет передаёт свой блок без обработки. */
    ::Service replacement{};
    Result result = link_reply
                  ? SubstituteLinkReply(m_client_info.program_id.value, std::addressof(replacement))
                  : SubstituteReply(m_client_info.program_id.value, *storage, std::addressof(replacement));
    if (R_SUCCEEDED(result)) {
        const u32 replacement_id = ::serviceGetObjectId(std::addressof(replacement));
        result = runxPushOutData_sfMitm(std::addressof(m_object), std::addressof(replacement));
        ::serviceClose(std::addressof(replacement));
        if (R_SUCCEEDED(result)) {
            ams::runx::LogLine("Процесс %016lx: вызывающему передан собственный блок %u вместо блока апплета %u",
                               pid, static_cast<unsigned>(replacement_id), static_cast<unsigned>(storage_id));
        }
    }
    if (R_FAILED(result)) {
        ams::runx::LogLine("Процесс %016lx: ответ апплета не заменён, ошибка %u-%u. Блок апплета %u передан настоящей службе без обработки",
                           pid, static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()),
                           static_cast<unsigned>(storage_id));
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    /* Запрос выполнен сам: клиенту отправляется успех без данных. */
    ams::sf::cmif::ServiceDispatchContext *ctx = ams::runx::sf::impl::GetMutableDispatchContext();
    if (ctx == nullptr) {
        ams::runx::LogLine("Процесс %016lx: нет контекста команды для ответа о передаче блока", pid);
        R_RETURN(runx::ResultAppletReplyNotRecognized());
    }
    R_RETURN(WriteEmptyReply(out_header, *ctx));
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

    if (!EmplaceWrappedObject<IStorage, StorageImpl>(out, std::addressof(out_tmp), m_session, m_client_info, origin, 0u)) {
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

    const auto pid = static_cast<unsigned long>(m_client_info.program_id.value);

    /* Запрос уходит настоящей службе байт в байт, до любых исходящих запросов с этого потока.
       Обёртка нужна, чтобы блок попал в реестр блоков ответа: при передаче блока вызывающему модуль
       заменит его собственным. */
    R_TRY(ForwardCurrentRequest(pid, "создатель апплетов", "CreateStorage", std::addressof(m_object), true));

    ::Service storage{};
    R_TRY(ReadForwardedObjectResponse(std::addressof(storage), std::addressof(m_object), "CreateStorage", true));

    const u32 storage_id = ::serviceGetObjectId(std::addressof(storage));
    if (!EmplaceWrappedObject<IStorage, StorageImpl>(out, std::addressof(storage), m_session, m_client_info, StorageOrigin::AppletOut, storage_id)) {
        serviceClose(std::addressof(storage));
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    ams::runx::LogLine("Процесс %016lx: апплет создал блок ответа размером %lld, номер объекта у настоящей службы %u, объект обёрнут",
                       pid, static_cast<long long>(size), static_cast<unsigned>(storage_id));
    R_SUCCEED();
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
    g_link_reply_allowed = false;
    g_link_state[0]      = '\0';

    ams::runx::LogLine("Процесс %016lx: открыт прокси библиотечного апплета, номер объекта у настоящей службы %u, данные запуска разбираются для журнала",
                       pid, static_cast<unsigned>(::serviceGetObjectId(std::addressof(proxy))));

    /* Здесь запрос нельзя передать настоящей службе без обработки: она уже получила его. Возвращается отказ. */
    if (!EmplaceWrappedObject<ILibraryAppletProxy, LibraryAppletProxyImpl>(out, std::addressof(proxy), m_forward_service, m_client_info)) {
        R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
    }

    R_SUCCEED();
}

} // namespace ams::runx::applet::sf::impl
