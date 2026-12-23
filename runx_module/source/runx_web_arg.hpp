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
#pragma once

/* Разбор блока аргументов, которым менеджер апплетов передаёт веб-апплету данные запуска.
   Без зависимостей от платформы: проверяется обычным компилятором.
   Формат по открытому описанию (libnx, switch/applets/web.h): заголовок 8 байт (число записей,
   заполнение, вид апплета), затем записи: заголовок записи 8 байт (тип, размер данных, заполнение)
   и сами данные. Строки в записях заканчиваются нулём.
   Хранилище аргументов всегда занимает 0x2000 байт, записи в нём укладываются целиком.
   Блок другого размера с неверно читающимся заголовком записи хранилищем не является:
   у браузера привязки (0100000000001013) свой формат, и модуль его не разбирает. */

#include <stddef.h>
#include <stdint.h>

namespace ams::runx {
namespace web_arg {

constexpr size_t HeaderSize = 8;
constexpr size_t EntryHeaderSize = 8;
constexpr size_t EntriesMax = 48;

/* Наибольшая длина описания адреса без завершающего нуля. */
constexpr size_t AddressTextMax = 96;

/* Наибольшая длина имени сервера из адреса, которое запоминается для журнала. */
constexpr size_t HostTextMax = 255;

/* Тип записи с начальным адресом страницы (строка в записи размером 0xC00). */
constexpr uint16_t UrlEntryType = 0x1;

/* Вид апплета «магазин» и тип записи его первого адреса (строка без схемы, размер 0xC00).
   Адрес магазина приходит в данных запуска, поэтому модуль может заменить его своей страницей. */
constexpr uint32_t AppletKindShop   = 1;
constexpr uint16_t ShopUrlEntryType = 0x2;

/* Схема адреса страницы, в которой модуль меняет имя сервера. */
constexpr size_t SchemeSize = 8; /* "https://" */

/* Не больше стольких текстовых фрагментов описывается в карте блока. */
constexpr size_t TextRunMax = 16;

enum class Layout : uint8_t {
    Ok,                 /* Все записи уложились в блок. */
    TooSmallForHeader,  /* Блок короче заголовка. */
    EntryHeaderOutside, /* Заголовок записи выходит за границы блока. */
    EntryDataOutside,   /* Данные записи выходят за границы блока. */
    TooManyEntries,     /* Записей больше, чем помещается в результат. */
};

struct Entry {
    uint16_t type;
    uint16_t size;
    size_t offset; /* Смещение данных записи от начала блока. */
};

struct Block {
    Layout layout;
    uint16_t declared_count;
    uint32_t kind;
    size_t entry_count; /* Число разобранных записей. */
    uint16_t stop_index; /* Номер записи, на которой разбор остановился, считая с единицы; 0, если разобраны все. */
    uint16_t stop_type;  /* Тип и размер, прочитанные в заголовке этой записи. */
    uint16_t stop_size;
    size_t stop_offset;  /* Смещение заголовка этой записи от начала блока. */
    Entry entries[EntriesMax];
};

enum class Text : uint8_t {
    Empty,     /* Данных нет или строка пуста. */
    NotPrintable, /* Данные не начинаются печатаемым текстом. */
    NotAddress, /* Печатаемый текст, но не адрес. */
    Address,    /* Адрес: в буфер скопированы схема, имя сервера и путь до знака вопроса. */
};

inline uint16_t Read16(const uint8_t *data) {
    return static_cast<uint16_t>(static_cast<uint16_t>(data[0]) | static_cast<uint16_t>(static_cast<uint16_t>(data[1]) << 8));
}

inline uint32_t Read32(const uint8_t *data) {
    return static_cast<uint32_t>(Read16(data)) | (static_cast<uint32_t>(Read16(data + 2)) << 16);
}

inline Block Parse(const uint8_t *data, size_t size) {
    Block block{};
    block.layout = Layout::TooSmallForHeader;
    if (data == nullptr || size < HeaderSize) {
        return block;
    }

    block.declared_count = Read16(data);
    block.kind = Read32(data + 4);
    block.layout = Layout::Ok;

    size_t position = HeaderSize;
    for (uint16_t index = 0; index < block.declared_count; index++) {
        block.stop_index = static_cast<uint16_t>(index + 1);
        block.stop_offset = position;
        if (position + EntryHeaderSize > size) {
            block.layout = Layout::EntryHeaderOutside;
            break;
        }
        if (block.entry_count >= EntriesMax) {
            block.layout = Layout::TooManyEntries;
            break;
        }

        Entry entry{};
        entry.type = Read16(data + position);
        entry.size = Read16(data + position + 2);
        entry.offset = position + EntryHeaderSize;
        block.stop_type = entry.type;
        block.stop_size = entry.size;
        if (entry.offset + entry.size > size) {
            block.layout = Layout::EntryDataOutside;
            break;
        }

        block.entries[block.entry_count++] = entry;
        position = entry.offset + entry.size;
    }

    if (block.layout == Layout::Ok) {
        block.stop_index = 0;
        block.stop_type = 0;
        block.stop_size = 0;
        block.stop_offset = 0;
    }
    return block;
}

/* Копирует в буфер начало адреса до знака вопроса: параметры запроса могут содержать
   идентификаторы и одноразовые значения консоли, в журнал они не попадают. */
inline Text Describe(const uint8_t *data, size_t size, char *out, size_t out_size) {
    if (out_size == 0) {
        return Text::NotPrintable;
    }
    out[0] = '\0';
    if (data == nullptr || size == 0 || data[0] == 0) {
        return Text::Empty;
    }

    size_t length = 0;
    while (length < size && data[length] != 0 && data[length] >= 0x20 && data[length] < 0x7F) {
        length++;
    }
    if (length == 0) {
        return Text::NotPrintable;
    }
    if (length < 8 || data[0] != 'h' || data[1] != 't' || data[2] != 't' || data[3] != 'p' || data[4] != 's' || data[5] != ':') {
        return Text::NotAddress;
    }

    size_t end = 0;
    while (end < length && data[end] != '?') {
        end++;
    }
    const size_t copied = end < out_size - 1 ? end : out_size - 1;
    for (size_t i = 0; i < copied; i++) {
        out[i] = static_cast<char>(data[i]);
    }
    out[copied] = '\0';

    return Text::Address;
}

/* Решение по имени сервера из адреса страницы. Для Replace в *out_replacement записывается
   новое имя, строка с нулём в конце, которая живёт всё время вызова замены. */
enum class HostRule : uint8_t {
    Keep,    /* Правила замены нет или имя запрещено: адрес не меняется. */
    Replace, /* Имя заменяется. */
};

using HostResolver = HostRule (*)(void *context, const char *host, size_t host_size, const char **out_replacement);

enum class ReplaceStatus : uint8_t {
    NotStorage,   /* Блок не разобран как хранилище аргументов. */
    NotAddress,   /* Записи с адресом страницы по схеме https в блоке нет. */
    NoTerminator, /* Строка адреса не закончена нулём в пределах записи. */
    Kept,         /* Правила замены для имени нет: адрес не меняется. */
    TooLong,      /* Новое имя не помещается в запись: адрес не меняется. */
    Replaced,     /* Имя сервера заменено. */
};

struct ReplaceReport {
    ReplaceStatus status;
    size_t old_length; /* Длина адреса без завершающего нуля до замены. Не ноль, если адрес найден. */
    size_t new_length; /* Длина адреса после замены. */
    size_t capacity;   /* Размер записи с адресом. */
    ptrdiff_t delta;   /* Насколько новое имя длиннее прежнего; отрицательное число: короче. */
};

/* Длина печатаемого текста с начала данных до нуля или конца данных. */
inline size_t TextLength(const uint8_t *data, size_t size) {
    size_t length = 0;
    while (length < size && data[length] != 0) {
        length++;
    }
    return length;
}

inline bool IsScheme(const uint8_t *text, size_t length) {
    return length >= SchemeSize
           && text[0] == 'h' && text[1] == 't' && text[2] == 't' && text[3] == 'p' && text[4] == 's'
           && text[5] == ':' && text[6] == '/' && text[7] == '/';
}

inline bool IsAuthorityEnd(char symbol) {
    return symbol == '/' || symbol == '?' || symbol == '#' || symbol == ':';
}

inline bool IsHostSymbol(char symbol) {
    const auto letter = static_cast<unsigned char>(symbol);
    return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z') || (letter >= '0' && letter <= '9')
           || letter == '-' || letter == '.' || letter == '_';
}

/* Конец имени сервера в адресе: первая косая черта, вопрос, решётка или двоеточие после схемы.
   Возвращает длину текста, если имя тянется до конца строки. */
inline size_t AuthorityEnd(const uint8_t *text, size_t length) {
    size_t end = SchemeSize;
    while (end < length && !IsAuthorityEnd(static_cast<char>(text[end]))) {
        end++;
    }
    return end;
}

/* Первая запись типа 0x1 (адрес страницы со схемой) или nullptr. */
inline const Entry *FindUrlEntry(const Block &block) {
    for (size_t index = 0; index < block.entry_count; index++) {
        if (block.entries[index].type == UrlEntryType) {
            return &block.entries[index];
        }
    }
    return nullptr;
}

/* Первая запись с адресом страницы: типа 0x1 (адрес со схемой), а для вида «магазин» типа 0x2
   (адрес без схемы). nullptr, если такой записи нет. */
inline const Entry *FindPageEntry(const Block &block) {
    const Entry *url = FindUrlEntry(block);
    if (url != nullptr) {
        return url;
    }
    if (block.kind != AppletKindShop) {
        return nullptr;
    }
    for (size_t index = 0; index < block.entry_count; index++) {
        if (block.entries[index].type == ShopUrlEntryType) {
            return &block.entries[index];
        }
    }
    return nullptr;
}

/* Разбор адреса страницы: схема, имя сервера и его конец. */
struct PageParts {
    size_t scheme_size;   /* 8 для https, 7 для http. */
    size_t authority_end; /* Первая косая черта, вопрос, решётка или двоеточие после имени сервера. */
    size_t length;        /* Длина строки без завершающего нуля. */
};

/* Адрес по схеме http или https с именем сервера из допустимых знаков, законченный нулём в пределах
   записи. Имя сервера начинается на схеме и идёт до authority_end. С allow_schemeless принимается
   и адрес без схемы (запись магазина): имя сервера идёт с первого знака. */
inline bool ParsePageAddress(const uint8_t *text, size_t capacity, PageParts *out, bool allow_schemeless = false) {
    if (text == nullptr || out == nullptr || capacity == 0) {
        return false;
    }

    size_t length = 0;
    while (length < capacity && text[length] != 0) {
        length++;
    }
    if (length >= capacity) {
        return false;
    }

    size_t scheme = 0;
    if (IsScheme(text, length)) {
        scheme = SchemeSize;
    } else if (length >= 7 && text[0] == 'h' && text[1] == 't' && text[2] == 't' && text[3] == 'p' && text[4] == ':' && text[5] == '/' && text[6] == '/') {
        scheme = 7;
    } else if (!allow_schemeless) {
        return false;
    }

    size_t end = scheme;
    while (end < length && !IsAuthorityEnd(static_cast<char>(text[end]))) {
        end++;
    }
    if (end == scheme) {
        return false;
    }
    for (size_t index = scheme; index < end; index++) {
        if (!IsHostSymbol(static_cast<char>(text[index]))) {
            return false;
        }
    }

    *out = PageParts{scheme, end, length};
    return true;
}

/* Копирует имя сервера из адреса страницы в буфер строкой с нулём. Возвращает false, если адрес
   не найден (для магазина годится адрес без схемы) или имя не помещается в буфер. */
inline bool CopyHost(const uint8_t *data, size_t size, const Block &block, char *out, size_t out_size) {
    if (out_size == 0) {
        return false;
    }
    out[0] = '\0';
    if (data == nullptr || block.layout != Layout::Ok) {
        return false;
    }

    const Entry *entry = FindPageEntry(block);
    if (entry == nullptr || entry->size == 0 || entry->offset > size || size - entry->offset < entry->size) {
        return false;
    }

    PageParts parts{};
    if (!ParsePageAddress(data + entry->offset, entry->size, &parts, entry->type == ShopUrlEntryType)) {
        return false;
    }

    const uint8_t *text = data + entry->offset;
    const size_t host_size = parts.authority_end - parts.scheme_size;
    if (host_size == 0 || host_size >= out_size) {
        return false;
    }
    for (size_t index = parts.scheme_size; index < parts.authority_end; index++) {
        out[index - parts.scheme_size] = static_cast<char>(text[index]);
    }
    out[host_size] = '\0';
    return true;
}

enum class PageRule : uint8_t {
    Host,     /* Меняется только имя сервера, как в службе TLS. Адрес по схеме https. */
    Template, /* Адрес собирается из шаблона правила и хвоста прежнего адреса. */
};

/* Хвост прежнего адреса, который добавляется к шаблону. */
enum class PageTail : uint8_t {
    None,      /* Шаблон используется целиком. */
    Query,     /* После шаблона ставится знак вопроса и строка запроса прежнего адреса. */
    PathQuery, /* После шаблона ставится путь прежнего адреса со строкой запроса, начиная с косой черты. */
};

struct PageDecision {
    bool replace;
    PageRule rule;
    PageTail tail;
    const char *replacement; /* Для Host новое имя сервера, для Template шаблон адреса. */
};

/* Решение по имени сервера из адреса страницы. Строки результата живут всё время вызова замены. */
using PageResolver = PageDecision (*)(void *context, const char *host, size_t host_size);

/* Заменяет в адресе страницы имя сервера: размер записи не меняется, хвост строки сдвигается,
   после более короткого имени строка дополняется нулями. Возвращает false, если новое имя
   не помещается или пустое. */
inline bool ReplaceHostInPlace(uint8_t *text, size_t capacity, const PageParts &parts, const char *replacement, size_t *out_new_length) {
    if (replacement == nullptr) {
        return false;
    }
    size_t replacement_length = 0;
    while (replacement[replacement_length] != '\0') {
        replacement_length++;
    }
    if (replacement_length == 0) {
        return false;
    }

    const size_t length = parts.length;
    const size_t end = parts.authority_end;
    const ptrdiff_t delta = static_cast<ptrdiff_t>(replacement_length) - static_cast<ptrdiff_t>(end - parts.scheme_size);
    const size_t tail = length - end + 1; /* Хвост от конца имени до нуля включительно. */
    if (delta > 0) {
        if (static_cast<ptrdiff_t>(capacity - length - 1) < delta) {
            return false;
        }
        for (ptrdiff_t index = static_cast<ptrdiff_t>(tail) - 1; index >= 0; index--) {
            text[end + delta + index] = text[end + index];
        }
        for (size_t index = 0; index < replacement_length; index++) {
            text[parts.scheme_size + index] = static_cast<uint8_t>(replacement[index]);
        }
    } else {
        for (size_t index = 0; index < tail; index++) {
            text[parts.scheme_size + replacement_length + index] = text[end + index];
        }
        for (size_t index = 0; index < replacement_length; index++) {
            text[parts.scheme_size + index] = static_cast<uint8_t>(replacement[index]);
        }
        if (delta < 0) {
            const size_t stale = static_cast<size_t>(-delta);
            for (size_t index = 0; index < stale; index++) {
                text[length + delta + 1 + index] = 0;
            }
        }
    }

    *out_new_length = length + static_cast<size_t>(delta);
    return true;
}

/* Меняет адрес страницы по решению resolver и возвращает итог. Адрес берётся из первой записи
   типа 0x1, а для вида «магазин» из записи типа 0x2 (адрес без схемы).
   Для правила Host меняется только имя сервера после «https://»: параметры запроса не трогаются;
   адрес без схемы этим правилом не меняется.
   Для правила Template новый адрес складывается из шаблона и хвоста прежнего адреса: так адрес
   магазина без схемы заменяется полным адресом своей страницы.
   При любом сомнении адрес остаётся прежним: блок разобран не полностью, строка не закончена,
   имя записано недопустимыми знаками, правила нет, новый адрес не помещается в запись. */
inline ReplaceReport ReplacePageAddress(uint8_t *data, size_t size, const Block &block, PageResolver resolver, void *context) {
    ReplaceReport report{ReplaceStatus::NotStorage, 0, 0, 0, 0};
    if (data == nullptr || block.layout != Layout::Ok || resolver == nullptr) {
        return report;
    }

    const Entry *entry = FindPageEntry(block);
    if (entry == nullptr || entry->size == 0 || entry->offset > size || size - entry->offset < entry->size) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }

    uint8_t *text = data + entry->offset;
    const size_t capacity = entry->size;
    report.old_length = TextLength(text, capacity);
    report.capacity = capacity;
    if (report.old_length >= capacity) {
        report.status = ReplaceStatus::NoTerminator;
        return report;
    }

    PageParts parts{};
    if (!ParsePageAddress(text, capacity, &parts, entry->type == ShopUrlEntryType)) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }

    report.new_length = parts.length;
    const PageDecision decision = resolver(context, reinterpret_cast<const char *>(text + parts.scheme_size), parts.authority_end - parts.scheme_size);
    if (!decision.replace || decision.replacement == nullptr) {
        report.status = ReplaceStatus::Kept;
        return report;
    }

    if (decision.rule == PageRule::Host) {
        if (parts.scheme_size != SchemeSize) {
            report.status = ReplaceStatus::NotAddress;
            return report;
        }
        if (decision.replacement[0] == '\0') {
            report.status = ReplaceStatus::Kept;
            return report;
        }
        size_t new_length = 0;
        if (!ReplaceHostInPlace(text, capacity, parts, decision.replacement, &new_length)) {
            report.status = ReplaceStatus::TooLong;
            return report;
        }
        report.new_length = new_length;
        report.status = ReplaceStatus::Replaced;
        return report;
    }

    /* Правило Template: шаблон и хвост прежнего адреса. */
    size_t prefix_length = 0;
    while (decision.replacement[prefix_length] != '\0') {
        prefix_length++;
    }
    size_t tail_start = parts.length;
    bool with_question = false;
    if (decision.tail == PageTail::Query) {
        size_t question = parts.authority_end;
        while (question < parts.length && text[question] != '?') {
            question++;
        }
        with_question = true;
        tail_start = question < parts.length ? question + 1 : parts.length;
    } else if (decision.tail == PageTail::PathQuery) {
        size_t start = parts.authority_end;
        while (start < parts.length && text[start] != '/' && text[start] != '?') {
            start++;
        }
        tail_start = start;
    }

    const size_t head = prefix_length + (with_question ? 1 : 0);
    const size_t tail_size = parts.length - tail_start;
    if (prefix_length == 0 || head + tail_size + 1 > capacity) {
        report.status = ReplaceStatus::TooLong;
        return report;
    }

    /* Хвост перемещается так, чтобы копирование шаблона его не задело. */
    const ptrdiff_t shift = static_cast<ptrdiff_t>(head) - static_cast<ptrdiff_t>(tail_start);
    if (shift > 0) {
        for (ptrdiff_t index = static_cast<ptrdiff_t>(tail_size) - 1; index >= 0; index--) {
            text[head + index] = text[tail_start + index];
        }
    }
    for (size_t index = 0; index < prefix_length; index++) {
        text[index] = static_cast<uint8_t>(decision.replacement[index]);
    }
    if (with_question) {
        text[prefix_length] = '?';
    }
    if (shift < 0 && tail_size > 0) {
        for (size_t index = 0; index < tail_size; index++) {
            text[head + index] = text[tail_start + index];
        }
    }

    report.new_length = head + tail_size;
    report.delta = static_cast<ptrdiff_t>(report.new_length) - static_cast<ptrdiff_t>(report.old_length);
    text[report.new_length] = 0;
    for (size_t index = report.new_length + 1; index < capacity; index++) {
        text[index] = 0;
    }
    report.status = ReplaceStatus::Replaced;
    return report;
}

/* Частный случай: только замена имени сервера, как в службе TLS. */
inline ReplaceReport ReplacePageHost(uint8_t *data, size_t size, const Block &block, HostResolver resolver, void *context) {
    ReplaceReport report{ReplaceStatus::NotStorage, 0, 0, 0, 0};
    if (data == nullptr || block.layout != Layout::Ok || resolver == nullptr) {
        return report;
    }

    const Entry *entry = FindUrlEntry(block);
    if (entry == nullptr || entry->size == 0 || entry->offset > size || size - entry->offset < entry->size) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }

    uint8_t *text = data + entry->offset;
    const size_t capacity = entry->size;
    report.old_length = TextLength(text, capacity);
    report.capacity = capacity;
    if (report.old_length >= capacity) {
        report.status = ReplaceStatus::NoTerminator;
        return report;
    }

    PageParts parts{};
    if (!ParsePageAddress(text, capacity, &parts) || parts.scheme_size != SchemeSize) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }

    report.new_length = parts.length;
    const char *replacement = nullptr;
    const size_t host_size = parts.authority_end - parts.scheme_size;
    if (resolver(context, reinterpret_cast<const char *>(text + parts.scheme_size), host_size, &replacement) != HostRule::Replace) {
        report.status = ReplaceStatus::Kept;
        return report;
    }

    size_t replacement_length = 0;
    if (replacement != nullptr) {
        while (replacement[replacement_length] != '\0') {
            replacement_length++;
        }
    }
    if (replacement_length == 0) {
        report.status = ReplaceStatus::Kept;
        return report;
    }

    size_t new_length = 0;
    if (!ReplaceHostInPlace(text, capacity, parts, replacement, &new_length)) {
        report.status = ReplaceStatus::TooLong;
        return report;
    }
    report.new_length = new_length;
    report.delta = static_cast<ptrdiff_t>(new_length) - static_cast<ptrdiff_t>(report.old_length);
    report.status = ReplaceStatus::Replaced;
    return report;
}

/* Относится ли знак к тому же классу (буква или цифра), что вид. */
inline bool IsSameKind(const uint8_t symbol, char kind) {
    const auto letter = static_cast<char>(symbol);
    if (kind == 'a') {
        return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z');
    }
    return letter >= '0' && letter <= '9';
}

/* Наибольшее число знаков текста, описываемых картой вида. */
constexpr size_t ShapeSourceMax = 96;

/* Описывает вид текста без самих значений: ряды латинских букв и цифр схлопываются в «a» и «0» с числом
   знаков, знаки пунктуации и разделители показываются собой, прочие знаки заменяются на «?».
   Так видно, с чего начинается адрес (имя, косая черта, знак вопроса) и где стоят разделители.
   Возвращает false, если текст пуст или не помещается в буфер. */
inline bool DescribeShape(const uint8_t *text, size_t capacity, char *out, size_t out_size) {
    if (out == nullptr || out_size == 0) {
        return false;
    }
    out[0] = '\0';
    if (text == nullptr || capacity == 0) {
        return false;
    }

    size_t length = 0;
    while (length < capacity && text[length] != 0 && length < ShapeSourceMax) {
        length++;
    }
    if (length == 0) {
        return false;
    }

    size_t used = 0;
    size_t index = 0;
    while (index < length) {
        const char symbol = static_cast<char>(text[index]);
        char kind;
        if ((symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z')) {
            kind = 'a';
        } else if (symbol >= '0' && symbol <= '9') {
            kind = '0';
        } else if (symbol >= 0x20 && symbol < 0x7F) {
            kind = symbol == '%' || symbol == ' ' ? '?' : symbol;
        } else {
            kind = '?';
        }

        size_t run = 1;
        if (kind == 'a' || kind == '0') {
            while (index + run < length && IsSameKind(text[index + run], kind)) {
                run++;
            }
        }

        /* Знак вида, а для букв и цифр число знаков ряда (длина 1 не пишется).
           Под нулевой терминатор всегда остаётся место. */
        if (used + 2 > out_size) {
            out[used] = '\0';
            return false;
        }
        out[used++] = kind;
        if ((kind == 'a' || kind == '0') && run > 1) {
            char digits[10];
            size_t count = 0;
            for (size_t value = run; value > 0; value /= 10) {
                digits[count++] = static_cast<char>('0' + value % 10);
            }
            for (size_t digit = count; digit > 0; digit--) {
                if (used + 2 > out_size) {
                    out[used] = '\0';
                    return false;
                }
                out[used++] = digits[digit - 1];
            }
        }
        index += run;
    }

    out[used] = '\0';
    return true;
}

/* Копирует начало адреса до знака вопроса: параметры запроса в журнал не попадают.
   Возвращает число скопированных знаков, 0, если адрес пуст. */
inline size_t CopyAddressHead(const uint8_t *text, size_t capacity, char *out, size_t out_size) {
    if (out == nullptr || out_size == 0) {
        return 0;
    }
    if (text == nullptr) {
        out[0] = '\0';
        return 0;
    }
    size_t length = 0;
    while (length + 1 < out_size && length < capacity && text[length] != 0 && text[length] != '?') {
        out[length] = static_cast<char>(text[length]);
        length++;
    }
    out[length] = '\0';
    return length;
}

/* true, если текст начинается с имени схемы и за ним идёт «://». Строка name заканчивается нулём. */
inline bool HasScheme(const uint8_t *text, size_t length, const char *name) {
    if (text == nullptr || name == nullptr) {
        return false;
    }
    size_t index = 0;
    while (name[index] != '\0') {
        if (index >= length || text[index] != static_cast<uint8_t>(name[index])) {
            return false;
        }
        index++;
    }
    return index + 3 <= length && text[index] == ':' && text[index + 1] == '/' && text[index + 2] == '/';
}

/* Вид апплета «вход в аккаунт»: браузер привязки, адрес возврата с кодом авторизации. */
constexpr uint32_t AppletKindLogin = 2;

/* Запись адреса возврата (CallbackUrl, открытое описание): адрес схемы nintendo, к которому уходит страница
   после входа. */
constexpr uint16_t CallbackUrlEntryType = 0x3;
constexpr size_t CallbackTextMax        = 0x400;

/* Наибольшая длина значения параметра строки запроса, которое переносится в ответ привязки. */
constexpr size_t QueryValueTextMax = 512;

/* Наибольшая длина описания строки запроса адреса для журнала. */
constexpr size_t QueryDescriptionMax = 512;

/* Параметр адреса возврата, в котором консоль ждёт результат входа. Адрес страницы консоли содержит
   response_type=code с вызовом PKCE (журнал сборки 0.2.19): консоль заказывает обычный код авторизации,
   и код привязки передаётся ей в строке запроса адреса возврата под именем code. Параметр
   session_token_code приложения NSO (в строке запроса или во фрагменте адреса) процесс аккаунтов
   не находит и отвергает ответ локально, ошибкой 2124-3122, до обращения к серверу
   (проверки 0.2.17, 0.2.18 и 0.2.19). */
constexpr const char *CodeParameterName = "code";

/* Копирует из адреса страницы значение параметра строки запроса в том виде, в каком оно записано в адресе.
       Параметры идут после «?» и разделяются «&»; имя и значение разделяет «=»; фрагмент после «#» в строку
       запроса не входит. Возвращает число скопированных знаков, в out добавляется нуль. 0, если параметра нет,
       у него пустое значение или оно не помещается в out. */
inline size_t CopyQueryParameter(const uint8_t *text, size_t size, const char *name, char *out, size_t out_size) {
    if (text == nullptr || name == nullptr || out == nullptr || out_size == 0) {
        return 0;
    }
    out[0] = '\0';

    size_t name_length = 0;
    while (name[name_length] != '\0') {
        name_length++;
    }
    if (name_length == 0) {
        return 0;
    }

    const size_t length = TextLength(text, size);
    for (size_t position = 0; position < length; position++) {
        const uint8_t delimiter = text[position];
        if (delimiter != '?' && delimiter != '&') {
            continue;
        }

        const size_t start = position + 1;
        if (start + name_length >= length || text[start + name_length] != '=') {
            continue;
        }
        bool same = true;
        for (size_t index = 0; index < name_length; index++) {
            same = same && text[start + index] == static_cast<uint8_t>(name[index]);
        }
        if (!same) {
            continue;
        }

        const size_t value_start = start + name_length + 1;
        size_t value_end = value_start;
        while (value_end < length && text[value_end] != '&' && text[value_end] != '#') {
            value_end++;
        }
        const size_t value_length = value_end - value_start;
        if (value_length == 0 || value_length + 1 > out_size) {
            return 0;
        }
        for (size_t index = 0; index < value_length; index++) {
            out[index] = static_cast<char>(text[value_start + index]);
        }
        out[value_length] = '\0';
        return value_length;
    }
    return 0;
}

/* Добавляет текст к строке в буфере. Возвращает false, если текст не помещается целиком: строка остаётся
   завершённой нулём на том месте, где он начался. */
inline bool AppendText(char *out, size_t out_size, size_t &used, const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        length++;
    }
    if (used + length + 1 > out_size) {
        out[used] = '\0';
        return false;
    }
    for (size_t index = 0; index < length; index++) {
        out[used + index] = text[index];
    }
    used += length;
    out[used] = '\0';
    return true;
}

/* Добавляет неотрицательное число в десятичной записи; при нехватке места строка не меняется. */
inline bool AppendNumber(char *out, size_t out_size, size_t &used, size_t number) {
    char digits[20];
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + number % 10);
        number /= 10;
    } while (number != 0);

    if (used + count + 1 > out_size) {
        out[used] = '\0';
        return false;
    }
    while (count != 0) {
        out[used++] = digits[--count];
    }
    out[used] = '\0';
    return true;
}

/* Описывает строку запроса адреса для журнала: имена параметров и длины значений, сами значения
   не пишутся (в них идентификаторы запроса консоли). Фрагмент после решётки в строку запроса не входит.
   Возвращает число описанных параметров; первый параметр, не поместившийся в буфер, и остальные
   заменяются многоточием. */
inline size_t DescribeQueryParameters(const uint8_t *text, size_t size, char *out, size_t out_size) {
    if (out == nullptr || out_size == 0) {
        return 0;
    }
    out[0] = '\0';
    if (text == nullptr) {
        return 0;
    }

    const size_t length = TextLength(text, size);
    size_t position = 0;
    while (position < length && text[position] != '?') {
        position++;
    }
    if (position == length) {
        return 0;
    }

    size_t used = 0;
    size_t count = 0;
    while (position < length && text[position] != '#') {
        const size_t start = position + 1;
        size_t end = start;
        while (end < length && text[end] != '&' && text[end] != '#') {
            end++;
        }
        size_t separator = start;
        while (separator < end && text[separator] != '=') {
            separator++;
        }

        const size_t entry_start = used;
        const size_t name_end = separator < end ? separator : end;
        char name[48];
        size_t name_length = 0;
        for (size_t index = start; index < name_end && name_length + 1 < sizeof(name); index++) {
            const char symbol = static_cast<char>(text[index]);
            const bool plain = (symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z')
                               || (symbol >= '0' && symbol <= '9') || symbol == '_' || symbol == '-' || symbol == '.';
            name[name_length++] = plain ? symbol : '?';
        }
        name[name_length] = '\0';

        const bool has_value = separator < end;
        const size_t value_length = has_value ? end - separator - 1 : 0;
        const bool fits = (used == 0 || AppendText(out, out_size, used, ", "))
                          && AppendText(out, out_size, used, name)
                          && AppendText(out, out_size, used, has_value ? " (" : " (без значения")
                          && (!has_value || AppendNumber(out, out_size, used, value_length))
                          && AppendText(out, out_size, used, ")");
        if (!fits) {
            out[entry_start] = '\0';
            used             = entry_start;
            AppendText(out, out_size, used, "...");
            break;
        }
        count++;
        position = end;
    }
    return count;
}

/* Собирает адрес возврата с результатом входа: адрес возврата, знак вопроса, code (код привязки)
   и state (если задан). Возвращает число знаков адреса без нуля; 0, если код не задан, в адресе
   возврата уже есть запрос или фрагмент, в state встречается разделитель либо адрес не помещается
   в буфер (тогда буфер пуст). */
inline size_t BuildCallback(char *out, size_t out_size, const char *callback, const char *code, const char *state) {
    if (out == nullptr || out_size == 0) {
        return 0;
    }
    out[0] = '\0';
    if (callback == nullptr || code == nullptr || code[0] == '\0') {
        return 0;
    }
    for (const char *symbol = callback; *symbol != '\0'; symbol++) {
        if (*symbol == '?' || *symbol == '#') {
            return 0;
        }
    }
    /* state перенесён из строки запроса адреса страницы и разделителей не содержит; проверка на случай
       иного источника. */
    for (const char *symbol = state; symbol != nullptr && *symbol != '\0'; symbol++) {
        if (*symbol == '&' || *symbol == '#' || *symbol == '?') {
            return 0;
        }
    }

    const bool with_state = state != nullptr && state[0] != '\0';
    size_t used = 0;
    const bool fits = AppendText(out, out_size, used, callback)
                      && AppendText(out, out_size, used, "?")
                      && AppendText(out, out_size, used, CodeParameterName) && AppendText(out, out_size, used, "=")
                      && AppendText(out, out_size, used, code)
                      && (!with_state || (AppendText(out, out_size, used, "&state=") && AppendText(out, out_size, used, state)));
    if (!fits) {
        out[0] = '\0';
        return 0;
    }
    return used;
}

/* Причина выхода «последний адрес»: страница ушла на адрес возврата, в адресе лежит результат входа
   (открытое описание, WebExitReason_LastUrl). */
constexpr uint32_t ExitReasonLastUrl = 3;

/* Вид апплета «общая страница» и записи, которые ставит официальный системный запуск с флагом новостей
   (открытое описание, libnx webNewsCreate): в этом режиме домен входного адреса разрешается автоматически. */
constexpr uint32_t AppletKindWeb = 5;
constexpr uint16_t NewsFlagEntryType      = 0xB;
constexpr uint16_t UidIsNoneEntryType     = 0xD;
constexpr uint16_t EcClientCertEntryType  = 0x11;
constexpr uint16_t ShopJumpEntryType      = 0x22;

/* Записывает вид апплета в заголовок блока. */
inline bool SetAppletKind(uint8_t *data, size_t size, uint32_t kind) {
    if (data == nullptr || size < HeaderSize) {
        return false;
    }
    for (size_t index = 0; index < 4; index++) {
        data[4 + index] = static_cast<uint8_t>((kind >> (8 * index)) & 0xFF);
    }
    return true;
}

/* Конец списка записей: смещение сразу за данными последней разобранной записи. */
inline size_t EntriesEnd(const Block &block) {
    size_t position = HeaderSize;
    for (size_t index = 0; index < block.entry_count; index++) {
        position = block.entries[index].offset + block.entries[index].size;
    }
    return position;
}

enum class ByteEntryStatus : uint8_t {
    NotStorage, /* Блок не разобран как хранилище аргументов. */
    NoRoom,     /* Существующая запись пуста или в блоке нет места для новой. */
    Updated,    /* Значение записано в существующую запись. */
    Appended,   /* Запись добавлена в конец списка, число записей в заголовке увеличено. */
};

struct ByteEntryReport {
    ByteEntryStatus status;
    size_t count; /* Число записей после изменения. */
};

/* Ставит значение записи из одного байта: меняет существующую запись или добавляет новую в конец списка. */
inline ByteEntryReport SetOrAppendByteEntry(uint8_t *data, size_t size, const Block &block, uint16_t type, uint8_t value) {
    ByteEntryReport report{ByteEntryStatus::NotStorage, 0};
    if (data == nullptr || block.layout != Layout::Ok || size < HeaderSize) {
        return report;
    }

    report.count = block.entry_count;
    for (size_t index = 0; index < block.entry_count; index++) {
        const Entry &entry = block.entries[index];
        if (entry.type == type) {
            if (entry.size == 0 || entry.offset >= size) {
                report.status = ByteEntryStatus::NoRoom;
                return report;
            }
            data[entry.offset] = value;
            report.status = ByteEntryStatus::Updated;
            return report;
        }
    }

    const size_t used = EntriesEnd(block);
    if (block.entry_count != block.declared_count || block.declared_count >= 0xFFFF || used > size || size - used < EntryHeaderSize + 1) {
        report.status = ByteEntryStatus::NoRoom;
        return report;
    }

    data[used] = static_cast<uint8_t>(type & 0xFF);
    data[used + 1] = static_cast<uint8_t>(type >> 8);
    data[used + 2] = 1;
    data[used + 3] = 0;
    for (size_t index = 4; index < EntryHeaderSize; index++) {
        data[used + index] = 0;
    }
    data[used + EntryHeaderSize] = value;

    const uint16_t count = static_cast<uint16_t>(block.declared_count + 1);
    data[0] = static_cast<uint8_t>(count & 0xFF);
    data[1] = static_cast<uint8_t>(count >> 8);

    report.count = count;
    report.status = ByteEntryStatus::Appended;
    return report;
}

/* Хранилище ответа апплета в виде списка записей (открытое описание, WebCommonTLVStorage). */
constexpr size_t TlvStorageSize = 0x2000;

/* Ответ апплета в виде структуры, которого ждёт вызывающий процесс вида «вход в аккаунт». */
constexpr size_t CommonReplyUrlOffset = 8;
constexpr size_t CommonReplyUrlSize   = 0x1000;
constexpr size_t CommonReplySize      = 0x1010;

/* Записи ответа апплета в виде списка (вид «общая страница» с версии 8.0.0). */
constexpr uint16_t ExitReasonEntryType = 0x1;
constexpr uint16_t LastUrlEntryType    = 0x2;

struct TlvReply {
    uint32_t exit_reason;
    size_t url_offset; /* Смещение текста последнего адреса от начала ответа. */
    size_t url_size;   /* Число байт записи с адресом (адрес заканчивается нулём в их пределах). */
    bool has_url;
};

/* Разбирает ответ апплета в виде списка записей: причина выхода (запись 0x1) и последний адрес (запись 0x2). */
inline bool ParseTlvReply(const uint8_t *data, size_t size, TlvReply *out) {
    if (data == nullptr || out == nullptr) {
        return false;
    }
    *out = TlvReply{0, 0, 0, false};

    const Block block = Parse(data, size);
    if (block.layout != Layout::Ok || block.entry_count != block.declared_count) {
        return false;
    }

    bool has_reason = false;
    for (size_t index = 0; index < block.entry_count; index++) {
        const Entry &entry = block.entries[index];
        if (entry.type == ExitReasonEntryType && entry.size >= 4) {
            out->exit_reason = Read32(data + entry.offset);
            has_reason = true;
        } else if (entry.type == LastUrlEntryType && entry.size > 0) {
            out->url_offset = entry.offset;
            out->url_size = entry.size;
            out->has_url = true;
        }
    }
    return has_reason;
}

/* Собирает структуру ответа: причина выхода, заполнение, последний адрес размером 0x1000, его длина с нулём.
   Адрес обрезается, если не помещается. Возвращает число записанных байт (весь размер out_size):
   остаток заполняется нулями. */
inline size_t BuildCommonReply(uint8_t *out, size_t out_size, uint32_t exit_reason, const uint8_t *url, size_t url_size) {
    if (out == nullptr || out_size == 0) {
        return 0;
    }
    for (size_t index = 0; index < out_size; index++) {
        out[index] = 0;
    }

    for (size_t index = 0; index < 4 && index < out_size; index++) {
        out[index] = static_cast<uint8_t>((exit_reason >> (8 * index)) & 0xFF);
    }

    size_t length = 0;
    if (url != nullptr) {
        while (length < url_size && length + 1 < CommonReplyUrlSize && url[length] != 0) {
            out[CommonReplyUrlOffset + length] = url[length];
            length++;
        }
    }
    if (out_size >= CommonReplySize) {
        /* Длина адреса с завершающим нулём. */
        const uint64_t total = static_cast<uint64_t>(length) + 1;
        for (size_t index = 0; index < 8; index++) {
            out[CommonReplyUrlOffset + CommonReplyUrlSize + index] = static_cast<uint8_t>((total >> (8 * index)) & 0xFF);
        }
    }
    return out_size;
}

/* Текстовый фрагмент блока: для карты блока, который не разбирается как хранилище аргументов. */
struct TextRun {
    size_t offset;   /* Смещение от начала блока. */
    size_t length;   /* Число печатаемых знаков. */
    bool terminated; /* Сразу за фрагментом в блоке идёт нуль. */
};

/* Находит печатаемые фрагменты длиной не меньше четырёх знаков. Содержимое фрагментов не возвращается:
   в блоке лежат идентификаторы консоли. Возвращает число найденных фрагментов, не больше out_count. */
inline size_t FindTextRuns(const uint8_t *data, size_t size, TextRun *out, size_t out_count) {
    if (data == nullptr || out == nullptr || out_count == 0) {
        return 0;
    }

    size_t found = 0;
    size_t position = 0;
    while (position < size && found < out_count) {
        if (data[position] < 0x20 || data[position] >= 0x7F) {
            position++;
            continue;
        }
        const size_t start = position;
        while (position < size && data[position] >= 0x20 && data[position] < 0x7F) {
            position++;
        }
        if (position - start < 4) {
            continue;
        }
        out[found].offset = start;
        out[found].length = position - start;
        /* Сразу за фрагментом нуль: строка закончена. Иначе дальше другой непечатаемый знак или конец блока. */
        out[found].terminated = position < size && data[position] == 0;
        found++;
    }
    return found;
}

} // namespace web_arg
} // namespace ams::runx
