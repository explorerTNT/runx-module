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

/* Первая запись с адресом страницы или nullptr. */
inline const Entry *FindUrlEntry(const Block &block) {
    for (size_t index = 0; index < block.entry_count; index++) {
        if (block.entries[index].type == UrlEntryType) {
            return &block.entries[index];
        }
    }
    return nullptr;
}

/* Копирует имя сервера из адреса страницы в буфер строкой с нулём. Возвращает false, если адрес
   по схеме https не найден или имя не помещается в буфер. */
inline bool CopyHost(const uint8_t *data, size_t size, const Block &block, char *out, size_t out_size) {
    if (out_size == 0) {
        return false;
    }
    out[0] = '\0';
    if (data == nullptr || block.layout != Layout::Ok) {
        return false;
    }

    const Entry *entry = FindUrlEntry(block);
    if (entry == nullptr || entry->size == 0 || entry->offset > size || size - entry->offset < entry->size) {
        return false;
    }

    const uint8_t *text = data + entry->offset;
    const size_t length = TextLength(text, entry->size);
    if (length >= entry->size || !IsScheme(text, length)) {
        return false;
    }

    const size_t end = AuthorityEnd(text, length);
    const size_t host_size = end - SchemeSize;
    if (host_size == 0 || host_size >= out_size) {
        return false;
    }
    for (size_t index = SchemeSize; index < end; index++) {
        if (!IsHostSymbol(static_cast<char>(text[index]))) {
            return false;
        }
        out[index - SchemeSize] = static_cast<char>(text[index]);
    }
    out[host_size] = '\0';
    return true;
}

/* Заменяет имя сервера в адресе страницы (первая запись типа 0x1) по решению resolver.
   Меняется только имя после «https://»: параметры запроса не трогаются, поэтому адрес возврата
   внутри них остаётся прежним, и апплет узнаёт его по своей записи адреса возврата.
   Размер записи не меняется: хвост строки сдвигается, свободное место в записи расходуется,
   а после короткой записи строка дополняется нулями. При любом сомнении адрес остаётся прежним:
   блок разобран не полностью, строка не закончена, имя записано недопустимыми знаками,
   нового имени нет или оно не помещается. */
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
    const size_t length = TextLength(text, capacity);
    if (length >= capacity) {
        report.status = ReplaceStatus::NoTerminator;
        report.old_length = length;
        report.capacity = capacity;
        return report;
    }
    if (!IsScheme(text, length)) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }

    const size_t end = AuthorityEnd(text, length);
    const size_t host_size = end - SchemeSize;
    for (size_t index = SchemeSize; index < end; index++) {
        if (!IsHostSymbol(static_cast<char>(text[index]))) {
            report.status = ReplaceStatus::NotAddress;
            return report;
        }
    }

    report.old_length = length;
    report.new_length = length;
    report.capacity = capacity;

    const char *replacement = nullptr;
    if (host_size == 0) {
        report.status = ReplaceStatus::NotAddress;
        return report;
    }
    if (resolver(context, reinterpret_cast<const char *>(text + SchemeSize), host_size, &replacement) != HostRule::Replace) {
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

    const ptrdiff_t delta = static_cast<ptrdiff_t>(replacement_length) - static_cast<ptrdiff_t>(host_size);
    report.delta = delta;
    const size_t tail = length - end + 1; /* Хвост от конца имени до нуля включительно. */
    if (delta > 0) {
        /* Свободно в записи после нуля. */
        if (static_cast<ptrdiff_t>(capacity - length - 1) < delta) {
            report.status = ReplaceStatus::TooLong;
            return report;
        }
        for (ptrdiff_t index = static_cast<ptrdiff_t>(tail) - 1; index >= 0; index--) {
            text[end + delta + index] = text[end + index];
        }
        for (size_t index = 0; index < replacement_length; index++) {
            text[SchemeSize + index] = static_cast<uint8_t>(replacement[index]);
        }
    } else {
        for (size_t index = 0; index < tail; index++) {
            text[SchemeSize + replacement_length + index] = text[end + index];
        }
        for (size_t index = 0; index < replacement_length; index++) {
            text[SchemeSize + index] = static_cast<uint8_t>(replacement[index]);
        }
        if (delta < 0) {
            /* После нового нуля не должно остаться прежних знаков строки. */
            const size_t stale = static_cast<size_t>(-delta);
            for (size_t index = 0; index < stale; index++) {
                text[length + delta + 1 + index] = 0;
            }
        }
    }

    report.new_length = length + static_cast<size_t>(delta);
    report.status = ReplaceStatus::Replaced;
    return report;
}

/* Тип записи со списком разрешённых адресов: строка, по одному регулярному выражению на строку. */
constexpr uint16_t WhitelistEntryType = 0xA;

/* Вид апплета «общая страница» (WebShimKind_Web в открытом описании): для него описан список из блока. */
constexpr uint32_t AppletKindWeb = 5;

/* Размер записи списка, которую добавляет модуль: текст с нулём и запас нулей. В хранилище остаётся
   меньше 0x1000 (размер записи в открытом описании), поэтому запись короче. */
constexpr size_t WhitelistEntrySize = 2048;

/* Наибольшая длина шаблона списка разрешённых адресов. */
constexpr size_t WhitelistTextMax = 320;

enum class AppendStatus : uint8_t {
    NotStorage,     /* Блок не разобран как хранилище аргументов. */
    AlreadyPresent, /* Запись этого типа уже есть: список задаёт вызывающий процесс, модуль его не меняет. */
    TooLong,        /* Текст не помещается в запись. */
    NoRoom,         /* В блоке нет места для записи. */
    Appended,       /* Запись добавлена в конец списка, число записей в заголовке увеличено. */
};

struct AppendReport {
    AppendStatus status;
    size_t offset; /* Смещение заголовка новой записи от начала блока. */
    size_t used;   /* Сколько байт блока занято до добавления. */
    size_t count;  /* Число записей после добавления. */
};

/* Конец списка записей: смещение сразу за данными последней разобранной записи. */
inline size_t EntriesEnd(const Block &block) {
    size_t position = HeaderSize;
    for (size_t index = 0; index < block.entry_count; index++) {
        position = block.entries[index].offset + block.entries[index].size;
    }
    return position;
}

/* Шаблон списка разрешённых адресов для одного имени сервера: адреса по схеме https с этим именем.
   Точки в имени экранируются, чтобы знак точки не означал «любой знак». */
inline bool BuildHostWhitelist(const char *host, size_t host_size, char *out, size_t out_size) {
    static const char prefix[] = "^https://";
    static const char suffix[] = "/.*";
    if (out == nullptr || out_size == 0 || host == nullptr || host_size == 0) {
        return false;
    }

    size_t length = 0;
    const auto put = [&length, out, out_size](char symbol) {
        if (length + 1 >= out_size) {
            return false;
        }
        out[length++] = symbol;
        return true;
    };

    for (size_t index = 0; index < sizeof(prefix) - 1; index++) {
        if (!put(prefix[index])) {
            return false;
        }
    }
    for (size_t index = 0; index < host_size && host[index] != '\0'; index++) {
        const char symbol = host[index];
        if (!IsHostSymbol(symbol)) {
            return false;
        }
        if (symbol == '.' && !put('\\')) {
            return false;
        }
        if (!put(symbol)) {
            return false;
        }
    }
    for (size_t index = 0; index < sizeof(suffix) - 1; index++) {
        if (!put(suffix[index])) {
            return false;
        }
    }
    out[length] = '\0';
    return true;
}

/* Добавляет в конец списка записей новую запись с текстом и нулями до конца записи. Список
   используется целиком, только если он разобран полностью. */
inline AppendReport AppendTextEntry(uint8_t *data, size_t size, const Block &block, uint16_t type, const char *text, size_t entry_size) {
    AppendReport report{AppendStatus::NotStorage, 0, 0, 0};
    if (data == nullptr || block.layout != Layout::Ok || text == nullptr || entry_size < EntryHeaderSize || entry_size > 0xFFFF || size < HeaderSize) {
        return report;
    }

    const size_t used = EntriesEnd(block);
    report.used = used;
    report.count = block.entry_count;
    for (size_t index = 0; index < block.entry_count; index++) {
        if (block.entries[index].type == type) {
            report.status = AppendStatus::AlreadyPresent;
            return report;
        }
    }

    size_t length = 0;
    while (text[length] != '\0') {
        length++;
    }
    if (length + 1 > entry_size) {
        report.status = AppendStatus::TooLong;
        return report;
    }
    if (block.entry_count != block.declared_count || block.declared_count >= 0xFFFF || used > size || size - used < EntryHeaderSize + entry_size) {
        report.status = AppendStatus::NoRoom;
        return report;
    }

    const size_t header = used;
    data[header] = static_cast<uint8_t>(type & 0xFF);
    data[header + 1] = static_cast<uint8_t>(type >> 8);
    data[header + 2] = static_cast<uint8_t>(entry_size & 0xFF);
    data[header + 3] = static_cast<uint8_t>(entry_size >> 8);
    for (size_t index = 4; index < EntryHeaderSize; index++) {
        data[header + index] = 0;
    }
    for (size_t index = 0; index < entry_size; index++) {
        data[header + EntryHeaderSize + index] = 0;
    }
    for (size_t index = 0; index <= length; index++) {
        data[header + EntryHeaderSize + index] = static_cast<uint8_t>(text[index]);
    }

    const uint16_t count = static_cast<uint16_t>(block.declared_count + 1);
    data[0] = static_cast<uint8_t>(count & 0xFF);
    data[1] = static_cast<uint8_t>(count >> 8);

    report.offset = header;
    report.count = count;
    report.status = AppendStatus::Appended;
    return report;
}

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
