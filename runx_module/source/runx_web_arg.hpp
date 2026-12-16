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
   Формат по открытому описанию: заголовок 8 байт (число записей, заполнение, вид апплета),
   затем записи: заголовок записи 8 байт (тип, размер данных, заполнение) и сами данные.
   Строки в записях заканчиваются нулём. */

#include <stddef.h>
#include <stdint.h>

namespace ams::runx {
namespace web_arg {

constexpr size_t HeaderSize = 8;
constexpr size_t EntryHeaderSize = 8;
constexpr size_t EntriesMax = 48;

/* Наибольшая длина описания адреса без завершающего нуля. */
constexpr size_t AddressTextMax = 96;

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
        if (entry.offset + entry.size > size) {
            block.layout = Layout::EntryDataOutside;
            break;
        }

        block.entries[block.entry_count++] = entry;
        position = entry.offset + entry.size;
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

} // namespace web_arg
} // namespace ams::runx
