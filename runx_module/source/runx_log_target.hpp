/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
 * PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stddef.h>

namespace ams::runx::log_target {

    /* Адрес, на который поток журнала отправляет строки по UDP. Разбор файла ничего не знает о платформе,
       поэтому его можно проверить на компьютере. */

    struct Target {
        unsigned char address[4]; /* Адрес IPv4 по октетам. */
        unsigned short port;      /* Порт UDP. */
    };

    enum class Verdict {
        Ok,           /* Адрес и порт разобраны. */
        Empty,        /* Кроме пробелов, переводов строк и комментариев в файле ничего нет. */
        ExtraEntry,   /* В файле больше одной записи. */
        BadAddress,   /* Адрес не является четырьмя числами от 0 до 255 через точку. */
        NoPort,       /* После адреса нет порта. */
        BadPort,      /* Порт не является десятичным числом от 1 до 65535. */
        PortTooLarge, /* Порт больше 65535. */
        Garbage,      /* После порта есть посторонний текст. */
    };

    namespace impl {

        constexpr inline bool IsDigit(char c) {
            return '0' <= c && c <= '9';
        }

        constexpr inline bool IsSpace(char c) {
            return c == ' ' || c == '\t';
        }

        constexpr inline bool IsLineBreak(char c) {
            return c == '\r' || c == '\n';
        }

        /* Читает десятичное число не длиннее max_digits цифр, которое не больше max.
           pos сдвигается за прочитанные цифры. */
        constexpr inline bool ReadNumber(const char *data, size_t size, size_t *pos, size_t max_digits, unsigned max, unsigned *out) {
            if (*pos >= size || !IsDigit(data[*pos])) {
                return false;
            }

            unsigned value = 0;
            size_t digits = 0;
            while (*pos < size && IsDigit(data[*pos])) {
                /* Сумма не растёт выше max * 10 + 9, поэтому не переполняется. */
                if (value <= max) {
                    value = value * 10 + static_cast<unsigned>(data[*pos] - '0');
                }
                (*pos)++;
                digits++;
            }

            if (digits > max_digits || value > max) {
                return false;
            }

            *out = value;
            return true;
        }

    }

    /* Разбирает одну запись файла: адрес IPv4 и порт через двоеточие. */
    constexpr inline Verdict ParseEntry(const char *data, size_t size, Target *out) {
        size_t pos = 0;

        /* Адрес: четыре числа от 0 до 255 через точку. */
        for (size_t i = 0; i < 4; i++) {
            if (i > 0) {
                if (pos >= size || data[pos] != '.') {
                    return Verdict::BadAddress;
                }
                pos++;
            }

            unsigned octet = 0;
            if (!impl::ReadNumber(data, size, &pos, 3, 255, &octet)) {
                return Verdict::BadAddress;
            }
            out->address[i] = static_cast<unsigned char>(octet);
        }

        /* За четвёртым октетом не может идти пятый. */
        if (pos < size && data[pos] == '.') {
            return Verdict::BadAddress;
        }

        if (pos >= size || data[pos] != ':') {
            return Verdict::NoPort;
        }
        pos++;

        /* Порт: десятичное число от 1 до 65535. */
        unsigned port = 0;
        size_t digits = 0;
        while (pos < size && impl::IsDigit(data[pos])) {
            /* Сумма не растёт выше 655359, поэтому не переполняется. */
            if (port <= 65535) {
                port = port * 10 + static_cast<unsigned>(data[pos] - '0');
            }
            pos++;
            digits++;
        }

        if (digits == 0) {
            return Verdict::BadPort;
        }
        if (port > 65535 || digits > 5) {
            return Verdict::PortTooLarge;
        }
        if (port == 0) {
            return Verdict::BadPort;
        }
        if (pos != size) {
            return Verdict::Garbage;
        }

        out->port = static_cast<unsigned short>(port);
        return Verdict::Ok;
    }

    /* Разбирает содержимое файла целиком. Файл должен содержать ровно одну запись вида IPv4:порт.
       Пробелы и табуляция по краям записи обрезаются, всё от решётки до конца строки считается комментарием,
       пустые строки игнорируются. Файл в кодировке UTF-8 может начинаться с метки BOM.
       out заполняется только при вердикте Ok. */
    constexpr inline Verdict Parse(const char *data, size_t size, Target *out) {
        size_t pos = 0;

        /* Метка BOM в начале файла не является частью записи. */
        if (size >= 3 &&
            static_cast<unsigned char>(data[0]) == 0xEF &&
            static_cast<unsigned char>(data[1]) == 0xBB &&
            static_cast<unsigned char>(data[2]) == 0xBF) {
            pos = 3;
        }

        Target target{};
        bool found = false;
        while (pos < size) {
            const size_t line_start = pos;
            while (pos < size && !impl::IsLineBreak(data[pos])) {
                pos++;
            }

            /* Комментарий от решётки до конца строки отбрасывается. */
            size_t entry_start = line_start;
            size_t entry_end   = pos;
            for (size_t i = entry_start; i < entry_end; i++) {
                if (data[i] == '#') {
                    entry_end = i;
                    break;
                }
            }

            /* Пробелы по краям записи отбрасываются. */
            while (entry_start < entry_end && impl::IsSpace(data[entry_start])) {
                entry_start++;
            }
            while (entry_start < entry_end && impl::IsSpace(data[entry_end - 1])) {
                entry_end--;
            }

            if (entry_start < entry_end) {
                if (found) {
                    return Verdict::ExtraEntry;
                }

                const Verdict verdict = ParseEntry(data + entry_start, entry_end - entry_start, &target);
                if (verdict != Verdict::Ok) {
                    return verdict;
                }
                found = true;
            }

            /* Перевод строки пропускается: это \n, \r\n или одиночный \r. */
            if (pos < size && data[pos] == '\r') {
                pos++;
            }
            if (pos < size && data[pos] == '\n') {
                pos++;
            }
        }

        if (!found) {
            return Verdict::Empty;
        }

        *out = target;
        return Verdict::Ok;
    }

}
