/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General
 * Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stddef.h>

namespace ams::runx::activate_delay {

    /* Решение об отсрочке ничего не знает о платформе, поэтому его можно проверить на компьютере. */

    /* Наибольшая отсрочка: пять минут. Сумма при разборе не растёт выше этого числа, поэтому не переполняется. */
    constexpr inline unsigned DelayMsMax = 5 * 60 * 1000;

    enum class Verdict {
        Immediate,  /* Перехват регистрируется сразу: файла нет, он пуст, состоит из одних комментариев или в нём 0. */
        Delayed,    /* В файле число от 1 до DelayMsMax: перехват регистрируется через столько миллисекунд. */
        NotANumber, /* Файл не является записью вида "число" или "число # комментарий". */
        TooLarge,   /* Число больше DelayMsMax. */
    };

    struct Decision {
        Verdict verdict;
        unsigned delay_ms; /* Отсрочка в миллисекундах. Заполнено только для Delayed. */
    };

    namespace impl {

        constexpr inline bool IsSpace(char c) {
            return c == ' ' || c == '\t';
        }

        constexpr inline bool IsLineBreak(char c) {
            return c == '\r' || c == '\n';
        }

        constexpr inline bool IsDigit(char c) {
            return '0' <= c && c <= '9';
        }

        /* Пропускает пробелы, табуляцию и переводы строк. */
        constexpr inline size_t SkipBlank(const char *data, size_t size, size_t pos) {
            while (pos < size && (IsSpace(data[pos]) || IsLineBreak(data[pos]))) {
                pos++;
            }
            return pos;
        }

        /* Пропускает комментарий от решётки до конца строки. */
        constexpr inline size_t SkipComment(const char *data, size_t size, size_t pos) {
            while (pos < size && !IsLineBreak(data[pos])) {
                pos++;
            }
            return pos;
        }

        /* Проверяет, что после числа остались только пустые строки и строки из одного комментария. */
        constexpr inline bool IsOnlyBlankLinesLeft(const char *data, size_t size, size_t pos) {
            while (pos < size) {
                const char c = data[pos];
                if (IsSpace(c) || IsLineBreak(c)) {
                    pos++;
                } else if (c == '#') {
                    pos = SkipComment(data, size, pos);
                } else {
                    return false;
                }
            }
            return true;
        }

    }

    /* Разбирает содержимое файла отсрочки.
       Допускаются пробелы по краям, метка BOM в начале файла, комментарий от решётки до конца строки и пустые строки.
       Всё остальное считается повреждением файла. */
    constexpr inline Decision Decide(const char *data, size_t size) {
        size_t pos = 0;

        /* Файл в кодировке UTF-8 может начинаться с метки BOM. Метка не является частью числа. */
        if (size >= 3 &&
            static_cast<unsigned char>(data[0]) == 0xEF &&
            static_cast<unsigned char>(data[1]) == 0xBB &&
            static_cast<unsigned char>(data[2]) == 0xBF) {
            pos = 3;
        }

        /* Файл из одних пустых строк и комментариев значит то же, что отсутствие файла. */
        while (true) {
            pos = impl::SkipBlank(data, size, pos);
            if (pos < size && data[pos] == '#') {
                pos = impl::SkipComment(data, size, pos);
                continue;
            }
            break;
        }
        if (pos >= size) {
            return Decision{Verdict::Immediate, 0};
        }

        unsigned delay_ms = 0;
        size_t digits = 0;
        while (pos < size && impl::IsDigit(data[pos])) {
            if (delay_ms <= DelayMsMax) {
                delay_ms = delay_ms * 10 + static_cast<unsigned>(data[pos] - '0');
            }
            pos++;
            digits++;
        }

        if (digits == 0) {
            return Decision{Verdict::NotANumber, 0};
        }
        if (delay_ms > DelayMsMax) {
            return Decision{Verdict::TooLarge, 0};
        }

        /* За числом в той же строке могут идти пробелы и комментарий. */
        while (pos < size && impl::IsSpace(data[pos])) {
            pos++;
        }
        if (pos < size && data[pos] == '#') {
            pos = impl::SkipComment(data, size, pos);
        }

        if (!impl::IsOnlyBlankLinesLeft(data, size, pos)) {
            return Decision{Verdict::NotANumber, 0};
        }

        if (delay_ms == 0) {
            return Decision{Verdict::Immediate, 0};
        }
        return Decision{Verdict::Delayed, delay_ms};
    }

}
