/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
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
#pragma once
#include <stddef.h>

namespace ams::runx::lease {

    /* Решение об аренде ничего не знает о платформе, поэтому его можно проверить на компьютере. */

    /* Наибольшее число загрузок, которое можно записать в файл аренды. */
    constexpr inline unsigned BootsMax = 255;

    enum class Verdict {
        Enabled,    /* Аренда разрешает работу: в файле число от 1 до 255. */
        Empty,      /* В файле нет содержимого. */
        NotANumber, /* Файл не является записью вида "число" или "число # комментарий". */
        TooLarge,   /* Число больше 255. */
        Exhausted,  /* В файле 0: аренда израсходована. */
    };

    struct Decision {
        Verdict verdict;
        unsigned boots; /* Число загрузок, на которое выдана аренда, включая текущую. Заполнено только для Enabled. */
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

    /* Разбирает содержимое файла аренды и решает, включаться ли в этой загрузке.
       Допускаются пробелы по краям, метка BOM в начале файла, комментарий от решётки до конца строки и пустые строки.
       Всё остальное считается повреждением файла: модуль включается только по безусловному числу. */
    constexpr inline Decision Decide(const char *data, size_t size) {
        size_t pos = 0;

        /* Файл в кодировке UTF-8 может начинаться с метки BOM. Метка не является частью числа. */
        if (size >= 3 &&
            static_cast<unsigned char>(data[0]) == 0xEF &&
            static_cast<unsigned char>(data[1]) == 0xBB &&
            static_cast<unsigned char>(data[2]) == 0xBF) {
            pos = 3;
        }

        pos = impl::SkipBlank(data, size, pos);
        if (pos >= size) {
            return Decision{Verdict::Empty, 0};
        }

        /* Число записывается десятичными цифрами без знака. Сумма не растёт выше 255, поэтому не переполняется. */
        unsigned boots = 0;
        size_t digits = 0;
        while (pos < size && impl::IsDigit(data[pos])) {
            if (boots <= BootsMax) {
                boots = boots * 10 + static_cast<unsigned>(data[pos] - '0');
            }
            pos++;
            digits++;
        }

        if (digits == 0) {
            return Decision{Verdict::NotANumber, 0};
        }
        if (boots > BootsMax) {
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

        if (boots == 0) {
            return Decision{Verdict::Exhausted, 0};
        }
        return Decision{Verdict::Enabled, boots};
    }

    /* Включаться можно только по выданной аренде. */
    constexpr inline bool IsEnabled(const Decision &decision) {
        return decision.verdict == Verdict::Enabled;
    }

}
