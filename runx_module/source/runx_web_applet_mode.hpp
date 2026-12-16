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

/* Режимы обработки данных запуска веб-апплета и их последовательность по запускам апплета.
   Без зависимостей от платформы: проверяется обычным компилятором.
   Последовательность читается один раз при запуске модуля из web-applet-mode.txt, чтобы проверить
   на консоли несколько вариантов в одной загрузке: каждый следующий запуск апплета берёт следующий
   режим, после конца последовательности повторяется последний. */

#include <stddef.h>
#include <stdint.h>

namespace ams::runx {
namespace web_applet_mode {

    /* Не больше стольких режимов в последовательности. */
    constexpr size_t ModesMax = 8;

    enum class Mode : uint8_t {
        ReplaceHost      = 0, /* Замена имени сервера в адресе страницы (сборка 0.2.9). */
        Whitelist        = 1, /* То же и запись списка разрешённых адресов (тип 0xA) с именем RunX. */
        WhitelistWebKind = 2, /* То же, и вид апплета меняется на «общая страница» (5): по открытому описанию список из блока предусмотрен только для него. */
    };

    constexpr Mode ModeMax = Mode::WhitelistWebKind;

    struct Sequence {
        size_t count; /* 0: только замена имени. */
        Mode modes[ModesMax];
    };

    constexpr inline const char *Name(Mode mode) {
        switch (mode) {
            case Mode::ReplaceHost:      return "замена имени";
            case Mode::Whitelist:        return "замена имени и список разрешённых адресов";
            case Mode::WhitelistWebKind: return "замена имени, список разрешённых адресов и вид «общая страница»";
        }
        return "";
    }

    /* Режим запуска апплета с номером launch, считая с нуля. */
    constexpr inline Mode For(const Sequence &sequence, size_t launch) {
        if (sequence.count == 0) {
            return Mode::ReplaceHost;
        }
        return sequence.modes[launch < sequence.count ? launch : sequence.count - 1];
    }

    constexpr inline bool IsSpace(char symbol) {
        return symbol == ' ' || symbol == '\t' || symbol == '\r' || symbol == '\n';
    }

    /* Разбирает последовательность: числа от 0 до 2, разделённые пробелами и переводами строк,
       строка с # до конца строки пропускается. Возвращает false, если встретилось иное
       или режимов больше лимита: тогда последовательность не используется. */
    inline bool Parse(const char *data, size_t size, Sequence *out) {
        *out = Sequence{};
        if (data == nullptr) {
            return true;
        }

        size_t index = 0;
        while (index < size) {
            const char symbol = data[index];
            if (IsSpace(symbol)) {
                index++;
                continue;
            }
            if (symbol == '#') {
                while (index < size && data[index] != '\n') {
                    index++;
                }
                continue;
            }
            if (symbol < '0' || symbol > '0' + static_cast<char>(ModeMax) || out->count >= ModesMax) {
                return false;
            }
            out->modes[out->count++] = static_cast<Mode>(symbol - '0');
            index++;

            /* За числом идёт разделитель, комментарий или конец файла. */
            if (index < size && !IsSpace(data[index]) && data[index] != '#') {
                return false;
            }
        }
        return true;
    }

}
}
