/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

/* Код привязки RunX: файл atmosphere/config/runx-module/link-code.txt. Пока код задан, браузер привязки
   отвечает вызывающему успехом с этим кодом в адресе возврата (модуль заменяет ответ апплета при передаче
   блока), а сервер RunX принимает код на обмене кода сессии. Код выдаётся сервером подписанным токеном
   в компактной записи (три части base64url через точку, несколько сотен знаков): процесс аккаунтов
   отвергает текстовый код локально, ошибкой 2124-3122, и в сеть не идёт (проверка 0.2.17).
   Разбор не зависит от платформы и проверяется на компьютере: tests/link_code_test.cpp, запуск
   tools/test-link-code.sh. Чтение файла с карты памяти живёт в runx_link_code_file.hpp. */

namespace ams::runx::link_code {

    /* Наибольшая длина кода: подписанный токен сервера занимает несколько сотен знаков. */
    constexpr size_t CodeLengthMax = 768;

    /* Код привязки: есть ли он, длина и текст с нулём в конце. */
    struct Code {
        bool  present;
        size_t length;
        char  text[CodeLengthMax + 1];
    };

    enum class Verdict {
        None,     /* Кода в файле нет: пусто или только пробельные знаки. */
        Accepted, /* Код принят. */
        Invalid,  /* Файл не разобран. */
    };

    struct Decision {
        Verdict verdict;
        size_t length;     /* Длина принятого кода. */
        size_t bad_offset; /* Смещение первого недопустимого знака или позиции, где код слишком длинный. */
    };

    constexpr inline bool IsSpaceChar(char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
    }

    /* Знаки, которые переносятся в адрес возврата без кодирования: латиница, цифры, дефис, подчёркивание,
       точка, тильда. */
    constexpr inline bool IsCodeChar(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '-' || c == '_' || c == '.' || c == '~';
    }

    /* Разбирает содержимое файла: одна строка с кодом. Пробельные знаки в начале и в конце допускаются.
       Всё прочее не разбирается: знак вне списка, пробел внутри кода, текст на второй строке, код длиннее
       CodeLengthMax. При Accepted код копируется в out (не меньше CodeLengthMax + 1 байт) и завершается нулём.
       В остальных случаях out не меняется. */
    inline Decision Parse(const char *text, size_t size, char *out) {
        Decision decision{Verdict::None, 0, 0};

        size_t start = 0;
        while (start < size && IsSpaceChar(text[start])) {
            start++;
        }

        size_t end = start;
        while (end < size && IsCodeChar(text[end])) {
            end++;
        }

        if (end == start) {
            for (size_t index = start; index < size; index++) {
                if (!IsSpaceChar(text[index])) {
                    decision.verdict    = Verdict::Invalid;
                    decision.bad_offset = index;
                    return decision;
                }
            }
            return decision;
        }

        if (end - start > CodeLengthMax) {
            decision.verdict    = Verdict::Invalid;
            decision.bad_offset = start + CodeLengthMax;
            return decision;
        }

        for (size_t index = end; index < size; index++) {
            if (!IsSpaceChar(text[index])) {
                decision.verdict    = Verdict::Invalid;
                decision.bad_offset = index;
                return decision;
            }
        }

        for (size_t index = 0; index < end - start; index++) {
            out[index] = text[start + index];
        }
        out[end - start] = '\0';

        decision.verdict = Verdict::Accepted;
        decision.length  = end - start;
        return decision;
    }

}
