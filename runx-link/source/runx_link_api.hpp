/* Обмен с маршрутом привязки сервера RunX: сборка запроса и разбор ответа.
   Состав запроса и ответа описан в репозитории сервера, маршрут POST /runx/console-link.
   Код не зависит от платформы и проверяется на компьютере: tests/runx_link_api_test.cpp,
   запуск tools/test-runx-link.sh. Сам запрос по HTTPS делает runx_link_net.

   Copyright (c) 2026 RunX Network contributors

   This program is free software; you can redistribute it and/or modify it
   under the terms and conditions of the GNU General Public License,
   version 2, as published by the Free Software Foundation.

   This program is distributed in the hope that it will be useful, but WITHOUT
   ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
   FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
   more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace runx::link {

    enum class Intent : std::uint8_t {
        Login,
        Register,
    };

    /* Пределы полей: больше сервер всё равно не принимает. */
    constexpr size_t NicknameLengthMax  = 64;
    constexpr size_t PasswordLengthMax  = 512;
    constexpr size_t ResponseLengthMax  = 16 * 1024;

    /* Ответ сервера: код привязки и ник при успехе, сообщение при отказе. */
    struct Reply {
        bool        granted = false;
        std::string code;
        std::string nickname;
        std::string error;
    };

    /* Итог запроса: успех либо причина на русском для показа на экране. */
    struct Outcome {
        bool        ok = false;
        Reply       reply;
        std::string failure;
    };

    /* Собирает тело запроса JSON. Кавычки, обратная косая черта и управляющие знаки экранируются,
       остальные знаки UTF-8 проходят как есть. Возвращает false, если поле длиннее предела. */
    bool BuildRequest(
        Intent intent, std::string_view nickname, std::string_view password, std::string_view password_repeat, std::string &out);

    /* Разбирает тело ответа. Возвращает false, если в теле нет ни кода, ни сообщения об ошибке. */
    bool ParseReply(std::string_view body, Reply &reply);

    /* Выделяет из ответа HTTP статус и тело. Понимает Content-Length и chunked. */
    bool ParseHttpResponse(std::string_view response, int &status, std::string &body);

    /* Превращает статус и тело в итог: 200 с кодом это успех, иначе сообщение сервера или причина. */
    Outcome Interpret(int status, const std::string &body);

}
