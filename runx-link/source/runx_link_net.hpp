/* Сеть: запрос к серверу RunX по HTTPS с полной проверкой сертификата.
   Так же ходит RunX Probe: соединение строит системная служба TLS, программа передаёт ей имя сервера,
   флаги проверки и дескриптор сокета. Проверка издателя, имени и срока сертификата включены всегда.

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
#include <string>

namespace runx::link {

    struct Server {
        char address[64]{};
        char name[256]{};
    };

    constexpr const char *DefaultAddress   = "91.199.147.209";
    constexpr const char *DefaultName      = "runx.91.199.147.209.sslip.io";
    constexpr const char *ServerConfigPath = "sdmc:/switch/runx-link/server.txt";
    constexpr const char *LinkPath         = "/runx/console-link";

    /* Читает сервер из необязательного файла из двух строк (адрес и имя), иначе берёт сервер RunX по умолчанию. */
    void LoadServer(Server &server);

    /* Отправляет POST и возвращает ответ целиком. Сокеты и служба TLS должны быть инициализированы.
       При неудаче пишет причину на русском в failure. Проверка сертификата не отключается никогда. */
    bool HttpsPost(const Server &server, const char *path, const char *body, std::string &response, std::string &failure);

}
