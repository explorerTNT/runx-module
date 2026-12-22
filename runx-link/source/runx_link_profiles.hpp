/* Профили консоли: список локальных пользователей с никами, чтобы подсказать, какой профиль
   выбирать в настройках. Только чтение через службу аккаунтов, ничего не меняет.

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
#include <switch.h>

#include <string>
#include <vector>

namespace runx::link {

    struct Profile {
        AccountUid   uid{};
        std::string  nickname;
    };

    /* Возвращает профили консоли. При отказе службы аккаунтов список пуст. */
    std::vector<Profile> ListProfiles();

}
