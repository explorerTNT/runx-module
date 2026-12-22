/* Системная клавиатура консоли: ввод ника и пароля.
   Клавиатура это библиотечный апплет, она открывается поверх программы и возвращает текст.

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
#include <string>

namespace runx::link {

    struct KeyboardText {
        const char *header;   /* заголовок */
        const char *sub;      /* пояснение под заголовком */
        const char *guide;    /* подсказка в поле, пока оно пусто */
    };

    /* Открывает клавиатуру и записывает введённый текст в value. Для пароля текст скрыт,
       подсказки словаря выключены, чтобы пароль не попал в словарь консоли.
       Возвращает true, только если пользователь подтвердил непустой текст. */
    bool AskText(const KeyboardText &text, std::string &value, size_t max_length, bool password);

}
