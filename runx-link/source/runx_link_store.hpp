/* Файлы на карте памяти: запись кода привязки для модуля и чтение его журнала.
   Код пишется через временный файл и переименование, чтобы модуль не увидел недописанный файл.
   Журнал модуля читается, чтобы показать, включён ли модуль в этой загрузке, и убедиться,
   что он подхватил код без перезагрузки.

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

    constexpr const char *CodeDirectory = "sdmc:/atmosphere/config/runx-module";
    constexpr const char *CodePath      = "sdmc:/atmosphere/config/runx-module/link-code.txt";

    struct ModuleState {
        bool        found   = false;   /* в журнале есть запись о запуске модуля */
        bool        enabled = false;   /* модуль перехватывает в текущей загрузке */
        std::string version;           /* например 0.2.21 */

        /* Умеет ли эта сборка перечитывать код без перезагрузки. */
        bool Refreshes() const;
    };

    /* Читает состояние модуля по последней записи о запуске в его журнале. */
    ModuleState ReadModuleState();

    /* Записывает код одной строкой с переводом на конце. При неудаче пишет причину. */
    bool WriteCode(const std::string &code, std::string &failure);

    /* Ждёт до timeout_ms, пока в журнале модуля не появится новая запись о перечитывании кода. */
    bool WaitForCodePickup(int timeout_ms);

}
