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
#include <stratosphere.hpp>
#include "runx_link_code.hpp"

namespace ams::runx::link_code {

    /* Код привязки текущей загрузки. */
    extern Code g_link_code;

    /* Читает файл с карты памяти при запуске модуля, до цикла обслуживания: на пути запроса нет обращений
       к карте. Файла нет, файл пуст или не разобран: код считается незаданным, в журнал пишется причина. */
    void Load();

}
