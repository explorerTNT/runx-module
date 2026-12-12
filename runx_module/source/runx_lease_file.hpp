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
#include <stratosphere.hpp>
#include "runx_lease.hpp"

namespace ams::runx {

    /* Читает файл аренды enable.txt с карты памяти и принимает решение об аренде.
       Ошибка означает, что файл не читается. Отсутствие файла тоже ошибка: fs::ResultPathNotFound. */
    Result ReadEnableFile(lease::Decision *out);

    /* Записывает в файл аренды новое число загрузок. Успех означает, что новое значение записано на карту памяти
       и проверено чтением. При любой ошибке модуль не включается. */
    Result WriteEnableFile(unsigned boots);
}
