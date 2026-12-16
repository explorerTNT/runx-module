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
#include <vapours.hpp>

namespace ams::runx {

    /* Запас объектов доменов у менеджера серверов. Объект настоящей службы ставится в ответ под тем же
       идентификатором, под которым он существует у настоящей службы, поэтому обёртка принимает только
       идентификаторы меньше этого числа: для большего в библиотеке нет записи, и она завершает процесс. */
    constexpr u32 DomainObjectsMax = 0x100;

}
