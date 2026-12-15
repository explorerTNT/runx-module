/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General
 * Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <vapours.hpp>

namespace ams::runx::limits_diag {

    /* Диагностика лимитов. Отдельный поток периодически пишет в лог расход и предел ресурсов групп процессов:
       памяти, потоков, событий, памяти transfer и сеансов. Значения выдаёт pmdmnt:dmnt расширением Atmosphere.
       По этим строкам видно, какой общий ресурс система исчерпала, когда системный процесс завершается
       с ошибкой 2001-0132. Поток не лежит на пути обработки запросов, его неудачи меняют только состав лога. */

    /* Создаёт и запускает диагностический поток. При неудаче возвращается ошибка, работа модуля не меняется. */
    Result Start();

    /* Просит диагностический поток завершиться и ждёт его. Если поток не запускался, ничего не делает. */
    void Stop();
}
