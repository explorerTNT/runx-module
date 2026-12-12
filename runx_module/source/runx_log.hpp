/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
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
#include <vapours.hpp>

namespace ams::runx {

    /* Открывает файл лога на карте памяти и направляет в него сообщения AMS_LOG.
       Если запись в файл не удалась, файловый лог отключается до конца работы модуля,
       и об этом печатается одна строка через AMS_LOG. */
    void InitializeLog();
    void FinalizeLog();

    /* Дописывает в лог строку с временем с момента запуска консоли. Можно вызывать из нескольких потоков.
       Когда файловый лог отключён, строка никуда не записывается, кроме системного канала отладки. */
    void LogLine(const char *format, ...) __attribute__((format(printf, 1, 2)));

    /* Дописывает строку вида "Процесс <идентификатор>, имя <имя>: <пояснение>". */
    void LogConnectionLine(u64 program_id, const char *host, const char *format, ...) __attribute__((format(printf, 3, 4)));

    /* Готовит текст к записи в лог: непечатаемые символы заменяются на "?", чтобы текст занимал одну строку. */
    void CopyForLog(char *dst, size_t dst_size, const char *src, size_t src_size);
}
