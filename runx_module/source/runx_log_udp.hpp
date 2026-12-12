/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
 * PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <vapours.hpp>

namespace ams::runx::udp_log {

    /* Вывод лога по UDP: одна строка одним датаграммой UTF-8 на адрес из log-target.txt.
       Отправкой занимается только поток журнала, поэтому блокировки не нужны. Load и Disable вызываются
       до старта потока журнала. */

    enum class SendResult {
        Sent,     /* Датаграмма отправлена. */
        NotReady, /* Сеть ещё не готова: строка по UDP не уходит, следующая попытка через две секунды. */
        Failed,   /* Неудачи идут уже минуту: вывод по UDP выключен, причина доступна через GetFailureReason. */
    };

    /* Читает atmosphere/config/runx-module/log-target.txt: одна строка вида IPv4:порт, комментарии
       с решёткой и пустые строки игнорируются. Если файла нет или он некорректен, вывод по UDP выключен.
       О некорректном файле пишется строка в лог. */
    void Load();

    /* Выключает вывод по UDP до конца работы модуля. */
    void Disable();

    bool IsEnabled();

    /* Причина, по которой вывод выключился. Имеет смысл после Send с результатом Failed. */
    const char *GetFailureReason();

    /* Отправляет строку одним датаграммой. Сокеты инициализируются здесь, в потоке журнала, а не на пути
       запроса: при старте модуля сеть может быть ещё не готова. После неудачи следующая попытка не раньше
       чем через две секунды. Если неудачи длятся минуту без единого успеха, вывод выключается.
       Сокет неблокирующий, поэтому отправка не ждёт и не задерживает запись в файл. */
    SendResult Send(const char *line, size_t length);

    /* Закрывает сокет. */
    void Finalize();
}
