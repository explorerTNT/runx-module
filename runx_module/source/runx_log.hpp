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

namespace ams::runx {

    /* Готовит журнал: открывает файл лога на карте памяти, читает адрес для вывода по UDP и запускает поток журнала.
       Буфер лога работает с момента запуска модуля, поэтому строки, написанные до этого вызова, не теряются.
       Если файл открыть не удалось, файловый лог выключен до конца работы модуля. */
    void InitializeLog();

    /* Останавливает поток журнала: он сбрасывает остаток буфера на карту памяти, после чего файл закрывается.
       Вызывается при выходе из Main. */
    void FinalizeLog();

    /* Просит поток журнала сбросить остаток буфера на карту памяти и завершиться, ждёт не дольше timeout.
       Предназначен предохранителю: после вызова процесс завершается, и ожидание обязано быть ограниченным.
       Возвращает true, только если поток журнала уже закончил работу. */
    bool StopLogThread(TimeSpan timeout);

    /* Кладёт в лог строку с временем с момента запуска консоли. Можно вызывать из нескольких потоков.
       Строка только форматируется и копируется в кольцевой буфер в памяти: карта памяти и сеть не ждут.
       Из буфера строку вынимает поток журнала. Если буфер полон, строка теряется, а в лог позже пишется
       число потерянных строк. Когда журнал остановлен или поток журнала не создался, строка уходит
       только в системный канал отладки. */
    void LogLine(const char *format, ...) __attribute__((format(printf, 1, 2)));

    /* Пишет решение «перехватывать ли клиента» службы с именем service_name. Строка пишется, только если решение
       положительное либо клиент является игрой: отказы системным процессам в лог не попадают, чтобы не заполнять
       его при загрузке консоли. */
    void LogMitmDecision(const char *service_name, u64 program_id, bool should_mitm);

    /* Подробный режим: LogMitmDecision пишет каждое решение, включая отказы системным процессам. */
    void SetLogAllMitmDecisions(bool enabled);

    /* Трассировка команд: TraceCommand пишет название каждой команды, которую клиент подаёт объектам модуля.
       Включается диагностическим файлом log-commands.flag. */
    void SetLogCommands(bool enabled);
    void TraceCommand(u64 program_id, const char *object, const char *command);

    /* true, когда включена трассировка команд (log-commands.flag). */
    bool IsCommandTraceEnabled();

    /* Пишет в лог команду, у которой в модуле нет обработчика, и возвращает результат, по которому библиотека
       передаёт запрос настоящей службе без изменений. Это то же поведение, что и при отсутствии обработчика. */
    Result TracePassthrough(u64 program_id, const char *object, u32 command);

    /* Дописывает строку вида "Процесс <идентификатор>, имя <имя>: <пояснение>". */
    void LogConnectionLine(u64 program_id, const char *host, const char *format, ...) __attribute__((format(printf, 3, 4)));

    /* Готовит текст к записи в лог: непечатаемые символы заменяются на "?", чтобы текст занимал одну строку. */
    void CopyForLog(char *dst, size_t dst_size, const char *src, size_t src_size);
}
