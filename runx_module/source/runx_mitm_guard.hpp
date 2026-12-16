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

namespace ams::runx {

    /* Службы, которые модуль перехватывает. */
    constexpr inline sm::ServiceName MitmSslServiceName       = sm::ServiceName::Encode("ssl");
    constexpr inline sm::ServiceName MitmSslSystemServiceName = sm::ServiceName::Encode("ssl:s");

    /* Служба менеджера апплетов: перехватывается только для веб-апплета и только по флагу web-applet.flag. */
    constexpr inline sm::ServiceName MitmAppletServiceName     = sm::ServiceName::Encode("appletAE");

    /* Служба ssl:s появилась в системном ПО 15.0.0, на более старых версиях её нет. */
    bool HasSystemMitmService();

    /* Итог снятия предварительных объявлений перехвата. Такие объявления делает boot2 по mitm.lst. */
    struct FutureMitmClearReport {
        Result results[2]; /* Результат для ssl и ssl:s. Успех значит, что объявление снято либо его и не было. */
        bool pending[2];   /* Служба ещё не зарегистрирована в sm, её объявление могло остаться. */
    };

    /* Время повторения снятия объявлений: при запуске модуля и перед выходом без перехвата. Перед выходом
       запас велик: если модуль аварийно завершился между объявлением и регистрацией и был запущен заново,
       снятие обязано дождаться появления службы в sm, иначе её клиенты ждали бы до конца загрузки. */
    constexpr inline TimeSpan InitClearBudget = TimeSpan::FromSeconds(2);
    constexpr inline TimeSpan ExitClearBudget = TimeSpan::FromSeconds(30);

    /* Снимает предварительные объявления обеих служб. Повторяет попытку, пока какая-то из служб не зарегистрирована
       в sm, но не дольше retry_budget. Ошибки не прерывают работу модуля, они попадают в отчёт. */
    FutureMitmClearReport ClearFutureMitmDeclarations(TimeSpan retry_budget);

    /* Пишет итог снятия объявлений в лог. Успешный итог пишется только при log_success, равном true. */
    void LogFutureMitmClearReport(const FutureMitmClearReport &report, bool log_success);

    /* Объявляет перехват обеих служб заранее, сразу после чтения аренды, раньше, чем службы появятся в sm.
       Пока объявление стоит, диспетчер служб не отдаёт клиентам сеанс: они ждут, пока модуль зарегистрирует
       перехват (сеанс достаётся модулю) или снимет объявление (сеанс достаётся настоящей службе). Без такого
       объявления процессы, обратившиеся к службам на 14-21-й секундах загрузки, получают прямой сеанс настоящей
       службы и держат его до конца работы: для них перехват не действует всю загрузку.
       Объявление ставится только после списания аренды и только без отсрочки активации. Тогда его снимают
       выход без перехвата, отказ регистрации и предохранитель. */
    Result DeclareFutureMitms();

    /* Предохранитель: поток-сторож. */

    /* Время с момента запуска модуля, за которое основной поток должен войти в цикл обслуживания.
       Запас больше времени ожидания службы ssl: пока модуль ждёт службу, клиенты работают с ней напрямую,
       и задержка предохранителя ничему не вредит. */
    constexpr inline TimeSpan WatchdogTimeout = TimeSpan::FromSeconds(60);

    /* Отмечает момент, от которого предохранитель отсчитывает срок. Первая строка InitializeSystemModule.
       Вызывается повторно перед отложенной регистрацией перехвата: пока модуль ждёт, перехвата нет,
       и откатывать нечего. */
    void MarkModuleStart();

    /* Запускает сторожа. Если основной поток не войдёт в цикл обслуживания за WatchdogTimeout с момента запуска
       модуля, сторож снимет перехват обеих служб и их предварительные объявления, запишет строку в лог и завершит
       процесс. После этого новые подключения идут к настоящей службе. Сторож зависит только от sm и не обращается
       к файловой системе, пока перехват не снят.
       Второй вызов допустим после отложенной активации: тогда запускается ещё один сторож со своим сроком. */
    Result StartWatchdog();

    /* Сообщает сторожу, что основной поток вошёл в цикл обслуживания. */
    void NotifyServiceLoopEntered();

    /* Останавливает запущенных сторожей и ждёт, пока они закончат. Вызывается при выходе из Main и перед
       отсрочкой активации: дальше основной поток разбирает лог, sm и кучу файловой системы, а сторож ими пользуется.
       Если сторож уже сработал, он завершит процесс сам. */
    void StopWatchdog();

    /* Регистрация перехвата идёт под общей с сторожем блокировкой. Сторож не снимет перехват посреди регистрации,
       а основной поток не зарегистрирует перехват после того, как сторож его снял.
       Возвращает false, если сторож уже сработал: тогда перехват регистрировать нельзя. */
    bool LockMitmRegistration();
    void UnlockMitmRegistration();
}
