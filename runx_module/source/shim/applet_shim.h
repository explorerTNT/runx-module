/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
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
#include <switch/sf/service.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Обёртки команд менеджера апплетов, которые модуль передаёт настоящей службе от имени клиента.
   Остальные команды библиотека передаёт сама. Номера команд по открытому описанию служб. */

/* appletAE, команда 201: открывает прокси библиотечного апплета. От клиента передаются его описатель
   процесса и атрибут апплета, идентификатор процесса подменяется на идентификатор клиента. Слово данных
   запроса уходит нулевым: настоящая служба подставляет в него идентификатор процесса из заголовка. */
Result runxAppletOpenLibraryAppletProxy_sfMitm(Service *s, u64 client_pid, Handle process_handle,
                                               const void *attribute, size_t attribute_size, Service *out);

/* Та же команда без атрибута апплета: так её подают программы текущих версий системы. */
Result runxAppletOpenLibraryAppletProxyWithoutAttribute_sfMitm(Service *s, u64 client_pid, Handle process_handle, Service *out);

/* Прокси библиотечного апплета, команда 20: открывает собственный доступ апплета. */
Result runxAppletOpenLibraryAppletSelfAccessor_sfMitm(Service *s, Service *out);

/* Собственный доступ апплета: забрать блок данных. Команды 0, 2 и 17. */
Result runxAppletPopInData_sfMitm(Service *s, Service *out);
Result runxAppletPopInteractiveInData_sfMitm(Service *s, Service *out);
Result runxAppletPopExtraStorage_sfMitm(Service *s, Service *out);

/* Блок данных, команда 0: открыть доступ к содержимому. */
Result runxStorageOpen_sfMitm(Service *s, Service *out);

/* Доступ к блоку: размер, запись, чтение. Команды 0, 10 и 11. Буфер записи и чтения передаётся отображаемым:
   настоящая служба объявляет нулевой размер буфера типа «указатель» и такие буферы не принимает. */
Result runxStorageGetSize_sfMitm(Service *s, s64 *size);
Result runxStorageWrite_sfMitm(Service *s, s64 offset, const void *buffer, size_t size);
Result runxStorageRead_sfMitm(Service *s, s64 offset, void *buffer, size_t size);

#ifdef __cplusplus
}
#endif
