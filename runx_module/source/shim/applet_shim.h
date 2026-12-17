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

/* Обёртки команд менеджера апплетов, которые модуль передаёт настоящей службе от своего имени: чтение,
   запись и размер блока данных. Остальные команды обёртки передают настоящей службе исходный запрос
   клиента без изменений. Номера команд по открытому описанию служб. */

/* Доступ к блоку: размер, запись, чтение. Команды 0, 10 и 11. Запись и чтение объявлены с авторасбором вида
   буфера: в запросе всегда есть поле размера буфера, а вид выбирается по размеру буфера службы. Настоящая
   служба объявляет нулевой размер буфера типа «указатель», поэтому libnx выбирает отображаемый буфер и
   пишет в поле размера ноль. Простой отображаемый буфер без поля размера служба не принимает: в сборке 0.2.7
   первое чтение блока закончилось отказом, и браузер упал. */
/* Закрытие доступа к блоку (команда 1): модулю нужно закрыть доступ, который он держит открытым. */
Result runxAccessorClose_sfMitm(Service *s);

/* Собственные запросы модуля к настоящим объектам апплета, когда модуль готовит ответ вместо апплета:
   открытие доступа к блоку (команда 0 блока, ответ объект), создание блока у создателя апплетов (команда 10,
   размер 64 бита, ответ объект) и передача блока ответа собственным доступом (команда 1 с объектом входа). */
Result runxStorageOpen_sfMitm(Service *storage, Service *accessor);
Result runxCreatorCreateStorage_sfMitm(Service *creator, s64 size, Service *storage);
Result runxPushOutData_sfMitm(Service *self_accessor, const Service *storage);

Result runxStorageGetSize_sfMitm(Service *s, s64 *size);
Result runxStorageWrite_sfMitm(Service *s, s64 offset, const void *buffer, size_t size);
Result runxStorageRead_sfMitm(Service *s, s64 offset, void *buffer, size_t size);

#ifdef __cplusplus
}
#endif
