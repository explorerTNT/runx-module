/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stratosphere.hpp>
#include "runx_log.hpp"

/* Команды интерфейсов службы TLS, у которых в модуле нет своего обработчика.
   Библиотека и так передаёт такие запросы настоящей службе без изменений, но модуль их не видит.
   Заглушки пишут команду в лог и возвращают результат «передать запрос службе»: поведение то же,
   что и при отсутствии обработчика. Заглушки объявлены и для номеров, которых у службы может не быть:
   пока клиент их не подаёт, они ни на что не влияют.
   Имена методов написаны явно, а не собираются из номера: библиотека склеивает имя метода с суффиксом
   без раскрытия макросов. */

/* Команды интерфейса ISslService без обработчика. */
#define RUNX_PASSTHROUGH_METHODS_SERVICE(C, H) \
    AMS_SF_METHOD_INFO(C, H, 1, Result, Passthrough1, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 4, Result, Passthrough4, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 5, Result, Passthrough5, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 6, Result, Passthrough6, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 7, Result, Passthrough7, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 8, Result, Passthrough8, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 9, Result, Passthrough9, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Passthrough10, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 11, Result, Passthrough11, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 12, Result, Passthrough12, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 13, Result, Passthrough13, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Passthrough14, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 15, Result, Passthrough15, (), ())

/* Объявления заглушек в классе SslServiceImpl. */
#define RUNX_PASSTHROUGH_DECLARATIONS_SERVICE \
            Result Passthrough1(); \
            Result Passthrough4(); \
            Result Passthrough5(); \
            Result Passthrough6(); \
            Result Passthrough7(); \
            Result Passthrough8(); \
            Result Passthrough9(); \
            Result Passthrough10(); \
            Result Passthrough11(); \
            Result Passthrough12(); \
            Result Passthrough13(); \
            Result Passthrough14(); \
            Result Passthrough15();

/* Определения заглушек класса SslServiceImpl. */
#define RUNX_PASSTHROUGH_DEFINITIONS_SERVICE(CLASS) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 1) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 4) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 5) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 6) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 7) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 8) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 9) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 10) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 11) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 12) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 13) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 14) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "служба", 15)

/* Команды интерфейса ISslContext без обработчика. */
#define RUNX_PASSTHROUGH_METHODS_CONTEXT(C, H) \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Passthrough14, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 15, Result, Passthrough15, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 16, Result, Passthrough16, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 17, Result, Passthrough17, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 18, Result, Passthrough18, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 19, Result, Passthrough19, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 20, Result, Passthrough20, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 21, Result, Passthrough21, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 22, Result, Passthrough22, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 23, Result, Passthrough23, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 24, Result, Passthrough24, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 25, Result, Passthrough25, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 26, Result, Passthrough26, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 27, Result, Passthrough27, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 28, Result, Passthrough28, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 29, Result, Passthrough29, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 30, Result, Passthrough30, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 31, Result, Passthrough31, (), ())

/* Объявления заглушек в классе SslContextImpl. */
#define RUNX_PASSTHROUGH_DECLARATIONS_CONTEXT \
            Result Passthrough14(); \
            Result Passthrough15(); \
            Result Passthrough16(); \
            Result Passthrough17(); \
            Result Passthrough18(); \
            Result Passthrough19(); \
            Result Passthrough20(); \
            Result Passthrough21(); \
            Result Passthrough22(); \
            Result Passthrough23(); \
            Result Passthrough24(); \
            Result Passthrough25(); \
            Result Passthrough26(); \
            Result Passthrough27(); \
            Result Passthrough28(); \
            Result Passthrough29(); \
            Result Passthrough30(); \
            Result Passthrough31();

/* Определения заглушек класса SslContextImpl. */
#define RUNX_PASSTHROUGH_DEFINITIONS_CONTEXT(CLASS) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 14) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 15) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 16) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 17) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 18) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 19) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 20) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 21) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 22) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 23) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 24) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 25) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 26) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 27) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 28) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 29) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 30) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "контекст", 31)

/* Команды интерфейса ISslConnection без обработчика. */
#define RUNX_PASSTHROUGH_METHODS_CONNECTION(C, H) \
    AMS_SF_METHOD_INFO(C, H, 38, Result, Passthrough38, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 39, Result, Passthrough39, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 40, Result, Passthrough40, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 41, Result, Passthrough41, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 42, Result, Passthrough42, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 43, Result, Passthrough43, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 44, Result, Passthrough44, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 45, Result, Passthrough45, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 46, Result, Passthrough46, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 47, Result, Passthrough47, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 48, Result, Passthrough48, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 49, Result, Passthrough49, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 50, Result, Passthrough50, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 51, Result, Passthrough51, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 52, Result, Passthrough52, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 53, Result, Passthrough53, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 54, Result, Passthrough54, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 55, Result, Passthrough55, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 56, Result, Passthrough56, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 57, Result, Passthrough57, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 58, Result, Passthrough58, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 59, Result, Passthrough59, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 60, Result, Passthrough60, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 61, Result, Passthrough61, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 62, Result, Passthrough62, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 63, Result, Passthrough63, (), ())

/* Объявления заглушек в классе SslConnectionImpl. */
#define RUNX_PASSTHROUGH_DECLARATIONS_CONNECTION \
            Result Passthrough38(); \
            Result Passthrough39(); \
            Result Passthrough40(); \
            Result Passthrough41(); \
            Result Passthrough42(); \
            Result Passthrough43(); \
            Result Passthrough44(); \
            Result Passthrough45(); \
            Result Passthrough46(); \
            Result Passthrough47(); \
            Result Passthrough48(); \
            Result Passthrough49(); \
            Result Passthrough50(); \
            Result Passthrough51(); \
            Result Passthrough52(); \
            Result Passthrough53(); \
            Result Passthrough54(); \
            Result Passthrough55(); \
            Result Passthrough56(); \
            Result Passthrough57(); \
            Result Passthrough58(); \
            Result Passthrough59(); \
            Result Passthrough60(); \
            Result Passthrough61(); \
            Result Passthrough62(); \
            Result Passthrough63();

/* Определения заглушек класса SslConnectionImpl. */
#define RUNX_PASSTHROUGH_DEFINITIONS_CONNECTION(CLASS) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 38) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 39) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 40) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 41) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 42) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 43) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 44) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 45) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 46) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 47) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 48) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 49) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 50) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 51) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 52) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 53) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 54) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 55) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 56) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 57) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 58) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 59) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 60) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 61) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 62) \
    RUNX_PASSTHROUGH_METHOD(CLASS, "соединение", 63)

/* Тело одной заглушки: строка в лог, затем результат «передать запрос службе». */
#define RUNX_PASSTHROUGH_METHOD(CLASS, OBJECT, ID) Result CLASS::Passthrough##ID() { R_RETURN(ams::runx::TracePassthrough(m_client_info.program_id.value, OBJECT, ID)); }

