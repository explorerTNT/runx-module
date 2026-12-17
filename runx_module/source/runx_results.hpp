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

R_DEFINE_NAMESPACE_RESULT_MODULE(ams::runx, 501);

namespace ams::runx {

    /* Модуль не передал запрос службе TLS: имя сервера запрещено правилами. */
    R_DEFINE_ERROR_RESULT(HostNameBlocked, 1);

    /* После записи файл аренды содержит не то, что было в него записано. */
    R_DEFINE_ERROR_RESULT(EnableFileUnverified, 2);

    /* Ответ апплета не похож на список записей или не прочитался: модуль не подменяет то, чего не понял. */
    R_DEFINE_ERROR_RESULT(AppletReplyNotRecognized, 3);

    /* Результат ssl 123-204 (ResultIoWouldBlock): в неблокирующем режиме служба ждёт данные, итога рукопожатия ещё нет. */
    constexpr inline Result SslResultIoWouldBlock = ::ams::result::impl::ResultTraits::MakeValue(123, 204);

    constexpr inline bool IsIoWouldBlock(Result result) {
        return result.GetValue() == SslResultIoWouldBlock.GetValue();
    }
}
