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
#include "applet_shim.h"
#include <stratosphere/sf/sf_mitm_dispatch.h>

/* Закрытие доступа к блоку: команда 1 без аргументов. */
Result runxAccessorClose_sfMitm(Service *s) {
    return serviceMitmDispatch(s, 1);
}

Result runxStorageOpen_sfMitm(Service *storage, Service *accessor) {
    return serviceMitmDispatch(storage, 0,
                               .out_num_objects = 1,
                               .out_objects = accessor);
}

Result runxCreatorCreateStorage_sfMitm(Service *creator, s64 size, Service *storage) {
    const struct {
        s64 size;
    } in = {size};

    return serviceMitmDispatchIn(creator, 10, in,
                                 .out_num_objects = 1,
                                 .out_objects = storage);
}

Result runxPushOutData_sfMitm(Service *self_accessor, const Service *storage) {
    return serviceMitmDispatch(self_accessor, 1,
                               .in_num_objects = 1,
                               .in_objects = {storage});
}

Result runxStorageGetSize_sfMitm(Service *s, s64 *size) {
    return serviceMitmDispatchOut(s, 0, *size);
}

Result runxStorageWrite_sfMitm(Service *s, s64 offset, const void *buffer, size_t size) {
    const struct {
        s64 offset;
    } in = {offset};

    return serviceMitmDispatchIn(s, 10, in,
                                 .buffer_attrs = {SfBufferAttr_In | SfBufferAttr_HipcAutoSelect},
                                 .buffers = {{buffer, size}});
}

Result runxStorageRead_sfMitm(Service *s, s64 offset, void *buffer, size_t size) {
    const struct {
        s64 offset;
    } in = {offset};

    return serviceMitmDispatchIn(s, 11, in,
                                 .buffer_attrs = {SfBufferAttr_Out | SfBufferAttr_HipcAutoSelect},
                                 .buffers = {{buffer, size}});
}
