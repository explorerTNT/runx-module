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

Result runxAppletOpenLibraryAppletProxy_sfMitm(Service *s, u64 reserved, u64 client_pid, Handle process_handle,
                                               const void *attribute, size_t attribute_size, Service *out) {
    const struct {
        u64 reserved;
    } in = {reserved};

    return serviceMitmDispatchIn(s, 201, in, .in_send_pid = true,
                                 .override_pid = client_pid,
                                 .in_num_handles = 1, .in_handles = {process_handle},
                                 .buffer_attrs = {SfBufferAttr_In | SfBufferAttr_HipcMapAlias},
                                 .buffers = {{attribute, attribute_size}},
                                 .out_num_objects = 1, .out_objects = out);
}

Result runxAppletOpenLibraryAppletProxyWithoutAttribute_sfMitm(Service *s, u64 reserved, u64 client_pid, Handle process_handle, Service *out) {
    const struct {
        u64 reserved;
    } in = {reserved};

    return serviceMitmDispatchIn(s, 201, in, .in_send_pid = true,
                                 .override_pid = client_pid,
                                 .in_num_handles = 1, .in_handles = {process_handle},
                                 .out_num_objects = 1, .out_objects = out);
}

Result runxAppletOpenLibraryAppletSelfAccessor_sfMitm(Service *s, Service *out) {
    return serviceMitmDispatch(s, 20, .out_num_objects = 1, .out_objects = out);
}

Result runxAppletPopInData_sfMitm(Service *s, Service *out) {
    return serviceMitmDispatch(s, 0, .out_num_objects = 1, .out_objects = out);
}

Result runxAppletPopInteractiveInData_sfMitm(Service *s, Service *out) {
    return serviceMitmDispatch(s, 2, .out_num_objects = 1, .out_objects = out);
}

Result runxAppletPopExtraStorage_sfMitm(Service *s, Service *out) {
    return serviceMitmDispatch(s, 17, .out_num_objects = 1, .out_objects = out);
}

Result runxStorageOpen_sfMitm(Service *s, Service *out) {
    return serviceMitmDispatch(s, 0, .out_num_objects = 1, .out_objects = out);
}

Result runxStorageGetSize_sfMitm(Service *s, s64 *size) {
    return serviceMitmDispatchOut(s, 0, *size);
}

Result runxStorageWrite_sfMitm(Service *s, s64 offset, const void *buffer, size_t size) {
    const struct {
        s64 offset;
    } in = {offset};

    return serviceMitmDispatchIn(s, 10, in,
                                 .buffer_attrs = {SfBufferAttr_In | SfBufferAttr_HipcMapAlias},
                                 .buffers = {{buffer, size}});
}

Result runxStorageRead_sfMitm(Service *s, s64 offset, void *buffer, size_t size) {
    const struct {
        s64 offset;
    } in = {offset};

    return serviceMitmDispatchIn(s, 11, in,
                                 .buffer_attrs = {SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
                                 .buffers = {{buffer, size}});
}
