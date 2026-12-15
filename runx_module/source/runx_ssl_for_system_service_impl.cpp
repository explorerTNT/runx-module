/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * Copyright (c) Mary Guillemard <mary@mary.zone>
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
#include "runx_ssl_for_system_service_impl.hpp"
#include "runx_log.hpp"
#include "shim/ssl_shim.h"
#include <stratosphere.hpp>

namespace ams::ssl::sf::impl {

#define RUNX_TRACE(COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, "служба", COMMAND)
Result SslServiceForSystemImpl::CreateContext(const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContext>> out) {
    RUNX_TRACE("CreateContext");
    /* Контекст всегда проходит через модуль: иначе модуль не увидит соединения этого процесса. */
    Service out_tmp;
    R_TRY(sslsCreateContext_sfMitm(m_forward_service.get(), static_cast<u32>(version), static_cast<u64>(client_pid.GetValue()), static_cast<u64>(client_pid.GetValue()), std::addressof(out_tmp)));

    const ams::sf::cmif::DomainObjectId target_object_id{serviceGetObjectId(std::addressof(out_tmp))};

    out.SetValue(
        ams::sf::CreateSharedObjectEmplaced<ISslContext, SslContextImpl>(
            std::make_unique<::Service>(out_tmp), m_client_info),
        target_object_id);

    R_SUCCEED();
}

Result SslServiceForSystemImpl::GetCertificates(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> certificates_count, const ams::sf::OutBuffer &certificates) {
    /* Запрос передаётся службе без изменений: модуль не меняет список сертификатов. */
    AMS_UNUSED(ids, certificates_count, certificates);
    R_RETURN(sm::mitm::ResultShouldForwardToSession());
}

Result SslServiceForSystemImpl::CreateContextForSystem(const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContextForSystem>> out) {
    RUNX_TRACE("CreateContextForSystem");
    /* Контекст всегда проходит через модуль: иначе модуль не увидит соединения этого процесса. */
    Service out_tmp;
    R_TRY(sslsCreateContextForSystem_sfMitm(m_forward_service.get(), static_cast<u32>(version), static_cast<u64>(client_pid.GetValue()), static_cast<u64>(client_pid.GetValue()), std::addressof(out_tmp)));

    const ams::sf::cmif::DomainObjectId target_object_id{serviceGetObjectId(std::addressof(out_tmp))};

    out.SetValue(
        ams::sf::CreateSharedObjectEmplaced<ISslContextForSystem, SslContextForSystemImpl>(
            std::make_unique<::Service>(out_tmp), m_client_info),
        target_object_id);

    R_SUCCEED();
}

} // namespace ams::ssl::sf::impl
