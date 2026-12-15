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
#include "runx_ssl_service_impl.hpp"
#include "shim/ssl_shim.h"
#include <stratosphere.hpp>

/* Трассировка команд включается файлом log-commands.flag. Пока она выключена, макрос сводится к одной проверке флага. */
#define RUNX_TRACE(COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, "служба", COMMAND)

namespace ams::ssl::sf::impl {
Result SslServiceImpl::CreateContext(const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContext>> out) {
    RUNX_TRACE("CreateContext");
    /* Контекст всегда проходит через модуль: иначе модуль не увидит соединения этого процесса. */
    Service out_tmp;
    const Result create_result = sslCreateContext_sfMitm(m_forward_service.get(), static_cast<u32>(version), static_cast<u64>(client_pid.GetValue()), static_cast<u64>(client_pid.GetValue()), std::addressof(out_tmp));
    if (R_FAILED(create_result)) {
        ams::runx::LogLine("Процесс %016lx: настоящая служба не создала контекст, ошибка %u-%u",
                           static_cast<unsigned long>(m_client_info.program_id.value), static_cast<unsigned>(create_result.GetModule()), static_cast<unsigned>(create_result.GetDescription()));
    }
    R_TRY(create_result);

    const ams::sf::cmif::DomainObjectId target_object_id{serviceGetObjectId(std::addressof(out_tmp))};

    out.SetValue(
        ams::sf::CreateSharedObjectEmplaced<ISslContext, SslContextImpl>(
            std::make_unique<::Service>(out_tmp), m_client_info),
        target_object_id);

    R_SUCCEED();
}

Result SslServiceImpl::GetCertificates(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> certificates_count, const ams::sf::OutBuffer &certificates) {
    RUNX_TRACE("GetCertificates");
    /* Запрос передаётся службе без изменений: модуль не меняет список сертификатов. */
    AMS_UNUSED(ids, certificates_count, certificates);
    R_RETURN(sm::mitm::ResultShouldForwardToSession());
}

Result SslServiceImpl::GetCertificateBufSize(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> buffer_size) {
    RUNX_TRACE("GetCertificateBufSize");
    /* Запрос передаётся службе без изменений: модуль не меняет список сертификатов. */
    AMS_UNUSED(ids, buffer_size);
    R_RETURN(sm::mitm::ResultShouldForwardToSession());
}

RUNX_PASSTHROUGH_DEFINITIONS_SERVICE(SslServiceImpl)

} // namespace ams::ssl::sf::impl
