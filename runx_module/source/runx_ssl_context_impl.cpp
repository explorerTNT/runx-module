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
#include "runx_ssl_context_impl.hpp"
#include "runx_device_cert.hpp"
#include "runx_log.hpp"
#include "shim/ssl_shim.h"
#include <stratosphere.hpp>

/* Трассировка команд включается файлом log-commands.flag. Пока она выключена, макрос сводится к одной проверке флага. */
#define RUNX_TRACE(COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, "контекст", COMMAND)

namespace ams::ssl::sf::impl {
Result SslContextImpl::SetOption(const ams::ssl::sf::OptionType &option, u32 value) {
    RUNX_TRACE("SetOption");
    R_TRY(sslContextSetOption_sfMitm(m_forward_service.get(), static_cast<u32>(option), value));

    R_SUCCEED();
}

Result SslContextImpl::GetOption(const ams::ssl::sf::OptionType &option, ams::sf::Out<u32> value) {
    RUNX_TRACE("GetOption");
    R_TRY(sslContextGetOption_sfMitm(m_forward_service.get(), static_cast<u32>(option), value.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::CreateConnection(ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslConnection>> out) {
    RUNX_TRACE("CreateConnection");
    Service out_tmp;
    const Result create_result = sslContextCreateConnection_sfMitm(m_forward_service.get(), std::addressof(out_tmp));
    if (R_FAILED(create_result)) {
        ams::runx::LogLine("Процесс %016lx: настоящая служба не создала соединение, ошибка %u-%u",
                           static_cast<unsigned long>(m_client_info.program_id.value), static_cast<unsigned>(create_result.GetModule()), static_cast<unsigned>(create_result.GetDescription()));
    }
    R_TRY(create_result);

    /* Соединение всегда проходит через модуль: решение принимается при установке имени сервера. */
    const ams::sf::cmif::DomainObjectId target_object_id{serviceGetObjectId(std::addressof(out_tmp))};

    out.SetValue(
        ams::sf::CreateSharedObjectEmplaced<ISslConnection, SslConnectionImpl>(
            std::make_unique<::Service>(out_tmp), m_client_info),
        target_object_id);

    R_SUCCEED();
}

Result SslContextImpl::GetConnectionCount(ams::sf::Out<u32> count) {
    RUNX_TRACE("GetConnectionCount");
    R_TRY(sslContextGetConnectionCount_sfMitm(m_forward_service.get(), count.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::ImportServerPki(const ams::ssl::sf::CertificateFormat &certificateFormat, const ams::sf::InBuffer &certificate, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportServerPki");
    R_TRY(sslContextImportServerPki_sfMitm(m_forward_service.get(), static_cast<u32>(certificateFormat), certificate.GetPointer(), certificate.GetSize(), certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::ImportClientPki(const ams::sf::InBuffer &certificate, const ams::sf::InBuffer &ascii_password, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportClientPki");

    /* При стёртом PRODINFO сертификат устройства приходит пустым или служба его отклоняет. По флагу
       device-cert-fallback.flag он заменяется сгенерированным при сборке: сервер RunX его не проверяет. */
    if (ams::runx::device_cert::ShouldSubstituteBlank(certificate.GetPointer(), certificate.GetSize())) {
        ams::runx::LogLine("Процесс %016lX, сертификат устройства пуст: подставлен сгенерированный",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    } else {
        const Result import_result = sslContextImportClientPki_sfMitm(m_forward_service.get(), certificate.GetPointer(), certificate.GetSize(), ascii_password.GetPointer(), ascii_password.GetSize(), certificate_id.GetPointer());
        if (R_SUCCEEDED(import_result) || !ams::runx::device_cert::IsFallbackEnabled()) {
            return import_result;
        }
        ams::runx::LogLine("Процесс %016lX, служба отклонила сертификат устройства (ошибка %u-%u): подставлен сгенерированный",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           static_cast<unsigned>(import_result.GetModule()), static_cast<unsigned>(import_result.GetDescription()));
    }
    R_TRY(sslContextImportClientPki_sfMitm(m_forward_service.get(), ams::runx::device_cert::Certificate(), ams::runx::device_cert::CertificateSize(), ams::runx::device_cert::Password, ams::runx::device_cert::PasswordSize, certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::RemoveServerPki(u64 certificate_id) {
    RUNX_TRACE("RemoveServerPki");
    R_TRY(sslContextRemoveServerPki_sfMitm(m_forward_service.get(), certificate_id));

    R_SUCCEED();
}

Result SslContextImpl::RemoveClientPki(u64 certificate_id) {
    RUNX_TRACE("RemoveClientPki");
    R_TRY(sslContextRemoveClientPki_sfMitm(m_forward_service.get(), certificate_id));

    R_SUCCEED();
}

Result SslContextImpl::RegisterInternalPki(const ams::ssl::sf::InternalPki &pki, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("RegisterInternalPki");

    /* Та же подмена, что и для системной службы: сгенерированный сертификат вместо недоступного внутреннего. */
    const Result register_result = sslContextRegisterInternalPki_sfMitm(m_forward_service.get(), static_cast<u32>(pki), certificate_id.GetPointer());
    if (R_SUCCEEDED(register_result) || !ams::runx::device_cert::IsFallbackEnabled()) {
        return register_result;
    }
    ams::runx::LogLine("Процесс %016lX, внутренний сертификат %u не зарегистрирован (ошибка %u-%u): подставлен сгенерированный",
                       static_cast<unsigned long>(m_client_info.program_id.value), static_cast<unsigned>(pki),
                       static_cast<unsigned>(register_result.GetModule()), static_cast<unsigned>(register_result.GetDescription()));
    R_TRY(sslContextImportClientPki_sfMitm(m_forward_service.get(), ams::runx::device_cert::Certificate(), ams::runx::device_cert::CertificateSize(), ams::runx::device_cert::Password, ams::runx::device_cert::PasswordSize, certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::AddPolicyOid(const ams::sf::InBuffer &cert_policy_checking) {
    RUNX_TRACE("AddPolicyOid");
    R_TRY(sslContextAddPolicyOid_sfMitm(m_forward_service.get(), cert_policy_checking.GetPointer(), cert_policy_checking.GetSize()));

    R_SUCCEED();
}

Result SslContextImpl::ImportCrl(const ams::sf::InBuffer &crl, ams::sf::Out<u64> crl_id) {
    RUNX_TRACE("ImportCrl");
    R_TRY(sslContextImportCrl_sfMitm(m_forward_service.get(), crl.GetPointer(), crl.GetSize(), crl_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::RemoveCrl(u64 crl_id) {
    RUNX_TRACE("RemoveCrl");
    R_TRY(sslContextRemoveCrl_sfMitm(m_forward_service.get(), crl_id));

    R_SUCCEED();
}

Result SslContextImpl::ImportClientCertKeyPki(const ams::ssl::sf::CertificateFormat &certificateFormat, const ams::sf::InBuffer &cert, const ams::sf::InBuffer &key, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportClientCertKeyPki");
    R_TRY(sslContextImportClientCertKeyPki_sfMitm(m_forward_service.get(), static_cast<u32>(certificateFormat), cert.GetPointer(), cert.GetSize(), key.GetPointer(), key.GetSize(), certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextImpl::GeneratePrivateKeyAndCert(u32 val, const ams::sf::InBuffer &params, const ams::sf::OutBuffer &cert, const ams::sf::OutBuffer &key, ams::sf::Out<u32> out_cert_size, ams::sf::Out<u32> out_key_size) {
    RUNX_TRACE("GeneratePrivateKeyAndCert");
    R_TRY(sslContextGeneratePrivateKeyAndCert_sfMitm(m_forward_service.get(), val, params.GetPointer(), params.GetSize(), cert.GetPointer(), cert.GetSize(), key.GetPointer(), key.GetSize(), out_cert_size.GetPointer(), out_key_size.GetPointer()));

    R_SUCCEED();
}

RUNX_PASSTHROUGH_DEFINITIONS_CONTEXT(SslContextImpl)

} // namespace ams::ssl::sf::impl
