#include "runx_ssl_context_for_system_impl.hpp"
#include "runx_device_cert.hpp"
#include "runx_log.hpp"
#include "shim/ssl_shim.h"
#include <stratosphere.hpp>

namespace ams::ssl::sf::impl {

#define RUNX_TRACE(COMMAND) ams::runx::TraceCommand(m_client_info.program_id.value, "контекст", COMMAND)
namespace {

/* Соединение всегда проходит через модуль: решение принимается при установке имени сервера. */
void EmplaceConnection(ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslConnection>> out, Service &&connection, const sm::MitmProcessInfo &client_info) {
    const ams::sf::cmif::DomainObjectId target_object_id{serviceGetObjectId(std::addressof(connection))};

    out.SetValue(
        ams::sf::CreateSharedObjectEmplaced<ISslConnection, SslConnectionImpl>(
            std::make_unique<::Service>(connection), client_info),
        target_object_id);
}

}

Result SslContextForSystemImpl::SetOption(const ams::ssl::sf::OptionType &option, u32 value) {
    RUNX_TRACE("SetOption");
    R_TRY(sslContextForSystemSetOption_sfMitm(m_forward_service.get(), static_cast<u32>(option), value));

    R_SUCCEED();
}

Result SslContextForSystemImpl::GetOption(const ams::ssl::sf::OptionType &option, ams::sf::Out<u32> value) {
    RUNX_TRACE("GetOption");
    R_TRY(sslContextForSystemGetOption_sfMitm(m_forward_service.get(), static_cast<u32>(option), value.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::CreateConnection(ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslConnection>> out) {
    RUNX_TRACE("CreateConnection");
    Service out_tmp;
    R_TRY(sslContextForSystemCreateConnection_sfMitm(m_forward_service.get(), std::addressof(out_tmp)));

    EmplaceConnection(out, std::move(out_tmp), m_client_info);

    R_SUCCEED();
}

Result SslContextForSystemImpl::GetConnectionCount(ams::sf::Out<u32> count) {
    RUNX_TRACE("GetConnectionCount");
    R_TRY(sslContextForSystemGetConnectionCount_sfMitm(m_forward_service.get(), count.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::ImportServerPki(const ams::ssl::sf::CertificateFormat &certificateFormat, const ams::sf::InBuffer &certificate, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportServerPki");
    R_TRY(sslContextForSystemImportServerPki_sfMitm(m_forward_service.get(), static_cast<u32>(certificateFormat), certificate.GetPointer(), certificate.GetSize(), certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::ImportClientPki(const ams::sf::InBuffer &certificate, const ams::sf::InBuffer &ascii_password, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportClientPki");
    /* При стёртом PRODINFO сертификат устройства приходит пустым или служба его отклоняет. По флагу
       device-cert-fallback.flag он заменяется сгенерированным при сборке: сервер RunX его не проверяет. */
    if (ams::runx::device_cert::ShouldSubstituteBlank(certificate.GetPointer(), certificate.GetSize())) {
        ams::runx::LogLine("Процесс %016lX, сертификат устройства пуст: подставлен сгенерированный",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    } else {
        const Result import_result = sslContextForSystemImportClientPki_sfMitm(m_forward_service.get(), certificate.GetPointer(), certificate.GetSize(), ascii_password.GetPointer(), ascii_password.GetSize(), certificate_id.GetPointer());
        if (R_SUCCEEDED(import_result) || !ams::runx::device_cert::IsFallbackEnabled()) {
            return import_result;
        }
        ams::runx::LogLine("Процесс %016lX, служба отклонила сертификат устройства (ошибка %u-%u): подставлен сгенерированный",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           static_cast<unsigned>(import_result.GetModule()), static_cast<unsigned>(import_result.GetDescription()));
    }
    R_TRY(sslContextForSystemImportClientPki_sfMitm(m_forward_service.get(), ams::runx::device_cert::Certificate(), ams::runx::device_cert::CertificateSize(), ams::runx::device_cert::Password, ams::runx::device_cert::PasswordSize, certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::RemoveServerPki(u64 certificate_id) {
    RUNX_TRACE("RemoveServerPki");
    R_TRY(sslContextForSystemRemoveServerPki_sfMitm(m_forward_service.get(), certificate_id));

    R_SUCCEED();
}

Result SslContextForSystemImpl::RemoveClientPki(u64 certificate_id) {
    RUNX_TRACE("RemoveClientPki");
    R_TRY(sslContextForSystemRemoveClientPki_sfMitm(m_forward_service.get(), certificate_id));

    R_SUCCEED();
}

Result SslContextForSystemImpl::RegisterInternalPki(const ams::ssl::sf::InternalPki &pki, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("RegisterInternalPki");

    /* Внутренний сертификат устройства служба берёт из PRODINFO. При стёртом PRODINFO регистрация
       завершается ошибкой 0x167B, и процесс отказывается до сети. По флагу device-cert-fallback.flag
       вместо него импортируется сгенерированный при сборке сертификат: сервер RunX его не проверяет. */
    const Result register_result = sslContextForSystemRegisterInternalPki_sfMitm(m_forward_service.get(), static_cast<u32>(pki), certificate_id.GetPointer());
    if (R_SUCCEEDED(register_result) || !ams::runx::device_cert::IsFallbackEnabled()) {
        return register_result;
    }
    ams::runx::LogLine("Процесс %016lX, внутренний сертификат %u не зарегистрирован (ошибка %u-%u): подставлен сгенерированный",
                       static_cast<unsigned long>(m_client_info.program_id.value), static_cast<unsigned>(pki),
                       static_cast<unsigned>(register_result.GetModule()), static_cast<unsigned>(register_result.GetDescription()));
    R_TRY(sslContextForSystemImportClientPki_sfMitm(m_forward_service.get(), ams::runx::device_cert::Certificate(), ams::runx::device_cert::CertificateSize(), ams::runx::device_cert::Password, ams::runx::device_cert::PasswordSize, certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::AddPolicyOid(const ams::sf::InBuffer &cert_policy_checking) {
    RUNX_TRACE("AddPolicyOid");
    R_TRY(sslContextForSystemAddPolicyOid_sfMitm(m_forward_service.get(), cert_policy_checking.GetPointer(), cert_policy_checking.GetSize()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::ImportCrl(const ams::sf::InBuffer &crl, ams::sf::Out<u64> crl_id) {
    RUNX_TRACE("ImportCrl");
    R_TRY(sslContextForSystemImportCrl_sfMitm(m_forward_service.get(), crl.GetPointer(), crl.GetSize(), crl_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::RemoveCrl(u64 crl_id) {
    RUNX_TRACE("RemoveCrl");
    R_TRY(sslContextForSystemRemoveCrl_sfMitm(m_forward_service.get(), crl_id));

    R_SUCCEED();
}

Result SslContextForSystemImpl::ImportClientCertKeyPki(const ams::ssl::sf::CertificateFormat &certificateFormat, const ams::sf::InBuffer &cert, const ams::sf::InBuffer &key, ams::sf::Out<u64> certificate_id) {
    RUNX_TRACE("ImportClientCertKeyPki");
    R_TRY(sslContextForSystemImportClientCertKeyPki_sfMitm(m_forward_service.get(), static_cast<u32>(certificateFormat), cert.GetPointer(), cert.GetSize(), key.GetPointer(), key.GetSize(), certificate_id.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::GeneratePrivateKeyAndCert(u32 val, const ams::sf::InBuffer &params, const ams::sf::OutBuffer &cert, const ams::sf::OutBuffer &key, ams::sf::Out<u32> out_cert_size, ams::sf::Out<u32> out_key_size) {
    RUNX_TRACE("GeneratePrivateKeyAndCert");
    R_TRY(sslContextForSystemGeneratePrivateKeyAndCert_sfMitm(m_forward_service.get(), val, params.GetPointer(), params.GetSize(), cert.GetPointer(), cert.GetSize(), key.GetPointer(), key.GetSize(), out_cert_size.GetPointer(), out_key_size.GetPointer()));

    R_SUCCEED();
}

Result SslContextForSystemImpl::CreateConnectionEx(ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslConnection>> out) {
    RUNX_TRACE("CreateConnectionEx");
    Service out_tmp;
    R_TRY(sslContextForSystemCreateConnectionEx_sfMitm(m_forward_service.get(), std::addressof(out_tmp)));

    EmplaceConnection(out, std::move(out_tmp), m_client_info);

    R_SUCCEED();
}

} // namespace ams::ssl::sf::impl
