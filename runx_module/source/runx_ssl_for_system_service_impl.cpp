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
    RUNX_TRACE("GetCertificates");
    /* Список пишет настоящая служба прямо в буфер процесса, затем модуль добавляет в него корень RunX
       (схема B): процесс с собственной реализацией TLS, например Splatoon 3, проверяет сертификат сервера
       RunX для имени Nintendo по этому списку. Замена имени сервера таким процессам не видна. */
    if (ids.GetSize() == 0) {
        /* Пустой список идентификаторов модулю нечего дополнять: запрос передаётся службе как есть. */
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }
    const u32 *requested = reinterpret_cast<const u32 *>(ids.GetPointer());
    R_TRY(sslsGetCertificates_sfMitm(m_forward_service.get(), requested, ids.GetSize(), certificates_count.GetPointer(), certificates.GetPointer(), certificates.GetSize()));
    const void *replaced = nullptr;
    size_t replaced_size = 0;
    R_TRY(ProbeReplacedCertificate(replaced, replaced_size));
    if (!ams::runx::root_certificates::ContainsId(requested, ids.GetSize(), ams::runx::root_certificates::ReplacedCertificateId)) {
        replaced      = nullptr;
        replaced_size = 0;
    }
    const auto result = ams::runx::root_certificates::Augment(certificates.GetPointer(), certificates.GetSize(), *certificates_count.GetPointer(), replaced, replaced_size);
    if (result == ams::runx::root_certificates::AugmentResult::Unchanged) {
        ams::runx::LogLine("Процесс %016lx: корень RunX в список корневых сертификатов не добавлен: не хватило места или данные не разобраны",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    } else {
        ams::runx::LogLine("Процесс %016lx: в список корневых сертификатов службы ssl:s добавлен корень RunX (%s), сертификатов %u",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           result == ams::runx::root_certificates::AugmentResult::Replaced ? "на месте устаревшего" : "в конце списка",
                           static_cast<unsigned>(*certificates_count.GetPointer()));
    }
    R_SUCCEED();
}

Result SslServiceForSystemImpl::GetCertificateBufSize(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> buffer_size) {
    RUNX_TRACE("GetCertificateBufSize");
    /* Размер растёт на столько, на сколько список вырастет от корня RunX: буфер процесс выделяет по этому размеру. */
    if (ids.GetSize() == 0) {
        /* Пустой список идентификаторов модулю нечего дополнять: запрос передаётся службе как есть. */
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }
    const u32 *requested = reinterpret_cast<const u32 *>(ids.GetPointer());
    R_TRY(sslsGetCertificateBufSize_sfMitm(m_forward_service.get(), requested, ids.GetSize(), buffer_size.GetPointer()));
    const void *replaced = nullptr;
    size_t replaced_size = 0;
    R_TRY(ProbeReplacedCertificate(replaced, replaced_size));
    if (!ams::runx::root_certificates::ContainsId(requested, ids.GetSize(), ams::runx::root_certificates::ReplacedCertificateId)) {
        replaced      = nullptr;
        replaced_size = 0;
    }
    if (!ams::runx::root_certificates::AdjustBufferSize(*buffer_size.GetPointer(), replaced, replaced_size)) {
        ams::runx::LogLine("Процесс %016lx: размер списка корневых сертификатов с корнем RunX не помещается в 32 бита: оставлен прежним",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    }
    R_SUCCEED();
}

Result SslServiceForSystemImpl::ProbeReplacedCertificate(const void *&replaced, size_t &replaced_size) {
    if (!m_replaced_probed) {
        m_replaced_probed  = true;
        m_replaced_present = false;
        m_replaced_size    = 0;
        const u32 id = ams::runx::root_certificates::ReplacedCertificateId;
        u32 size  = 0;
        u32 count = 0;
        if (R_SUCCEEDED(sslsGetCertificateBufSize_sfMitm(m_forward_service.get(), std::addressof(id), 1, std::addressof(size))) && size > 0 && size <= ams::runx::root_certificates::MaxStoredCertificateSize
            && R_SUCCEEDED(sslsGetCertificates_sfMitm(m_forward_service.get(), std::addressof(id), 1, std::addressof(count), m_replaced_der, sizeof(m_replaced_der))) && count == 1) {
            m_replaced_present = true;
            m_replaced_size    = size;
        }
        ams::runx::LogLine("Процесс %016lx: устаревший корень в хранилище сертификатов %s",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           m_replaced_present ? "найден, в списке заменяется корнем RunX" : "не найден, корень RunX дописывается в конец списка");
    }
    replaced      = m_replaced_present ? static_cast<const void *>(m_replaced_der) : nullptr;
    replaced_size = m_replaced_present ? m_replaced_size : 0;
    R_SUCCEED();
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
