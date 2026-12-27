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
    if (ids.GetSize() == 0) {
        /* Пустой список идентификаторов модулю нечего дополнять: запрос передаётся службе как есть. */
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }
    /* Список пишет настоящая служба прямо в буфер процесса (массив описателей, за ним данные
       сертификатов), затем модуль добавляет в него корень RunX (схема B): процесс с собственной
       реализацией TLS, например Splatoon 3, проверяет сертификат сервера RunX для имени Nintendo
       по этому списку. Замена имени сервера таким процессам не видна. */
    /* Корень встаёт только на место устаревшего корня, дописывание новой записью не применяется:
       иначе процесс получает запись, которую не запрашивал (веб-апплет браузера от этого падал,
       27 декабря 2026). Первым обращением к настоящей службе остаётся запрос наличия устаревшего
       корня: до него исходный запрос клиента не передан, и в буфере процесса ещё нет списка. */
    /* Настоящая служба пишет список прямо в буфер процесса. Библиотека вызывает обработчик первым и сама
       запрос службе не передаёт, поэтому модуль сначала вызывает службу с теми же аргументами сам.
       Без этого список менялся в ещё не заполненном буфере: веб-апплет браузера получал
       недописанный буфер и падал при открытии (сборки 0.2.24-0.2.26, исправлено в 0.2.27). */
    R_TRY(sslsGetCertificates_sfMitm(m_forward_service.get(), reinterpret_cast<const u32 *>(ids.GetPointer()), ids.GetSize(), certificates_count.GetPointer(), certificates.GetPointer(), certificates.GetSize()));
    bool store_has_replaced = false;
    R_TRY(ProbeReplacedCertificate(store_has_replaced));
    constexpr auto mode = ams::runx::root_certificates::Mode::Replace;
    const auto result = ams::runx::root_certificates::Augment(certificates.GetPointer(), certificates.GetSize(), *certificates_count.GetPointer(), mode);
    if (result == ams::runx::root_certificates::AugmentResult::Unchanged) {
        ams::runx::LogLine("Процесс %016lx: корень RunX в список корневых сертификатов не добавлен: устаревшего корня в ответе нет, не хватило места или данные не разобраны (%u описателей, буфер %u)",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           static_cast<unsigned>(*certificates_count.GetPointer()),
                           static_cast<unsigned>(certificates.GetSize()));
    } else {
        ams::runx::LogLine("Процесс %016lx: в список корневых сертификатов службы ssl:s добавлен корень RunX (на месте устаревшего), записей %u",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           static_cast<unsigned>(*certificates_count.GetPointer()));
    }
    R_SUCCEED();
}

Result SslServiceForSystemImpl::GetCertificateBufSize(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> buffer_size) {
    RUNX_TRACE("GetCertificateBufSize");
    if (ids.GetSize() == 0) {
        /* Пустой список идентификаторов модулю нечего дополнять: запрос передаётся службе как есть. */
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }
    /* Размер растёт на столько, на сколько список вырастет от корня RunX: буфер процесс выделяет по этому размеру. */
    /* Размер считается для замены на месте устаревшего корня: дописывание новой записи не применяется. */
    /* Размер считает настоящая служба: модуль вызывает её с теми же аргументами и только потом
       добавляет запас на корень RunX. */
    R_TRY(sslsGetCertificateBufSize_sfMitm(m_forward_service.get(), reinterpret_cast<const u32 *>(ids.GetPointer()), ids.GetSize(), buffer_size.GetPointer()));
    bool store_has_replaced = false;
    R_TRY(ProbeReplacedCertificate(store_has_replaced));
    constexpr auto mode = ams::runx::root_certificates::Mode::Replace;
    if (!ams::runx::root_certificates::AdjustBufferSize(*buffer_size.GetPointer(), mode)) {
        ams::runx::LogLine("Процесс %016lx: размер списка корневых сертификатов с корнем RunX не помещается в 32 бита: оставлен прежним",
                           static_cast<unsigned long>(m_client_info.program_id.value));
    }
    R_SUCCEED();
}

Result SslServiceForSystemImpl::ProbeReplacedCertificate(bool &store_has_replaced) {
    if (!m_replaced_probed) {
        m_replaced_probed = true;
        m_replaced_present = false;
        const u32 id = ams::runx::root_certificates::ReplacedCertificateId;
        u32 size = 0;
        m_replaced_present = R_SUCCEEDED(sslsGetCertificateBufSize_sfMitm(m_forward_service.get(), std::addressof(id), 1, std::addressof(size))) && size > 0;
        ams::runx::LogLine("Процесс %016lx: устаревший корень в хранилище сертификатов %s",
                           static_cast<unsigned long>(m_client_info.program_id.value),
                           m_replaced_present ? "найден, в ответе заменяется корнем RunX" : "не найден, корень RunX дописывается новой записью");
    }
    store_has_replaced = m_replaced_present;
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
