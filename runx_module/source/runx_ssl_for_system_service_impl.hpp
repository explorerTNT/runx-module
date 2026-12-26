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
#pragma once
#include <stratosphere.hpp>
#include "runx_log.hpp"
#include "runx_process_filter.hpp"
#include "runx_ssl_types.hpp"
#include "runx_ssl_context_impl.hpp"
#include "runx_ssl_context_for_system_impl.hpp"
#include "runx_root_certificates.hpp"

#define AMS_INTERFACE_ISSLSERVICEFORSYSTEM_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, CreateContext, (const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContext>> out), (version, client_pid, out)) \
    AMS_SF_METHOD_INFO(C, H, 2, Result, GetCertificates, (const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> certificates_count, const ams::sf::OutBuffer &certificates), (ids, certificates_count, certificates)) \
    AMS_SF_METHOD_INFO(C, H, 3, Result, GetCertificateBufSize, (const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> buffer_size), (ids, buffer_size)) \
    AMS_SF_METHOD_INFO(C, H, 100, Result, CreateContextForSystem, (const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContextForSystem>> out), (version, client_pid, out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::ssl::sf, ISslServiceForSystem, AMS_INTERFACE_ISSLSERVICEFORSYSTEM_INFO, 0xA864049E)


namespace ams::ssl::sf::impl {
    class SslServiceForSystemImpl : ams::sf::MitmServiceImplBase {
        public:
            SslServiceForSystemImpl(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c) : MitmServiceImplBase(std::move(s), c) { /* ... */ }

            /* Перехватываются только процессы из списка в processes.txt; без файла списка перехватываются только игры.
               Остальные процессы работают с настоящей службой напрямую. */
            static bool ShouldMitm(const ams::sm::MitmProcessInfo &client_info) {
                const bool should_mitm = ams::runx::g_process_filter.ShouldMitm(client_info.program_id);
                ams::runx::LogMitmDecision("ssl:s", client_info.program_id.value, should_mitm);
                return should_mitm;
            }

            Result CreateContext(const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContext>> out);
            Result GetCertificates(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> certificates_count, const ams::sf::OutBuffer &certificates);
            Result GetCertificateBufSize(const ams::sf::InArray<ams::ssl::sf::CaCertificateId> &ids, ams::sf::Out<u32> buffer_size);

            Result CreateContextForSystem(const ams::ssl::sf::SslVersion &version, const ams::sf::ClientProcessId &client_pid, ams::sf::Out<ams::sf::SharedPointer<ams::ssl::sf::ISslContextForSystem>> out);

        private:
            /* Один раз за сеанс запрашивает у настоящей службы сертификат устаревшего корня (слот 1033,
               DST Root CA X3), чтобы заменить его в списке корнем RunX. Слота в хранилище нет: корень
               дописывается в конец списка. */
            Result ProbeReplacedCertificate(const void *&replaced, size_t &replaced_size);

            bool m_replaced_probed = false;
            bool m_replaced_present = false;
            size_t m_replaced_size = 0;
            alignas(4) u8 m_replaced_der[ams::runx::root_certificates::MaxStoredCertificateSize];
    };

    static_assert(ams::ssl::sf::IsISslServiceForSystem<ams::ssl::sf::impl::SslServiceForSystemImpl>);
}
