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
#pragma once
#include <stratosphere.hpp>
#include "runx_log.hpp"
#include "runx_web_arg.hpp"

/* Перехват службы appletAE для веб-апплета. Модуль оборачивает только цепочку, по которой апплет
   получает данные запуска: прокси апплета, собственный доступ, блок данных и чтение его содержимого.
   Остальные команды и объекты библиотека передаёт настоящей службе без изменений.
   Интерфейсы и номера команд по открытому описанию служб менеджера апплетов. */

#define AMS_INTERFACE_ISTORAGEACCESSOR_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, GetSize, (ams::sf::Out<s64> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Write, (s64 offset, const ams::sf::InPointerBuffer &buffer), (offset, buffer)) \
    AMS_SF_METHOD_INFO(C, H, 11, Result, Read, (s64 offset, const ams::sf::OutPointerBuffer &buffer), (offset, buffer))

AMS_SF_DEFINE_INTERFACE(ams::runx::applet::sf, IStorageAccessor, AMS_INTERFACE_ISTORAGEACCESSOR_INFO, 0x5258A005)

#define AMS_INTERFACE_ISTORAGE_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, Open, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out), (out))

AMS_SF_DEFINE_INTERFACE(ams::runx::applet::sf, IStorage, AMS_INTERFACE_ISTORAGE_INFO, 0x5258A004)

#define AMS_INTERFACE_ILIBRARYAPPLETSELFACCESSOR_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, PopInData, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 2, Result, PopInteractiveInData, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 17, Result, PopExtraStorage, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out))

AMS_SF_DEFINE_INTERFACE(ams::runx::applet::sf, ILibraryAppletSelfAccessor, AMS_INTERFACE_ILIBRARYAPPLETSELFACCESSOR_INFO, 0x5258A003)

#define AMS_INTERFACE_ILIBRARYAPPLETPROXY_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 20, Result, OpenLibraryAppletSelfAccessor, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out), (out))

AMS_SF_DEFINE_INTERFACE(ams::runx::applet::sf, ILibraryAppletProxy, AMS_INTERFACE_ILIBRARYAPPLETPROXY_INFO, 0x5258A002)

#define AMS_INTERFACE_IAPPLETPROXIESSERVICE_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 201, Result, OpenLibraryAppletProxy, (u64 reserved, const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out), (reserved, client_pid, std::move(process_handle), attribute, out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, IAppletProxiesService, AMS_INTERFACE_IAPPLETPROXIESSERVICE_INFO, 0x5258A001)

namespace ams::runx::applet::sf::impl {

    /* Откуда получен блок данных: строка нужна только для журнала. */
    enum class StorageOrigin : u8 { InData, Interactive, Extra };

    constexpr inline const char *StorageOriginName(StorageOrigin origin) {
        switch (origin) {
            case StorageOrigin::InData:      return "входной";
            case StorageOrigin::Interactive: return "интерактивный";
            case StorageOrigin::Extra:       return "дополнительный";
            AMS_UNREACHABLE_DEFAULT_CASE();
        }
    }

    /* Чтение блока проходит через копию содержимого: при первом чтении блок целиком читается
       у настоящей службы, один раз разбирается для журнала и дальше отдаётся из памяти.
       Так адрес не разрезается на части, каким бы размером порций его ни читал апплет. */
    constexpr inline size_t SnapshotSizeMax = 0x2000;

    class StorageAccessorImpl {
        protected:
            std::unique_ptr<::Service> m_forward_service;
            sm::MitmProcessInfo m_client_info;
            StorageOrigin m_origin;
            std::unique_ptr<u8[]> m_snapshot;
            size_t m_snapshot_size;
        public:
            StorageAccessorImpl(std::unique_ptr<::Service> &&s, const sm::MitmProcessInfo &c, StorageOrigin origin)
                : m_forward_service(std::move(s)), m_client_info(c), m_origin(origin), m_snapshot(), m_snapshot_size(0) { /* ... */ }
            ~StorageAccessorImpl() { serviceClose(m_forward_service.get()); }

            Result GetSize(ams::sf::Out<s64> out);
            Result Write(s64 offset, const ams::sf::InPointerBuffer &buffer);
            Result Read(s64 offset, const ams::sf::OutPointerBuffer &buffer);
    };

    static_assert(ams::runx::applet::sf::IsIStorageAccessor<StorageAccessorImpl>);

    class StorageImpl {
        protected:
            std::unique_ptr<::Service> m_forward_service;
            sm::MitmProcessInfo m_client_info;
            StorageOrigin m_origin;
        public:
            StorageImpl(std::unique_ptr<::Service> &&s, const sm::MitmProcessInfo &c, StorageOrigin origin)
                : m_forward_service(std::move(s)), m_client_info(c), m_origin(origin) { /* ... */ }
            ~StorageImpl() { serviceClose(m_forward_service.get()); }

            Result Open(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out);
    };

    static_assert(ams::runx::applet::sf::IsIStorage<StorageImpl>);

    class LibraryAppletSelfAccessorImpl {
        protected:
            std::unique_ptr<::Service> m_forward_service;
            sm::MitmProcessInfo m_client_info;
        public:
            LibraryAppletSelfAccessorImpl(std::unique_ptr<::Service> &&s, const sm::MitmProcessInfo &c)
                : m_forward_service(std::move(s)), m_client_info(c) { /* ... */ }
            ~LibraryAppletSelfAccessorImpl() { serviceClose(m_forward_service.get()); }

            Result PopInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);
            Result PopInteractiveInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);
            Result PopExtraStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);

        private:
            Result PopStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out, StorageOrigin origin, const char *command, ::Result (*pop)(::Service *, ::Service *));
    };

    static_assert(ams::runx::applet::sf::IsILibraryAppletSelfAccessor<LibraryAppletSelfAccessorImpl>);

    class LibraryAppletProxyImpl {
        protected:
            std::unique_ptr<::Service> m_forward_service;
            sm::MitmProcessInfo m_client_info;
        public:
            LibraryAppletProxyImpl(std::unique_ptr<::Service> &&s, const sm::MitmProcessInfo &c)
                : m_forward_service(std::move(s)), m_client_info(c) { /* ... */ }
            ~LibraryAppletProxyImpl() { serviceClose(m_forward_service.get()); }

            Result OpenLibraryAppletSelfAccessor(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out);
    };

    static_assert(ams::runx::applet::sf::IsILibraryAppletProxy<LibraryAppletProxyImpl>);

    class AppletProxiesServiceImpl : public ams::sf::MitmServiceImplBase {
        public:
            AppletProxiesServiceImpl(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c) : MitmServiceImplBase(std::move(s), c) { /* ... */ }

            /* Перехватываются только веб-апплеты: браузер привязки аккаунта и его обработчик.
               Остальные процессы, включая домашнее меню, работают с настоящей службой напрямую. */
            static bool ShouldMitm(const ams::sm::MitmProcessInfo &client_info) {
                const bool should_mitm = IsWebApplet(client_info.program_id);
                ams::runx::LogMitmDecision("appletAE", client_info.program_id.value, should_mitm);
                return should_mitm;
            }

            static bool IsWebApplet(ncm::ProgramId program_id);

            Result OpenLibraryAppletProxy(u64 reserved, const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out);
    };

    static_assert(ams::runx::applet::sf::IsIAppletProxiesService<AppletProxiesServiceImpl>);

    /* Пишет в журнал структуру блока данных апплета. Адреса записываются без параметров запроса,
       остальные данные не записываются: в блоке могут лежать идентификаторы пользователя консоли. */
    void LogStorage(u64 program_id, StorageOrigin origin, const u8 *data, size_t size);

}
