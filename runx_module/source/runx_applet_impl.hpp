/*
 * Copyright (c) 2026 RunX Network contributors
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License, version 2, as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
#pragma once
#include <stratosphere.hpp>
#include "runx_log.hpp"
#include "runx_server_limits.hpp"
#include "runx_sf_guard.hpp"
#include "runx_web_arg.hpp"

/* Перехват службы appletAE для веб-апплета. Модуль оборачивает только цепочку, по которой апплет
   получает данные запуска: прокси апплета, собственный доступ, блок данных и чтение его содержимого.
   Остальные команды и объекты библиотека передаёт настоящей службе без изменений.
   Команда 1 собственного доступа (передача блока ответа) служит наблюдателем: запрос несёт объект входа,
   а закреплённая версия библиотеки объекты входа не разбирает, поэтому защита пишет в журнал служебные поля
   и номер объекта входа и передаёт запрос настоящей службе без обработки.
   Блок ответа апплет создаёт у создателя апплетов (команда 11 прокси, объект ILibraryAppletCreator,
   его команда 10): этот блок оборачивается, чтобы при закрытии доступа к нему ответ списком записей
   мог превратиться в структуру.
   Интерфейсы и номера команд по открытому описанию служб менеджера апплетов.
   Каждая команда защищена (runx_sf_guard.hpp): запрос, который не подходит под объявление, передаётся
   настоящей службе без обработки, а его служебные поля пишутся в журнал. Ошибка в объявлении команды
   поэтому не может закрыть сеанс апплета. */

#pragma push_macro("AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER")
#undef AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER
#define AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER RUNX_SF_GUARDED_SERVICE_COMMAND_META_HOLDER

#define AMS_INTERFACE_ISTORAGEACCESSOR_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, GetSize, (ams::sf::Out<s64> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 1, Result, Close, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, Write, (s64 offset, const ams::sf::InAutoSelectBuffer &buffer), (offset, buffer)) \
    AMS_SF_METHOD_INFO(C, H, 11, Result, Read, (s64 offset, const ams::sf::OutAutoSelectBuffer &buffer), (offset, buffer))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, IStorageAccessor, AMS_INTERFACE_ISTORAGEACCESSOR_INFO, 0x5258A005)

#define AMS_INTERFACE_ISTORAGE_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, Open, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out), (out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, IStorage, AMS_INTERFACE_ISTORAGE_INFO, 0x5258A004)

#define AMS_INTERFACE_ILIBRARYAPPLETSELFACCESSOR_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 0, Result, PopInData, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 1, Result, PushOutData, (), ()) \
    AMS_SF_METHOD_INFO(C, H, 2, Result, PopInteractiveInData, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 20, Result, PopExtraStorage, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, ILibraryAppletSelfAccessor, AMS_INTERFACE_ILIBRARYAPPLETSELFACCESSOR_INFO, 0x5258A003)

/* Создатель библиотечных апплетов: объект, который библиотечный апплет получает от прокси командой 11.
       Здесь апплет создаёт блок для своего ответа (команда 10, размер 64 бита; открытое описание libnx,
       appletCreateStorage). Остальные команды передаются настоящей службе. */
#define AMS_INTERFACE_ILIBRARYAPPLETCREATOR_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 10, Result, CreateStorage, (s64 size, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out), (size, out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, ILibraryAppletCreator, AMS_INTERFACE_ILIBRARYAPPLETCREATOR_INFO, 0x5258A006)

/* Прокси библиотечного апплета, полученный командой 201 службы. Для библиотечного апплета его команды
       возвращают служебные интерфейсы (11 создатель апплетов, 20 собственный доступ). Создание блока
       командой 10 относится к прокси приложения: в этом прокси за командой 10 закреплён контроллер
       завершения процесса (проверка 0.2.14: запрос без данных, ответ объект). */
#define AMS_INTERFACE_ILIBRARYAPPLETPROXY_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 11, Result, GetLibraryAppletCreator, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletCreator>> out), (out)) \
    AMS_SF_METHOD_INFO(C, H, 20, Result, OpenLibraryAppletSelfAccessor, (ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletSelfAccessor>> out), (out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, ILibraryAppletProxy, AMS_INTERFACE_ILIBRARYAPPLETPROXY_INFO, 0x5258A002)

#define AMS_INTERFACE_IAPPLETPROXIESSERVICE_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H, 201, Result, OpenLibraryAppletProxy, (const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out), (client_pid, std::move(process_handle), attribute, out))

AMS_SF_DEFINE_MITM_INTERFACE(ams::runx::applet::sf, IAppletProxiesService, AMS_INTERFACE_IAPPLETPROXIESSERVICE_INFO, 0x5258A001)

/* Дальше описания интерфейсов снова используют штатный макрос библиотеки. */
#pragma pop_macro("AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER")

namespace ams::runx::applet::sf::impl {

    /* Откуда получен блок данных: строка нужна только для журнала. */
    enum class StorageOrigin : u8 { InData, Interactive, Extra, AppletOut };

    constexpr inline const char *StorageOriginName(StorageOrigin origin) {
        switch (origin) {
            case StorageOrigin::InData:      return "входной";
            case StorageOrigin::Interactive: return "интерактивный";
            case StorageOrigin::Extra:       return "дополнительный";
            case StorageOrigin::AppletOut:   return "ответный";
            AMS_UNREACHABLE_DEFAULT_CASE();
        }
    }

    /* Чтение блока проходит через копию содержимого: при первом чтении блок целиком читается
       у настоящей службы, один раз разбирается для журнала и дальше отдаётся из памяти.
       Так адрес не разрезается на части, каким бы размером порций его ни читал апплет. */
    constexpr inline size_t SnapshotSizeMax = 0x2000;

    /* Передаёт запрос, лежащий в буфере потока, настоящей службе тем же способом, каким библиотека передаёт
       команды без обработчика: запрос клиента уходит байт в байт. Вызывать до любых исходящих запросов
       с этого потока: они затирают буфер. Ответ службы остаётся в буфере потока. При отказе службы её ответ
       возвращается клиенту как есть; если log_failure, отказ пишется в журнал. session это объект настоящей
       службы, которому адресован запрос (его сеанс и номер уже в запросе, параметр нужен для сеанса). */
    class StorageImpl;

    /* Реестр блоков ответа: блоки, которые апплет создал у создателя апплетов при этом запуске, по номерам
       объектов настоящей службы. Служба переиспользует номера, поэтому запись снимается при разрушении
       обёртки. Ведёт один поток менеджера апплета. */
    void RegisterReplyStorage(StorageImpl *storage, u32 object_id);
    void UnregisterReplyStorage(StorageImpl *storage);
    StorageImpl *FindReplyStorage(u32 object_id);

    /* Живые доступы к блокам ответа: обёртки, которые апплет ещё не освободил. Если служба не открёт
       второй доступ к блоку, модуль читает ответ через доступ апплета. */
    void RegisterReplyAccessor(StorageImpl *storage, ::Service *accessor);
    void UnregisterReplyAccessor(::Service *accessor);
    ::Service *FindReplyAccessor(const StorageImpl *storage);

    /* Создатель апплетов текущего запуска: у него модуль создаёт собственный блок для ответа вместо
       блока апплета. Указатель на объект настоящей службы, пока жива обёртка создателя. */
    void NoteReplyCreator(::Service *creator);
    void ForgetReplyCreator(::Service *creator);

    Result ForwardCurrentRequest(u64 program_id, const char *object_name, const char *command, ::Service *session, bool log_failure);

    /* Готовит для команды без аргументов ответ без данных, объектов и дескрипторов теми же средствами, которыми
       библиотека готовит ответ обычной команды: заголовок ответа в буфер потока, на сеансе-домене перед ним
       заголовок домена. Поле результата в заголовок записывает библиотека после обработчика. */
    Result WriteEmptyReply(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx);

    /* Разбирает ответ настоящей службы, лежащий в буфере потока, на команду command с одним выходным объектом.
       Отказ службы возвращается как есть. При успехе объект настоящей службы записывается в out_object:
       для сеанса-домена это объект с тем же сеансом и номером из ответа, для сеанса без домена новый сеанс.
       Если успешный ответ другого вида (не один объект), полученные объекты и дескрипторы закрываются, и
       при may_forward возвращается результат передачи запроса службе без обработки: клиент получит её
       собственный ответ, команда выполнится дважды. Без may_forward возвращается отказ: запрос с
       дескриптором на входе повторять нельзя. */
    Result ReadForwardedObjectResponse(::Service *out_object, ::Service *parent, const char *command, bool may_forward);

    template<typename Interface, typename Impl, typename... Args>
    bool EmplaceWrappedObject(ams::sf::Out<ams::sf::SharedPointer<Interface>> out, ::Service *forward_object, Args &&... args);

    /* Передача исходного запроса настоящей службе и обёртка возвращённого объекта. Так команда обёртки
       ведёт себя ровно как передача запроса без обработки: служба получает запрос клиента без изменений,
       а клиент её ответ. Отличие одно: объект из ответа подменяется обёрткой под тем же номером. */
    template<typename Interface, typename Impl, typename... Args>
    Result ForwardAndWrapObject(ams::sf::Out<ams::sf::SharedPointer<Interface>> out, u64 program_id, const char *object_name, const char *command,
                                const std::shared_ptr<::Service> &session, ::Service *forward_object, Args &&... args) {
        R_TRY(ForwardCurrentRequest(program_id, object_name, command, forward_object, true));

        ::Service returned;
        R_TRY(ReadForwardedObjectResponse(std::addressof(returned), forward_object, command, true));

        /* Запрос уже передан службе, повторить его без обработки нельзя: возвращается отказ. */
        if (!EmplaceWrappedObject<Interface, Impl>(out, std::addressof(returned), session, std::forward<Args>(args)...)) {
            R_RETURN(ams::sf::cmif::ResultOutOfDomainEntries());
        }

        R_SUCCEED();
    }

    /* Ставит объект настоящей службы в ответ под тем же идентификатором, под которым он существует
       у настоящей службы. Так запросы к объекту попадают в обёртку, а при передаче без обработки
       доходят к тому же объекту настоящей службы. Объект настоящей службы передаётся обёртке последним
       аргументом конструктора, остальные аргументы уходят перед ним. Возвращает false, только если
       идентификатор не помещается в запас записей домена: тогда объект настоящей службы закрывается,
       и команда обязана вернуть результат передачи запроса настоящей службе. */
    template<typename Interface, typename Impl, typename... Args>
    bool EmplaceWrappedObject(ams::sf::Out<ams::sf::SharedPointer<Interface>> out, ::Service *forward_object, Args &&... args) {
        ::Service wrapped = *forward_object;
        const u32 object_id = serviceGetObjectId(std::addressof(wrapped));

        if (object_id >= runx::DomainObjectsMax) {
            ams::runx::LogLine("Объект настоящей службы appletAE имеет идентификатор %u и не помещается в запас записей домена модуля: объект закрыт, команда передаётся без обработки",
                               static_cast<unsigned>(object_id));
            serviceClose(std::addressof(wrapped));
            return false;
        }

        if (object_id != 0) {
            /* Сеанс переведён в домен: идентификатор объекта общий с настоящей службой. */
            ams::runx::LogLine("Объект настоящей службы appletAE зарегистрирован в домене модуля под номером %u", static_cast<unsigned>(object_id));
            out.SetValue(
                ams::sf::CreateSharedObjectEmplaced<Interface, Impl>(std::forward<Args>(args)..., wrapped),
                ams::sf::cmif::DomainObjectId{object_id});
        } else {
            /* Сеанс без домена: библиотека выдаёт объект отдельным сеансом. */
            out.SetValue(
                ams::sf::CreateSharedObjectEmplaced<Interface, Impl>(std::forward<Args>(args)..., wrapped));
        }
        return true;
    }

    /* Обёртка объекта настоящей службы. Сеанс перенаправления держится общим владельцем до разрушения
       последней обёртки: запрос закрытия объекта уходит по открытому сеансу, а не по дескриптору, который
       система уже могла выдать другому. Сам объект настоящей службы лежит в отдельном описателе. */
    class StorageAccessorImpl {
        protected:
            std::shared_ptr<::Service> m_session;
            sm::MitmProcessInfo m_client_info;
            StorageOrigin m_origin;
            std::unique_ptr<u8[]> m_snapshot;
            size_t m_snapshot_size;
            ::Service m_object;
        public:
            StorageAccessorImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, StorageOrigin origin, StorageImpl *owner, ::Service object);
            ~StorageAccessorImpl();

            Result GetSize(ams::sf::Out<s64> out);
            Result Close();
            Result Write(s64 offset, const ams::sf::InAutoSelectBuffer &buffer);
            Result Read(s64 offset, const ams::sf::OutAutoSelectBuffer &buffer);
    };

    static_assert(ams::runx::applet::sf::IsIStorageAccessor<StorageAccessorImpl>);

    class StorageImpl {
        protected:
            std::shared_ptr<::Service> m_session;
            sm::MitmProcessInfo m_client_info;
            StorageOrigin m_origin;
            u32 m_object_id;
            ::Service m_object;
        public:
            StorageImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, StorageOrigin origin, u32 object_id, ::Service object);
            ~StorageImpl();

            Result Open(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorageAccessor>> out);

            /* Объект настоящей службы: через него модуль читает ответ апплета, когда готовит ответ вместо него. */
            ::Service &Object() { return m_object; }
    };

    static_assert(ams::runx::applet::sf::IsIStorage<StorageImpl>);

    class LibraryAppletSelfAccessorImpl {
        protected:
            std::shared_ptr<::Service> m_session;
            sm::MitmProcessInfo m_client_info;
            ::Service m_object;
        public:
            LibraryAppletSelfAccessorImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, ::Service object)
                : m_session(session), m_client_info(c), m_object(object) { /* ... */ }
            ~LibraryAppletSelfAccessorImpl() { serviceClose(std::addressof(m_object)); }

            Result PopInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);
            Result PopInteractiveInData(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);
            Result PopExtraStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);

            /* Передача блока ответа. Настоящий запрос несёт объект входа, его принимает собственный вид
               команды в защите и вызывает этот обработчик. Обработчик либо заменяет ответ апплета собственным
               блоком, либо передаёт запрос настоящей службе без обработки. */
            Result PushOutData();

        private:
            Result PopStorage(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out, StorageOrigin origin, const char *command);
    };

    static_assert(ams::runx::applet::sf::IsILibraryAppletSelfAccessor<LibraryAppletSelfAccessorImpl>);

    /* Обёртка создателя библиотечных апплетов: здесь апплет создаёт блок для своего ответа. */
    class LibraryAppletCreatorImpl {
        protected:
            std::shared_ptr<::Service> m_session;
            sm::MitmProcessInfo m_client_info;
            ::Service m_object;
        public:
            LibraryAppletCreatorImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, ::Service object)
                : m_session(session), m_client_info(c), m_object(object) {
                NoteReplyCreator(std::addressof(m_object));
            }
            ~LibraryAppletCreatorImpl() {
                ForgetReplyCreator(std::addressof(m_object));
                serviceClose(std::addressof(m_object));
            }

            Result CreateStorage(s64 size, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::IStorage>> out);
    };

    static_assert(ams::runx::applet::sf::IsILibraryAppletCreator<LibraryAppletCreatorImpl>);

    class LibraryAppletProxyImpl {
        protected:
            std::shared_ptr<::Service> m_session;
            sm::MitmProcessInfo m_client_info;
            ::Service m_object;
        public:
            LibraryAppletProxyImpl(const std::shared_ptr<::Service> &session, const sm::MitmProcessInfo &c, ::Service object)
                : m_session(session), m_client_info(c), m_object(object) { /* ... */ }
            ~LibraryAppletProxyImpl() { serviceClose(std::addressof(m_object)); }

            Result GetLibraryAppletCreator(ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletCreator>> out);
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

            /* Атрибут апплета и дескриптор процесса уходят настоящей службе в исходном запросе клиента:
               запрос передаётся без изменений, а разбирался только для проверки. */
            Result OpenLibraryAppletProxy(const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, const ams::sf::InBuffer &attribute, ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>> out);
    };

    static_assert(ams::runx::applet::sf::IsIAppletProxiesService<AppletProxiesServiceImpl>);

    /* Пишет в журнал структуру блока данных апплета и возвращает разбор. Адреса записываются без параметров
       запроса, остальные данные не записываются: в блоке могут лежать идентификаторы пользователя консоли. */
    runx::web_arg::Block LogStorage(u64 program_id, StorageOrigin origin, const u8 *data, size_t size);

}

namespace ams::runx::sf::impl {

    /* Имена интерфейсов для журнала. */
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::IAppletProxiesService>          { static constexpr const char *Name = "служба appletAE"; };
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::ILibraryAppletProxy>            { static constexpr const char *Name = "прокси апплета"; };
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::ILibraryAppletCreator>          { static constexpr const char *Name = "создатель апплетов"; };
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::ILibraryAppletSelfAccessor>     { static constexpr const char *Name = "доступ апплета"; };
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::IStorage>                       { static constexpr const char *Name = "блок данных"; };
    template<> struct GuardedInterfaceName<ams::runx::applet::sf::IStorageAccessor>               { static constexpr const char *Name = "доступ к блоку"; };

    /* Команда 201 подаётся в двух видах: с буфером атрибута апплета (старое описание, библиотека libnx)
       и без него (текущие версии системы). Когда клиент не прислал атрибут, обработчик получает пустой
       буфер, а настоящей службе уходит исходный запрос клиента.
       Слово данных запроса одно, и в библиотеке оно соответствует полю ClientProcessId: служба подставляет
       в него идентификатор процесса из служебного заголовка. Отдельного зарезервированного слова команда
       не несёт: лишний аргумент u64 в объявлении требовал 16 байтов данных, запрос содержал 8, и не подходил
       под объявление (сборки 0.2.2-0.2.4). */
    template<>
    struct GuardedCommand<ams::runx::applet::sf::IAppletProxiesService, 201> {
        using OutProxy = ams::sf::Out<ams::sf::SharedPointer<ams::runx::applet::sf::ILibraryAppletProxy>>;

        static Result InvokeWithoutAttribute(ams::sf::IServiceObject *object, const ams::sf::ClientProcessId &client_pid, ams::sf::CopyHandle &&process_handle, OutProxy &&out) {
            using Interface = ams::runx::applet::sf::IAppletProxiesService;
            R_RETURN(static_cast<Interface *>(object)->OpenLibraryAppletProxy(client_pid, std::move(process_handle), ams::sf::InBuffer(), std::move(out)));
        }

        template<auto Method, typename Concrete, typename... Arguments>
        static constexpr auto GetVariants() {
            return std::tuple{
                DeclaredVariant<Method, Concrete, Arguments...>::Make(),
                CommandVariant<&GuardedCommand::InvokeWithoutAttribute, std::tuple<const ams::sf::ClientProcessId &, ams::sf::CopyHandle &&, OutProxy>>{},
            };
        }
    };

    /* Запись и чтение блока подаются с авторасбором вида буфера: в запросе есть слот статического буфера
       и буфер отображения, один из них пуст. Отдельные клиенты подают простой буфер отображения без слота:
       он превращается в буфер авторазбора. */
    template<>
    struct GuardedCommand<ams::runx::applet::sf::IStorageAccessor, 10> {
        static Result InvokeWithMapBuffer(ams::sf::IServiceObject *object, s64 &&offset, const ams::sf::InBuffer &buffer) {
            using Interface = ams::runx::applet::sf::IStorageAccessor;
            R_RETURN(static_cast<Interface *>(object)->Write(std::move(offset), ams::sf::InAutoSelectBuffer(buffer.GetPointer(), buffer.GetSize())));
        }

        template<auto Method, typename Concrete, typename... Arguments>
        static constexpr auto GetVariants() {
            return std::tuple{
                DeclaredVariant<Method, Concrete, Arguments...>::Make(),
                CommandVariant<&GuardedCommand::InvokeWithMapBuffer, std::tuple<s64, const ams::sf::InBuffer &>>{},
            };
        }
    };

    template<>
    struct GuardedCommand<ams::runx::applet::sf::IStorageAccessor, 11> {
        static Result InvokeWithMapBuffer(ams::sf::IServiceObject *object, s64 &&offset, const ams::sf::OutBuffer &buffer) {
            using Interface = ams::runx::applet::sf::IStorageAccessor;
            R_RETURN(static_cast<Interface *>(object)->Read(std::move(offset), ams::sf::OutAutoSelectBuffer(buffer.GetPointer(), buffer.GetSize())));
        }

        template<auto Method, typename Concrete, typename... Arguments>
        static constexpr auto GetVariants() {
            return std::tuple{
                DeclaredVariant<Method, Concrete, Arguments...>::Make(),
                CommandVariant<&GuardedCommand::InvokeWithMapBuffer, std::tuple<s64, const ams::sf::OutBuffer &>>{},
            };
        }
    };

    /* Параметры запроса передачи блока ответа, которые собственный вид команды передаёт обработчику через
       интерфейс: номер объекта входа и место заголовка ответа. Заполняются на время вызова обработчика;
       за его пределами место заголовка пусто. Защищённые команды обслуживает один поток менеджера апплета. */
    inline constinit u32 g_push_out_storage_id = 0;
    inline constinit ::CmifOutHeader **g_push_out_header = nullptr;

    /* Передача блока ответа (команда 1 собственного доступа): запрос несёт объект входа, который закреплённая
       версия библиотеки не разбирает. Первый вид запроса обрабатывается собственным обработчиком: он читает
       номер объекта входа из заголовка домена и вызывает обработчик команды, а тот либо заменяет ответ апплета
       собственным блоком, либо передаёт запрос настоящей службе. Второй вид, объявление без аргументов,
       достаётся только запросу без объекта входа. */
    template<>
    struct GuardedCommand<ams::runx::applet::sf::ILibraryAppletSelfAccessor, 1> {
        using Interface = ams::runx::applet::sf::ILibraryAppletSelfAccessor;

        /* Сообщение домена с одним объектом входа, без данных команды, буферов и дескрипторов. */
        static Result FitsPushOutData(const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            R_UNLESS(ctx.processor != nullptr, ams::sf::hipc::ResultTargetNotDomain());

            constexpr size_t HeadersSize = sizeof(::CmifDomainInHeader) + sizeof(::CmifInHeader);
            const auto *domain_header = reinterpret_cast<const ::CmifDomainInHeader *>(in_raw_data.GetAddress() - HeadersSize);
            R_UNLESS(domain_header->type == ::CmifDomainRequestType_SendMessage, ams::sf::cmif::ResultInvalidInHeader());
            R_UNLESS(in_raw_data.GetSize() == 0, ams::sf::cmif::ResultInvalidHeaderSize());
            R_UNLESS(domain_header->num_in_objects == 1, ams::sf::cmif::ResultInvalidNumInObjects());

            const auto &meta = ctx.request.meta;
            const bool has_extras = meta.send_pid
                                 || meta.num_send_statics != 0 || meta.num_send_buffers != 0 || meta.num_recv_buffers != 0 || meta.num_exch_buffers != 0
                                 || meta.num_copy_handles != 0 || meta.num_move_handles != 0;
            R_UNLESS(!has_extras, ams::sf::hipc::ResultInvalidCmifRequest());
            R_SUCCEED();
        }

        static Result RunPushOutData(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            /* Номер объекта входа стоит сразу за сообщением команды, то есть у обработчика перед данными команды. */
            u32 storage_id;
            std::memcpy(std::addressof(storage_id), reinterpret_cast<const void *>(in_raw_data.GetAddress()), sizeof(storage_id));
            g_push_out_storage_id = storage_id;
            g_push_out_header     = out_header_ptr;
            R_RETURN(static_cast<Interface *>(ctx.srv_obj)->PushOutData());
        }

        template<auto Method, typename Concrete, typename... Arguments>
        static constexpr auto GetVariants() {
            return std::tuple{
                RawCommandVariant<&GuardedCommand::FitsPushOutData, &GuardedCommand::RunPushOutData>{},
                DeclaredVariant<Method, Concrete, Arguments...>::Make(),
            };
        }
    };

}
