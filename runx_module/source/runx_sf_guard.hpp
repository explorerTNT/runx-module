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

/* Защита команд перехвата.
   Библиотека сверяет служебные поля запроса (передачу идентификатора процесса, число буферов каждого вида,
   число дескрипторов, размер данных) с объявлением команды до вызова обработчика. При расхождении она
   возвращает ошибку, закрывает сеанс клиента и ничего не пишет в журнал, а клиент падает с «сеанс закрыт».
   Здесь та же проверка выполняется заранее, средствами самой библиотеки. Запрос, не подходящий ни под один
   допустимый вид, передаётся настоящей службе без изменений, как команда без обработчика, а его служебные
   поля пишутся в журнал. Отказ самой библиотеки до обработчика (её проверка прошла иначе, чем в защите) тоже
   передаётся службе с записью в журнал: сеанс клиента защита не закрывает никогда.
   Интерфейсы получают такую защиту только внутри блока с подменой макроса (см. конец файла); интерфейсы
   службы TLS описаны в других файлах со штатным макросом библиотеки и не затронуты. */

namespace ams::runx::sf::impl {

    /* Вид запроса: функция, вызывающая команду, и типы её аргументов, как их разбирает библиотека.
       Типы собраны в кортеж: так список аргументов шаблона разбирается однозначно. */
    template<auto InvokeImpl, typename ArgumentTypes>
    struct CommandVariant {
        static constexpr auto Invoke = InvokeImpl;
    };

    /* Вид запроса, в точности соответствующий объявлению команды. */
    template<auto Method, typename Concrete, typename... Arguments>
    struct DeclaredVariant {
        static constexpr auto Make() {
            return CommandVariant<+[](ams::sf::IServiceObject *object, Arguments &&... args) -> Result {
                R_RETURN((static_cast<Concrete *>(object)->*Method)(std::forward<Arguments>(args)...));
            }, std::tuple<Arguments...>>{};
        }
    };

    /* Вид запроса с собственной проверкой и собственным обработчиком, без разбора аргументов библиотекой.
       Нужен команде с объектом входа: закреплённая версия библиотеки такие запросы отвергает до обработчика.
       Обработчик получает контекст и данные команды и сам готовит ответ, если не передаёт запрос настоящей
       службе. Проверка и обработчик имеют те же аргументы, что проверка вида и обычный вызов команды. */
    template<auto FitsImpl, auto RunImpl>
    struct RawCommandVariant {
        static constexpr auto Fits = FitsImpl;
        static constexpr auto Run  = RunImpl;
    };

    /* Какие виды запроса принимает команда интерфейса Interface с номером CommandId.
       По умолчанию один вид: объявление команды. Для команды, которую клиенты подают по-разному,
       специализация перечисляет несколько видов; первым идёт объявление. */
    template<typename Interface, u32 CommandId>
    struct GuardedCommand {
        template<auto Method, typename Concrete, typename... Arguments>
        static constexpr auto GetVariants() {
            return std::tuple{ DeclaredVariant<Method, Concrete, Arguments...>::Make() };
        }
    };

    /* Имя интерфейса для журнала. */
    template<typename Interface>
    struct GuardedInterfaceName {
        static constexpr const char *Name = "объект модуля";
    };

    /* Метаданные, по которым библиотека проверяет запрос перед обработчиком. На сеансе без домена это метаданные
       самой команды. На сеансе-домене процессор домена расширяет их заголовком домена и номерами объектов
       (то же преобразование, что в DomainServiceObjectProcessor::GetRuntimeMetadata), и порог размера данных
       получается на 0x10 байт выше. Проверка сборки 0.2.13 шла по метаданным команды: запрос команды 10 прокси
       апплета прошёл её, библиотека затем отвергла его собственной проверкой и закрыла сеанс молча. */
    template<typename CommandMeta>
    ALWAYS_INLINE ams::sf::cmif::ServerMessageRuntimeMetadata GetCheckMetadata(bool is_domain) {
        const auto command = CommandMeta::RuntimeMetadata;
        if (!is_domain) {
            return command;
        }

        constexpr size_t ObjectIdSize = sizeof(ams::sf::cmif::DomainObjectId);
        return ams::sf::cmif::ServerMessageRuntimeMetadata{
            .in_data_size            = static_cast<u16>(command.GetInDataSize()  + command.GetInObjectCount() * ObjectIdSize),
            .unaligned_out_data_size = static_cast<u16>(command.GetOutDataSize() + command.GetOutObjectCount() * ObjectIdSize),
            .in_headers_size         = static_cast<u8>(command.GetInHeadersSize()  + sizeof(::CmifDomainInHeader)),
            .out_headers_size        = static_cast<u8>(command.GetOutHeadersSize() + sizeof(::CmifDomainOutHeader)),
            .in_object_count         = 0,
            .out_object_count        = 0,
        };
    }

    /* Проверяет запрос по аргументам Arguments теми же средствами, которыми пользуется библиотека:
       число объектов входа, служебные поля, буферы, объекты входа из домена. Ничего не меняет ни в буфере
       запроса, ни в обработчиках библиотеки: те подключаются к цепочке только один раз, при настоящем
       разборе, и проверка их не касается. */
    template<typename... Arguments>
    ALWAYS_INLINE Result CheckRequestFitsDeclaration(const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
        using CommandMeta = ams::sf::impl::CommandMetaInfo<Arguments...>;

        /* На сеансе-домене библиотека требует то же число объектов входа, что объявлено в команде.
           Число стоит в заголовке сообщения домена. Перед обработчиком данные идут так: заголовок домена,
           заголовок команды, данные команды. Обработчик получает указатель на данные, поэтому заголовок
           домена лежит на два заголовка раньше. Заголовок сверяется с тем, что получил обработчик: иначе
           это не сообщение домена, и читать в нём ничего нельзя. */
        const bool is_domain = ctx.processor != nullptr;
        if (is_domain) {
            constexpr size_t HeadersSize = sizeof(::CmifDomainInHeader) + sizeof(::CmifInHeader);
            const auto *domain_header = reinterpret_cast<const ::CmifDomainInHeader *>(in_raw_data.GetAddress() - HeadersSize);
            const bool is_domain_message = domain_header->type == ::CmifDomainRequestType_SendMessage
                                        && static_cast<size_t>(domain_header->data_size) == in_raw_data.GetSize() + sizeof(::CmifInHeader);
            R_UNLESS(is_domain_message, ams::sf::cmif::ResultInvalidInHeader());
            R_UNLESS(domain_header->num_in_objects == CommandMeta::RuntimeMetadata.GetInObjectCount(), ams::sf::cmif::ResultInvalidNumInObjects());
        } else {
            R_UNLESS(CommandMeta::RuntimeMetadata.GetInObjectCount() == 0, ams::sf::cmif::ResultInvalidNumInObjects());
        }

        const auto runtime_metadata = GetCheckMetadata<CommandMeta>(is_domain);

        ams::sf::impl::HipcCommandProcessor<CommandMeta> processor;
        R_TRY(processor.PrepareForProcess(ctx, runtime_metadata));

        std::array<ams::sf::cmif::PointerAndSize, CommandMeta::NumBuffers> buffers;
        std::array<bool, CommandMeta::NumBuffers> is_map_alias = {};
        R_TRY((ams::sf::impl::HipcCommandProcessor<CommandMeta>::ProcessBuffers(ctx, buffers, is_map_alias, runtime_metadata)));

        /* Объекты входа берутся из домена сеанса: для команды без них проверка не нужна. */
        if constexpr (CommandMeta::NumInObjects > 0) {
            ams::sf::impl::InOutObjectHolder<CommandMeta::NumInObjects, CommandMeta::NumOutObjects> in_out_objects;
            R_TRY(in_out_objects.GetInObjects(ctx.processor));
            R_TRY((in_out_objects.template ValidateInObjects<typename CommandMeta::InObjects>()));
        }

        R_SUCCEED();
    }

    /* Обработчик текущей команды вызван библиотекой. Пока ложно, отказ библиотеки относится к её собственной
       проверке до обработчика. Защищённые команды обслуживает один поток менеджера апплета, как и контекст. */
    inline constinit bool g_handler_entered = false;

    ALWAYS_INLINE void NoteHandlerEntered() {
        g_handler_entered = true;
    }

    template<typename Variant>
    struct VariantRunner;

    template<auto InvokeImpl, typename... Arguments>
    struct VariantRunner<CommandVariant<InvokeImpl, std::tuple<Arguments...>>> {
        static ALWAYS_INLINE Result Fits(const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            R_RETURN((CheckRequestFitsDeclaration<Arguments...>(ctx, in_raw_data)));
        }

        /* Обычный вызов команды библиотекой: она повторяет проверку, разбирает аргументы и вызывает обработчик.
           Обёртка обработчика отмечает его вызов: отказ без этой отметки значит, что запрос отвергла сама
           библиотека до обработчика. */
        static ALWAYS_INLINE Result Run(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            R_RETURN((ams::sf::impl::InvokeServiceCommandImplCommon<ams::sf::impl::CommandMetaInfo<Arguments...>, Arguments...>(out_header_ptr, ctx, in_raw_data,
                +[](::ams::sf::IServiceObject *object, Arguments &&... args) -> Result {
                    ams::runx::sf::impl::NoteHandlerEntered();
                    R_RETURN(InvokeImpl(object, std::forward<Arguments>(args)...));
                })));
        }
    };

    template<auto FitsImpl, auto RunImpl>
    struct VariantRunner<RawCommandVariant<FitsImpl, RunImpl>> {
        static ALWAYS_INLINE Result Fits(const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            R_RETURN(FitsImpl(ctx, in_raw_data));
        }

        /* Собственный обработчик отвечает готовым ответом или передачей запроса настоящей службе. Прочий отказ
           библиотека превратила бы в закрытие сеанса без ответа, поэтому и он передаёт запрос службе. */
        static ALWAYS_INLINE Result Run(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            ams::runx::sf::impl::NoteHandlerEntered();
            const Result result = RunImpl(out_header_ptr, ctx, in_raw_data);
            if (R_FAILED(result) && !sm::mitm::ResultShouldForwardToSession::Includes(result)) {
                ams::runx::LogLine("Собственный обработчик команды вернул отказ %u-%u, запрос передан настоящей службе без обработки",
                                   static_cast<unsigned>(result.GetModule()), static_cast<unsigned>(result.GetDescription()));
                R_RETURN(sm::mitm::ResultShouldForwardToSession());
            }
            R_RETURN(result);
        }
    };

    /* Текст вида «Передача PID 1, статиков 0, буферов на вход 1, на выход 0, на обмен 0, дескрипторов
       копии 1 и перемещения 0, слов данных 16»: служебные поля запроса, без его данных. */
    void DescribeRequestShape(char *text, size_t text_size, const ::HipcParsedRequest &request);

    /* Текст вида «вход 128 байт (режим 0); выход 4 байт (режим 0); статика 8 байт; ». Пустая строка,
       если буферов нет. */
    void DescribeRequestBuffers(char *text, size_t text_size, const ::HipcParsedRequest &request);

    /* Контекст разбора команды, которая разбирается сейчас. Нужен обработчику, который передаёт исходный
       запрос настоящей службе: в контексте лежат сеанс и служебные поля запроса. Защищённые команды
       обслуживает один поток менеджера апплета, и команды на нём разбираются по одной, поэтому одной
       ячейки достаточно. Заполняется на время вызова обработчика. */
    inline constinit const ams::sf::cmif::ServiceDispatchContext *g_dispatch_context = nullptr;

    ALWAYS_INLINE const ams::sf::cmif::ServiceDispatchContext *GetDispatchContext() {
        return g_dispatch_context;
    }

    /* Тот же контекст для обработчика, который готовит ответ сам: контекст заполняется на время вызова
       обработчика изменяемым, поэтому изменение допустимо. */
    ALWAYS_INLINE ams::sf::cmif::ServiceDispatchContext *GetMutableDispatchContext() {
        return const_cast<ams::sf::cmif::ServiceDispatchContext *>(g_dispatch_context);
    }

    /* Пишет служебные поля запроса, который не подошёл ни под один вид, и результат последней проверки.
       Данные запроса не пишутся. Из заголовка домена пишутся только размеры и номера объектов входа. */
    void LogRequestShape(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data, Result check_result);

    /* Пишет то же для запроса, который защита приняла, а библиотека отвергла до обработчика. */
    void LogRejectedBeforeHandler(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data, Result result);

    /* Вызывает первый вид, которому соответствует запрос. Если такого нет, запрос передаётся настоящей службе.
       Проверка последнего вида повторяется для журнала: её результат показывает, какая проверка не прошла.
       Проверка ничего не меняет, поэтому повтор безопасен.
       Отказ библиотеки до обработчика тоже передаётся настоящей службе: обработчик не вызван, службе ничего
       не отправлено и ответ не готовился, поэтому сохранённый запрос уходит ей байт в байт, как команда без
       обработчика. Иначе библиотека закрыла бы сеанс клиента без ответа и без записи в журнал (сборки 0.2.12
       и 0.2.13). */
    template<typename Variants, typename NameTrait, u32 CommandId, size_t Index = 0>
    ALWAYS_INLINE Result InvokeFittingVariant(::CmifOutHeader **out_header_ptr, ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
        using Runner = VariantRunner<std::tuple_element_t<Index, Variants>>;

        /* Первая строка пути команды: защита начата, обработчик ещё не вызван. */
        if (Index == 0 && ams::runx::IsCommandTraceEnabled()) {
            ams::runx::LogLine("Защита команд: начата обработка команды %u объекта «%s»", static_cast<unsigned>(CommandId), NameTrait::Name);
        }

        if (R_SUCCEEDED(Runner::Fits(ctx, in_raw_data))) {
            g_dispatch_context = std::addressof(ctx);
            g_handler_entered  = false;
            const Result result = Runner::Run(out_header_ptr, ctx, in_raw_data);
            g_dispatch_context = nullptr;

            if (R_FAILED(result) && !g_handler_entered) {
                LogRejectedBeforeHandler(NameTrait::Name, CommandId, ctx, in_raw_data, result);
                R_RETURN(sm::mitm::ResultShouldForwardToSession());
            }
            R_RETURN(result);
        }

        if constexpr (Index + 1 < std::tuple_size_v<Variants>) {
            R_RETURN((InvokeFittingVariant<Variants, NameTrait, CommandId, Index + 1>(out_header_ptr, ctx, in_raw_data)));
        }

        LogRequestShape(NameTrait::Name, CommandId, ctx, in_raw_data, Runner::Fits(ctx, in_raw_data));
        R_RETURN(sm::mitm::ResultShouldForwardToSession());
    }

    /* Запись таблицы команд с защищённым обработчиком. Аргументы те же, что у MakeServiceCommandMeta
       библиотеки; Interface это класс интерфейса, Concrete это созданный библиотекой класс объекта. */
    template<hos::Version Low, hos::Version High, u32 CommandId, auto CommandImpl, typename Return, typename Concrete, typename Interface, typename... Arguments>
    consteval inline ams::sf::cmif::ServiceCommandMeta MakeGuardedServiceCommandMeta() {
        using Variants = decltype(GuardedCommand<Interface, CommandId>::template GetVariants<CommandImpl, Concrete, Arguments...>());

        return {
            .hosver_low  = Low,
            .hosver_high = High,
            .cmd_id      = static_cast<u32>(CommandId),
            .handler     = ::ams::runx::sf::impl::InvokeFittingVariant<Variants, GuardedInterfaceName<Interface>, CommandId>,
        };
    }

}

/* Запись таблицы команд с защищённым обработчиком. По аргументам совпадает с макросом библиотеки
   AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER.

   Подмена действует только внутри блока вида:
       #pragma push_macro("AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER")
       #undef AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER
       #define AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER RUNX_SF_GUARDED_SERVICE_COMMAND_META_HOLDER
       ...описания интерфейсов...
       #pragma pop_macro("AMS_SF_IMPL_DEFINE_INTERFACE_SERVICE_COMMAND_META_HOLDER")
   Ограничение обязательное: таблица команд интерфейса должна быть определена одинаково во всех файлах,
   где она используется. Интерфейсы, описанные в других файлах со штатным макросом библиотеки, защищены
   быть не могут. */
#define RUNX_SF_GUARDED_SERVICE_COMMAND_META_HOLDER(CLASSNAME, CMD_ID, RETURN, NAME, ARGS, ARGNAMES, VERSION_MIN, VERSION_MAX)                                                            \
        template<typename Interface, typename A> struct NAME##ServiceCommandMetaHolder;                                                                                                     \
                                                                                                                                                                                           \
        template<typename Interface, typename ...Arguments>                                                                                                                                \
            requires std::same_as<std::tuple<Arguments...>, NAME##ArgumentsType>                                                                                                           \
        struct NAME##ServiceCommandMetaHolder<Interface, std::tuple<Arguments...>> {                                                                                                       \
            static constexpr auto Value = ::ams::runx::sf::impl::MakeGuardedServiceCommandMeta<VERSION_MIN, VERSION_MAX, CMD_ID, &Interface::AMS_SF_IMPL_SYNC_FUNCTION_NAME(NAME), RETURN, Interface, CLASSNAME, Arguments...>(); \
        };
