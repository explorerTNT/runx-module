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
#include "runx_sf_guard.hpp"

namespace ams::runx::sf::impl {

    namespace {

        /* Дописывает текст к строке ограниченного размера и не выходит за её границы. */
        class ShapeText {
            private:
                char *m_text;
                size_t m_size;
                size_t m_used;
            public:
                /* Метка: строка уже заполнена, текст дописывается в её конец. */
                struct KeepText{};

                ShapeText(char *text, size_t size, const char *title) : m_text(text), m_size(size), m_used(util::Strlcpy(text, title, size)) {
                    this->Clamp();
                }

                ShapeText(char *text, size_t size, KeepText) : m_text(text), m_size(size), m_used(std::strlen(text)) {
                    this->Clamp();
                }

                void Append(const char *format, ...) __attribute__((format(printf, 2, 3)));

                void AppendBuffers(const char *title, const HipcBufferDescriptor *descriptors, size_t count) {
                    if (count == 0) {
                        return;
                    }
                    this->Append("%s", title);
                    for (size_t i = 0; i < count && i < 8; i++) {
                        this->Append("%s%u байт (режим %u)", i == 0 ? " " : ", ",
                                     static_cast<unsigned>(hipcGetBufferSize(std::addressof(descriptors[i]))),
                                     static_cast<unsigned>(descriptors[i].mode));
                    }
                    this->Append("; ");
                }

                void AppendStatics(const HipcStaticDescriptor *descriptors, size_t count) {
                    if (count == 0) {
                        return;
                    }
                    this->Append("статика");
                    for (size_t i = 0; i < count && i < 8; i++) {
                        this->Append("%s%u байт", i == 0 ? " " : ", ",
                                     static_cast<unsigned>(hipcGetStaticSize(std::addressof(descriptors[i]))));
                    }
                    this->Append("; ");
                }

                /* Поля заголовка домена: запрос пришёл на сеансе-домене, когда у контекста есть процессор домена.
                   Заголовок лежит на два заголовка раньше данных команды, полученных обработчиком. Пишутся размер
                   сообщения по заголовку (заголовок команды и данные команды) и номера объектов входа: они стоят
                   сразу за данными команды. Идентификатор объекта, к которому адресован запрос, не пишется. */
                void AppendDomain(const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
                    if (ctx.processor == nullptr) {
                        return;
                    }

                    const auto *domain_header = reinterpret_cast<const ::CmifDomainInHeader *>(in_raw_data.GetAddress() - sizeof(::CmifDomainInHeader) - sizeof(::CmifInHeader));
                    const u32 message_size = domain_header->data_size;
                    const u32 data_size    = message_size >= sizeof(::CmifInHeader) ? message_size - sizeof(::CmifInHeader) : 0;
                    const u32 object_count = static_cast<u32>(domain_header->num_in_objects);
                    this->Append(". Домен: сообщение %u байт, из них данные команды %u байт, объектов входа %u",
                                 static_cast<unsigned>(message_size), static_cast<unsigned>(data_size),
                                 static_cast<unsigned>(object_count));

                    const u32 count = std::min<u32>(object_count, 8);
                    if (count > 0) {
                        const auto *ids = reinterpret_cast<const u32 *>(in_raw_data.GetAddress() + in_raw_data.GetSize());
                        this->Append(" (номера");
                        for (u32 i = 0; i < count; i++) {
                            u32 id;
                            std::memcpy(std::addressof(id), ids + i, sizeof(id));
                            this->Append("%s%u", i == 0 ? " " : ", ", static_cast<unsigned>(id));
                        }
                        this->Append(")");
                    }
                }
            private:
                void Clamp() {
                    if (m_used >= m_size) {
                        m_used         = m_size - 1;
                        m_text[m_used] = '\0';
                    }
                }
        };

        void ShapeText::Append(const char *format, ...) {
            if (m_used + 1 >= m_size) {
                return;
            }

            /* Список аргументов принимает VSNPrintf: SNPrintf вариадический и понял бы va_list как один аргумент. */
            std::va_list vl;
            va_start(vl, format);
            m_used += static_cast<size_t>(util::VSNPrintf(m_text + m_used, m_size - m_used, format, vl));
            va_end(vl);
            this->Clamp();
        }

        /* Дописывает к готовому описанию запроса поля заголовка домена. */
        void AppendDomainShape(char *text, size_t text_size, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data) {
            ShapeText shape(text, text_size, ShapeText::KeepText{});
            shape.AppendDomain(ctx, in_raw_data);
        }

        /* Строки журнала для запроса, который передаётся настоящей службе без обработки: причина, результат
           последней проверки, служебные поля, поля заголовка домена, буферы. Данные запроса не пишутся. */
        void LogForwardedRequest(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data, const char *reason, Result check_result) {
            const auto pid = static_cast<unsigned long>(ctx.request.meta.send_pid != 0 ? ctx.request.pid : 0);

            char shape[0x300];
            DescribeRequestShape(shape, sizeof(shape), ctx.request);
            AppendDomainShape(shape, sizeof(shape), ctx, in_raw_data);

            ams::runx::LogLine("Процесс %016lx, %s, команда %u: %s Последняя проверка вернула %u-%u. %s",
                               pid, interface_name, static_cast<unsigned>(command_id), reason,
                               static_cast<unsigned>(check_result.GetModule()), static_cast<unsigned>(check_result.GetDescription()), shape);

            char buffers[0x180];
            DescribeRequestBuffers(buffers, sizeof(buffers), ctx.request);
            if (buffers[0] != '\0') {
                ams::runx::LogLine("Процесс %016lx, %s, команда %u: буферы запроса: %s", pid, interface_name, static_cast<unsigned>(command_id), buffers);
            }
        }

    }

    void DescribeRequestShape(char *text, size_t text_size, const HipcParsedRequest &request) {
        ShapeText shape(text, text_size, "");
        const auto &meta = request.meta;

        shape.Append("Передача PID %u, статиков %u, буферов на вход %u, на выход %u, на обмен %u, дескрипторов копии %u и перемещения %u, слов данных %u",
                     static_cast<unsigned>(meta.send_pid), static_cast<unsigned>(meta.num_send_statics),
                     static_cast<unsigned>(meta.num_send_buffers), static_cast<unsigned>(meta.num_recv_buffers),
                     static_cast<unsigned>(meta.num_exch_buffers), static_cast<unsigned>(meta.num_copy_handles),
                     static_cast<unsigned>(meta.num_move_handles), static_cast<unsigned>(meta.num_data_words));
    }

    void DescribeRequestBuffers(char *text, size_t text_size, const HipcParsedRequest &request) {
        const auto &meta = request.meta;
        const auto &data = request.data;
        const size_t buffer_count = static_cast<size_t>(meta.num_send_buffers) + meta.num_recv_buffers + meta.num_exch_buffers + meta.num_send_statics;

        if (buffer_count == 0) {
            if (text_size > 0) {
                text[0] = '\0';
            }
            return;
        }

        ShapeText shape(text, text_size, "");
        shape.AppendBuffers("вход", data.send_buffers, meta.num_send_buffers);
        shape.AppendBuffers("выход", data.recv_buffers, meta.num_recv_buffers);
        shape.AppendBuffers("обмен", data.exch_buffers, meta.num_exch_buffers);
        shape.AppendStatics(data.send_statics, meta.num_send_statics);
    }

    void LogRequestShape(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data, Result check_result) {
        /* Объект входа, которого нет в домене модуля, это штатный случай: его создала настоящая служба без
           обёртки, и запрос к нему идёт туда же. */
        const char *reason = ams::sf::cmif::ResultInvalidNumInObjects::Includes(check_result)
                           ? "команда передаёт объекты входа, а закреплённая версия библиотеки их не разбирает; запрос передан настоящей службе без обработки."
                           : "запрос не подходит под объявление команды и передан настоящей службе без обработки.";
        LogForwardedRequest(interface_name, command_id, ctx, in_raw_data, reason, check_result);
    }

    void LogRejectedBeforeHandler(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, const ams::sf::cmif::PointerAndSize &in_raw_data, Result result) {
        LogForwardedRequest(interface_name, command_id, ctx, in_raw_data,
                            "защита приняла запрос, а библиотека отвергла его до обработчика; запрос передан настоящей службе без обработки.",
                            result);
    }

}
