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
                ShapeText(char *text, size_t size, const char *title) : m_text(text), m_size(size), m_used(util::Strlcpy(text, title, size)) {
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

    void LogRequestShape(const char *interface_name, u32 command_id, const ams::sf::cmif::ServiceDispatchContext &ctx, Result check_result) {
        const auto pid = static_cast<unsigned long>(ctx.request.meta.send_pid != 0 ? ctx.request.pid : 0);

        char shape[0x180];
        DescribeRequestShape(shape, sizeof(shape), ctx.request);

        ams::runx::LogLine("Процесс %016lx, %s, команда %u: запрос не подходит под объявление команды и передан настоящей службе без обработки. Последняя проверка вернула %u-%u. %s",
                           pid, interface_name, static_cast<unsigned>(command_id),
                           static_cast<unsigned>(check_result.GetModule()), static_cast<unsigned>(check_result.GetDescription()), shape);

        char buffers[0x180];
        DescribeRequestBuffers(buffers, sizeof(buffers), ctx.request);
        if (buffers[0] != '\0') {
            ams::runx::LogLine("Процесс %016lx, %s, команда %u: буферы запроса: %s", pid, interface_name, static_cast<unsigned>(command_id), buffers);
        }
    }

}
