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
#include "runx_ssl_connection_impl.hpp"
#include "shim/ssl_shim.h"
#include <stratosphere.hpp>

namespace ams::ssl::sf::impl {
namespace {

/* Предельный размер буфера имени: служба не принимает буфер длиннее 0xff байт. */
constexpr size_t HostNameBufferSizeMax = 0x100;

}

/* Трассировка команд включается файлом log-commands.flag. Пока она выключена, макрос сводится к одной проверке флага. */
#define RUNX_TRACE(COMMAND) ams::runx::TraceCommand(this->GetProgramId(), "соединение", COMMAND)

void SslConnectionImpl::TraceHandshakeCommand(const char *command) {
    /* В неблокирующем режиме клиент вызывает рукопожатие многократно, пока оно не завершится. */
    if (m_handshake_command_logged) {
        return;
    }
    m_handshake_command_logged = true;
    RUNX_TRACE(command);
}

void SslConnectionImpl::TraceDataCommand(const char *command) {
    /* Передача данных и ожидание готовности идут на каждом пакете. */
    if (m_data_command_logged) {
        return;
    }
    m_data_command_logged = true;
    RUNX_TRACE(command);
}

Result SslConnectionImpl::EnsureNotBlocked() {
    /* После блокировки запросы соединения службе не передаются. Исключение сделано только для чтения дескриптора сокета. */
    R_UNLESS(m_host_decision != ams::runx::HostNameDecision::Blocked, ams::runx::ResultHostNameBlocked());
    R_SUCCEED();
}

Result SslConnectionImpl::SetSocketDescriptor(u32 input_socket_fd, ams::sf::Out<u32> output_socket_fd) {
    RUNX_TRACE("SetSocketDescriptor");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetSocketDescriptor_sfMitm(m_forward_service.get(), input_socket_fd, output_socket_fd.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetHostName(const ams::sf::InBuffer &hostname) {
    R_TRY(this->EnsureNotBlocked());

    /* У команды нет отдельного поля длины: служба получает буфер и его размер, имя читается до завершающего нуля.
       Поэтому службе можно передать собственный буфер другого размера, чем у клиента. */
    const size_t hostname_size = hostname.GetSize();
    const char *host = reinterpret_cast<const char *>(hostname.GetPointer());
    if (host == nullptr) {
        host = "";
    }
    const size_t host_size = static_cast<size_t>(util::Strnlen(host, static_cast<int>(hostname_size)));

    ams::runx::CopyForLog(m_original_host, sizeof(m_original_host), host, host_size);

    const ams::runx::HostDecision decision = ams::runx::g_host_rules.Decide(host, host_size);

    switch (decision.type) {
    case ams::runx::HostDecisionType::Replace:
        {
            char replacement[ams::runx::ConfigLineLengthMax + 1];
            ams::runx::CopyForLog(replacement, sizeof(replacement), decision.replacement, static_cast<size_t>(util::Strlen(decision.replacement)));

            /* Службе уходит собственный буфер: новое имя с завершающим нулём. Размер передаётся свой,
               он не зависит от длины исходного имени, поэтому заменить можно и более короткое имя. */
            char replaced_buffer[HostNameBufferSizeMax];
            const size_t replacement_size = static_cast<size_t>(util::Strlen(decision.replacement));
            const size_t forwarded_size  = replacement_size + 1;
            const bool fits = forwarded_size <= sizeof(replaced_buffer);

            if (fits) {
                std::memset(replaced_buffer, 0, sizeof(replaced_buffer));
                std::memcpy(replaced_buffer, decision.replacement, replacement_size);
            }

            const ams::Result set_result = fits ? ams::Result(sslConnectionSetHostName_sfMitm(m_forward_service.get(), replaced_buffer, forwarded_size))
                                                : static_cast<ams::Result>(ams::runx::ResultHostNameBlocked());

            /* Замена должна удаться, иначе соединение ушло бы к исходному серверу. Поэтому при любой неудаче соединение блокируется. */
            m_host_decision = R_SUCCEEDED(set_result) ? ams::runx::HostNameDecision::Replaced
                                                      : ams::runx::HostNameDecision::Blocked;

            if (!fits) {
                ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "заблокировано (новое имя %s длиннее предела службы)", replacement);
            } else if (R_FAILED(set_result)) {
                ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "заблокировано (служба не приняла новое имя %s, ошибка %u-%u)", replacement, set_result.GetModule(), set_result.GetDescription());
            } else {
                ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "заменено на %s", replacement);
            }

            R_RETURN(set_result);
        }
    case ams::runx::HostDecisionType::Block:
        {
            /* Запрос службе не передаётся, соединение не устанавливается. */
            m_host_decision = ams::runx::HostNameDecision::Blocked;
            ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "заблокировано (%s)", decision.block_reason);

            R_RETURN(ams::runx::ResultHostNameBlocked());
        }
    default:
        {
            m_host_decision = ams::runx::HostNameDecision::Passed;
            ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "пропущено");

            R_RETURN(sslConnectionSetHostName_sfMitm(m_forward_service.get(), hostname.GetPointer(), hostname_size));
        }
    }
}

Result SslConnectionImpl::SetVerifyOption(const ams::ssl::sf::VerifyOption &option) {
    RUNX_TRACE("SetVerifyOption");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetVerifyOption_sfMitm(m_forward_service.get(), static_cast<u32>(option)));

    R_SUCCEED();
}

Result SslConnectionImpl::SetIoMode(const ams::ssl::sf::IoMode &mode) {
    RUNX_TRACE("SetIoMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetIoMode_sfMitm(m_forward_service.get(), static_cast<u32>(mode)));

    R_SUCCEED();
}

Result SslConnectionImpl::GetSocketDescriptor(ams::sf::Out<u32> socket_fd) {
    RUNX_TRACE("GetSocketDescriptor");
    /* Чтение дескриптора работает и для заблокированного соединения: клиент должен иметь возможность закрыть сокет. */
    R_TRY(sslConnectionGetSocketDescriptor_sfMitm(m_forward_service.get(), socket_fd.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetHostName(ams::sf::Out<u32> hostname_length, const ams::sf::OutBuffer &hostname) {
    RUNX_TRACE("GetHostName");
    R_TRY(this->EnsureNotBlocked());

    /* Имя отвечает настоящая служба, поэтому клиент получает именно то имя, которое в ней установлено, в том числе заменённое. */
    R_TRY(sslConnectionGetHostName_sfMitm(m_forward_service.get(), hostname_length.GetPointer(), hostname.GetPointer(), hostname.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetVerifyOption(ams::sf::Out<ams::ssl::sf::VerifyOption> option) {
    RUNX_TRACE("GetVerifyOption");
    R_TRY(this->EnsureNotBlocked());

    ams::ssl::sf::VerifyOption returned_value;
    R_TRY(sslConnectionGetVerifyOption_sfMitm(m_forward_service.get(), reinterpret_cast<u32 *>(std::addressof(returned_value))));

    option.SetValue(returned_value);

    R_SUCCEED();
}

Result SslConnectionImpl::GetIoMode(ams::sf::Out<ams::ssl::sf::IoMode> mode) {
    RUNX_TRACE("GetIoMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetIoMode_sfMitm(m_forward_service.get(), reinterpret_cast<u32 *>(mode.GetPointer())));

    R_SUCCEED();
}

void SslConnectionImpl::LogHandshakeResult(const char *command, Result result) {
    if (m_host_decision == ams::runx::HostNameDecision::Replaced) {
        /* Ожидание данных в неблокирующем режиме итогом не считается. */
        if (ams::runx::IsIoWouldBlock(result)) {
            return;
        }

        if (R_SUCCEEDED(result)) {
            ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "рукопожатие (%s) успешно", command);
        } else {
            ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "рукопожатие (%s) завершилось ошибкой %u-%u", command, result.GetModule(), result.GetDescription());
        }
    } else if (m_host_decision == ams::runx::HostNameDecision::NotSet && !m_handshake_logged) {
        /* Решение по имени принять нечего: соединение без имени пропускается как есть. */
        m_handshake_logged = true;
        ams::runx::LogLine("Процесс %016lx: рукопожатие без имени сервера, пропущено", static_cast<unsigned long>(this->GetProgramId()));
    }
}

Result SslConnectionImpl::DoHandshake() {
    this->TraceHandshakeCommand("DoHandshake");
    R_TRY(this->EnsureNotBlocked());

    const Result result = sslConnectionDoHandshake_sfMitm(m_forward_service.get());
    this->LogHandshakeResult("DoHandshake", result);

    R_RETURN(result);
}

Result SslConnectionImpl::DoHandshakeGetServerCert(ams::sf::Out<u32> buffer_size, ams::sf::Out<u32> certificates_count, const ams::sf::OutBuffer &server_cert_buffer) {
    this->TraceHandshakeCommand("DoHandshakeGetServerCert");
    R_TRY(this->EnsureNotBlocked());

    const Result result = sslConnectionDoHandshakeGetServerCert_sfMitm(m_forward_service.get(), buffer_size.GetPointer(), certificates_count.GetPointer(), server_cert_buffer.GetPointer(), server_cert_buffer.GetSize());
    this->LogHandshakeResult("DoHandshakeGetServerCert", result);

    R_RETURN(result);
}

Result SslConnectionImpl::Read(ams::sf::Out<u32> read_count, const ams::sf::OutBuffer &buffer) {
    this->TraceDataCommand("Read");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionRead_sfMitm(m_forward_service.get(), read_count.GetPointer(), buffer.GetPointer(), buffer.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::Write(const ams::sf::InBuffer &buffer, ams::sf::Out<u32> write_count) {
    this->TraceDataCommand("Write");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionWrite_sfMitm(m_forward_service.get(), buffer.GetPointer(), buffer.GetSize(), write_count.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::Pending(ams::sf::Out<u32> pending_count) {
    this->TraceDataCommand("Pending");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionPending_sfMitm(m_forward_service.get(), pending_count.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::Peek(ams::sf::Out<u32> peek_count, const ams::sf::OutBuffer &buffer) {
    this->TraceDataCommand("Peek");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionPeek_sfMitm(m_forward_service.get(), peek_count.GetPointer(), buffer.GetPointer(), buffer.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::Poll(const ams::ssl::sf::PollEvent &poll_event, u32 timeout, ams::sf::Out<ams::ssl::sf::PollEvent> out_poll_event) {
    this->TraceDataCommand("Poll");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionPoll_sfMitm(m_forward_service.get(), static_cast<u32>(poll_event), timeout, reinterpret_cast<u32 *>(out_poll_event.GetPointer())));

    R_SUCCEED();
}

Result SslConnectionImpl::GetVerifyCertError() {
    RUNX_TRACE("GetVerifyCertError");
    R_TRY(this->EnsureNotBlocked());

    /* Служба возвращает результат проверки сертификата после рукопожатия. */
    const Result result = sslConnectionGetVerifyCertError_sfMitm(m_forward_service.get());
    if (m_host_decision == ams::runx::HostNameDecision::Replaced && R_FAILED(result)) {
        ams::runx::LogConnectionLine(this->GetProgramId(), m_original_host, "проверка сертификата завершилась ошибкой %u-%u", result.GetModule(), result.GetDescription());
    }

    R_RETURN(result);
}

Result SslConnectionImpl::GetNeededServerCertBufferSize(ams::sf::Out<u32> needed_buffer_size) {
    RUNX_TRACE("GetNeededServerCertBufferSize");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetNeededServerCertBufferSize_sfMitm(m_forward_service.get(), needed_buffer_size.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetSessionCacheMode(const ams::ssl::sf::SessionCacheMode &mode) {
    RUNX_TRACE("SetSessionCacheMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetSessionCacheMode_sfMitm(m_forward_service.get(), static_cast<u32>(mode)));

    R_SUCCEED();
}

Result SslConnectionImpl::GetSessionCacheMode(ams::sf::Out<ams::ssl::sf::SessionCacheMode> mode) {
    RUNX_TRACE("GetSessionCacheMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetSessionCacheMode_sfMitm(m_forward_service.get(), reinterpret_cast<u32 *>(mode.GetPointer())));

    R_SUCCEED();
}

Result SslConnectionImpl::FlushSessionCache() {
    RUNX_TRACE("FlushSessionCache");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionFlushSessionCache_sfMitm(m_forward_service.get()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetRenegotiationMode(const ams::ssl::sf::RenegotiationMode &mode) {
    RUNX_TRACE("SetRenegotiationMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetRenegotiationMode_sfMitm(m_forward_service.get(), static_cast<u32>(mode)));

    R_SUCCEED();
}

Result SslConnectionImpl::GetRenegotiationMode(ams::sf::Out<ams::ssl::sf::RenegotiationMode> mode) {
    RUNX_TRACE("GetRenegotiationMode");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetRenegotiationMode_sfMitm(m_forward_service.get(), reinterpret_cast<u32 *>(mode.GetPointer())));

    R_SUCCEED();
}

Result SslConnectionImpl::SetOption(bool value, const ams::ssl::sf::OptionType &option) {
    RUNX_TRACE("SetOption");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetOption_sfMitm(m_forward_service.get(), value, static_cast<u32>(option)));

    R_SUCCEED();
}

Result SslConnectionImpl::GetOption(const ams::ssl::sf::OptionType &value, ams::sf::Out<bool> option) {
    RUNX_TRACE("GetOption");
    R_TRY(this->EnsureNotBlocked());

    bool returned_value;
    R_TRY(sslConnectionGetOption_sfMitm(m_forward_service.get(), static_cast<u32>(value), std::addressof(returned_value)));

    option.SetValue(returned_value);

    R_SUCCEED();
}

Result SslConnectionImpl::GetVerifyCertErrors(ams::sf::Out<u32> unk0, ams::sf::Out<u32> unk1, const ams::sf::OutBuffer &unk2) {
    RUNX_TRACE("GetVerifyCertErrors");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetVerifyCertErrors_sfMitm(m_forward_service.get(), unk0.GetPointer(), unk1.GetPointer(), unk2.GetPointer(), unk2.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetCipherInfo(u32 unk0, const ams::sf::OutBuffer &cipher_info) {
    RUNX_TRACE("GetCipherInfo");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetCipherInfo_sfMitm(m_forward_service.get(), unk0, cipher_info.GetPointer(), cipher_info.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetNextAlpnProto(const ams::sf::InBuffer &alpn_proto) {
    RUNX_TRACE("SetNextAlpnProto");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetNextAlpnProto_sfMitm(m_forward_service.get(), alpn_proto.GetPointer(), alpn_proto.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetNextAlpnProto(ams::sf::Out<ams::ssl::sf::AlpnProtoState> state, ams::sf::Out<u32> alpn_proto_out_size, const ams::sf::OutBuffer &alpn_proto) {
    RUNX_TRACE("GetNextAlpnProto");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetNextAlpnProto_sfMitm(m_forward_service.get(), reinterpret_cast<u32 *>(state.GetPointer()), alpn_proto_out_size.GetPointer(), alpn_proto.GetPointer(), alpn_proto.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetDtlsSocketDescriptor(u32 sock_fd, const ams::sf::InBuffer &sock_addr, ams::sf::Out<u32> out_sock_fd) {
    RUNX_TRACE("SetDtlsSocketDescriptor");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetDtlsSocketDescriptor_sfMitm(m_forward_service.get(), sock_fd, sock_addr.GetPointer(), sock_addr.GetSize(), out_sock_fd.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetDtlsHandshakeTimeout(const ams::sf::OutBuffer &timespan) {
    RUNX_TRACE("GetDtlsHandshakeTimeout");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetDtlsHandshakeTimeout_sfMitm(m_forward_service.get(), timespan.GetPointer(), timespan.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetPrivateOption(const ams::ssl::sf::OptionType &option, u32 value) {
    RUNX_TRACE("SetPrivateOption");
    R_TRY(this->EnsureNotBlocked());
    R_RETURN(sslConnectionSetPrivateOption_sfMitm(m_forward_service.get(), value, static_cast<u32>(option)));
}

Result SslConnectionImpl::SetSrtpCiphers(const ams::sf::InBuffer &ciphers) {
    RUNX_TRACE("SetSrtpCiphers");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetSrtpCiphers_sfMitm(m_forward_service.get(), ciphers.GetPointer(), ciphers.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetSrtpCipher(ams::sf::Out<u16> cipher) {
    RUNX_TRACE("GetSrtpCipher");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetSrtpCipher_sfMitm(m_forward_service.get(), cipher.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::ExportKeyingMaterial(const ams::sf::InBuffer &label, const ams::sf::InBuffer &context, const ams::sf::OutBuffer &material) {
    RUNX_TRACE("ExportKeyingMaterial");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionExportKeyingMaterial_sfMitm(m_forward_service.get(), label.GetPointer(), label.GetSize(), context.GetPointer(), context.GetSize(), material.GetPointer(), material.GetSize()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetIoTimeout(u32 timeout) {
    RUNX_TRACE("SetIoTimeout");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetIoTimeout_sfMitm(m_forward_service.get(), timeout));

    R_SUCCEED();
}

Result SslConnectionImpl::GetIoTimeout(ams::sf::Out<u32> timeout) {
    RUNX_TRACE("GetIoTimeout");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetIoTimeout_sfMitm(m_forward_service.get(), timeout.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::GetSessionTicket(const ams::sf::OutBuffer &session_ticket, ams::sf::Out<u32> out_session_ticket_size) {
    RUNX_TRACE("GetSessionTicket");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionGetSessionTicket_sfMitm(m_forward_service.get(), session_ticket.GetPointer(), session_ticket.GetSize(), out_session_ticket_size.GetPointer()));

    R_SUCCEED();
}

Result SslConnectionImpl::SetSessionTicket(const ams::sf::InBuffer &session_ticket) {
    RUNX_TRACE("SetSessionTicket");
    R_TRY(this->EnsureNotBlocked());
    R_TRY(sslConnectionSetSessionTicket_sfMitm(m_forward_service.get(), session_ticket.GetPointer(), session_ticket.GetSize()));

    R_SUCCEED();
}

RUNX_PASSTHROUGH_DEFINITIONS_CONNECTION(SslConnectionImpl)

}
