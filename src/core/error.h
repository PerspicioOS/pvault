// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QString>
#include <exception>

// Erro do núcleo, já com o texto que pode ser mostrado à pessoa. Nunca inclui conteúdo do
// cofre: nem senhas, nem nomes, nem trechos dos arquivos lidos.
class PError : public std::exception
{
public:
    enum Code {
        Generic,
        WrongKey,       // senha ou arquivo-chave incorretos
        Corrupted,      // o conteúdo não passou na verificação de integridade
        Unsupported,    // formato ou versão que o PVault não lê
        Invalid,        // arquivo malformado ou valor fora dos limites
        Io,             // leitura ou gravação no disco
        Uncertain,      // nome já publicado ou transação pendente
        Conflict,       // o arquivo mudou no disco desde a última leitura
        Demanding       // exige muita memória ou tempo: só com a confirmação da pessoa
    };
    PError(Code code, const QString &message) : m_code(code), m_message(message), m_utf8(message.toUtf8()) {}
    // Literais estáticos evitam nova conversão UTF-8 ao tratar falta de memória.
    static PError allocation(bool uncertain) noexcept
    {
        return uncertain
            ? PError(Uncertain, QStringLiteral("Memória insuficiente. Preserve o registro e reabra os cofres."), QByteArrayLiteral("Uncertain after allocation failure"))
            : PError(Generic, QStringLiteral("Memória insuficiente antes da gravação."), QByteArrayLiteral("Allocation failure before write"));
    }
    Code code() const { return m_code; }
    QString message() const { return m_message; }
    const char *what() const noexcept override { return m_utf8.constData(); }

private:
    PError(Code code, const QString &s, const QByteArray &bytes) noexcept : m_code(code), m_message(s), m_utf8(bytes) {}
    Code m_code;
    QString m_message;
    QByteArray m_utf8;
};
