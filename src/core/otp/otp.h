// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "../crypto/secret.h"

#include <QByteArray>
#include <QList>
#include <QString>
#include <optional>

// Conta de verificação em duas etapas: TOTP (RFC 6238), HOTP (RFC 4226) e Steam Guard
struct OtpAccount
{
    enum Type { Totp, Hotp, Steam };
    enum Algorithm { Sha1, Sha256, Sha512 };

    Type type = Totp;
    Algorithm algorithm = Sha1;
    int digits = 6;
    int period = 30;
    quint64 counter = 0;
    QByteArray secret;       // bytes, já decodificados do Base32
    QString issuer;          // serviço ("GitHub")
    QString account;         // conta ("ana@exemplo.com")

    ~OtpAccount() { wipe(secret); }

    static constexpr int kMinDigits = 6;          // contas novas
    static constexpr int kMinDigitsCompat = 4;    // só o que já existe em cofres e outros aplicativos
    static constexpr quint64 kMaxCounter = 0x7FFFFFFFFFFFFFFFull; // o que todos os formatos representam
    enum class Digits { Standard, Compatible };
    void validate(Digits rule = Digits::Standard) const; // PError se algum valor estiver fora dos limites
    bool shortCode() const { return type != Steam && digits < kMinDigits; }
    QString codeAt(qint64 unixSeconds) const;       // TOTP e Steam
    QString codeForCounter(quint64 counter) const;  // HOTP
    int secondsLeft(qint64 unixSeconds) const;
    bool sameSecretAs(const OtpAccount &o) const { return type == o.type && secret == o.secret; }
};

namespace Base32 {
// Aceita minúsculas, espaços, hífens e "="; qualquer outra coisa é erro (nullopt)
// O "=" só no fim e na conta certa, e nenhum comprimento impossível (resto 1, 3 ou 6 na divisão por
// 8). Bits que sobram no último caractere não fazem parte da chave: os autenticadores os ignoram,
// porque há serviços que sorteiam letras em vez de codificar bytes. spareBits avisa quando não são
// zero, o que numa chave digitada costuma ser erro de cópia.
std::optional<QByteArray> decode(const QString &text, bool *spareBits = nullptr);
QString encode(const QByteArray &data); // sem "="
}

namespace OtpAuth {
// otpauth://… e steam://…; PError se for inválido
OtpAccount parse(const QString &uri, OtpAccount::Digits rule = OtpAccount::Digits::Standard);
QString toUri(const OtpAccount &account, bool keepassxcSteam = false);
// Segredo digitado à mão ou URI colado
OtpAccount fromUserInput(const QString &text, OtpAccount::Digits rule = OtpAccount::Digits::Standard, bool *spareBits = nullptr);
OtpAccount::Algorithm algorithmFromName(const QString &name);
QString algorithmName(OtpAccount::Algorithm algorithm);
}

// QR Code "Transferir contas" do Google Authenticator (otpauth-migration://offline?data=…)
namespace GoogleMigration {
struct Payload {
    QList<OtpAccount> accounts;
    int batchSize = 1, batchIndex = 0, batchId = 0;
    int skipped = 0;         // tipos que o PVault não conhece (ex.: MD5)
};
bool isMigrationUri(const QString &uri);
Payload parse(const QString &uri);
// Só o que o Google Authenticator aceita: 6 ou 8 dígitos e período de 30 s
bool canExport(const OtpAccount &account);
QStringList toUris(const QList<OtpAccount> &accounts, int perCode = 10);
}
