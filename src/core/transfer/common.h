// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "../bytes.h"
#include "../crypto/crypto.h"
#include "transfer.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

// Peças internas compartilhadas pelos leitores e gravadores
namespace Transfer {

[[noreturn]] inline void malformed() { throw PError(PError::Invalid, QStringLiteral("O arquivo está malformado ou incompleto.")); }
[[noreturn]] inline void wrongPassword() { throw PError(PError::WrongKey, QStringLiteral("Senha incorreta ou arquivo danificado.")); }

QJsonObject parseObject(const QByteArray &json);   // com a profundidade conferida antes de interpretar
QJsonArray parseArray(const QByteArray &json);
QByteArray base64(const QJsonValue &value);        // estrito; vazio ou inválido é erro
QByteArray hex(const QJsonValue &value);
QString text(const QJsonValue &value);             // número e booleano viram texto; null, vazio
// "1 conta ficou…" ou "%1 contas ficaram…"
inline QString counted(int n, const QString &one, const QString &many) { return n == 1 ? one : many.arg(n); }
QString newId();                                   // UUID v4

// Põe o 2FA no item; se não der para entender, guarda o texto como campo extra e avisa
void attachOtp(Record &record, const QString &value, QStringList &warnings);
Record otpRecord(const OtpAccount &account);
void addField(Record &record, const QString &name, const QString &value, bool secret = false);
OtpAccount accountOf(const Record &record);        // com título e usuário do item

struct BitwardenKeys { SecureKey enc, mac; };
BitwardenKeys bitwardenKeys(const QJsonObject &file, const Passphrase &password);
QByteArray bitwardenDecrypt(const QString &encString, const BitwardenKeys &keys);
QString bitwardenEncrypt(const QByteArray &plain, const BitwardenKeys &keys);

SecureKey protonAuthenticatorKey(const Passphrase &password, const QByteArray &salt);
inline QByteArray protonAuthenticatorAad() { return QByteArrayLiteral("proton.authenticator.export.v1"); }
SecureKey enteKey(const Passphrase &password, const QByteArray &salt, quint64 opsLimit, quint64 memLimit);

Result readPasswords(const Source &source, const Passphrase &password, const QByteArray &keyFile);
Result readAuthenticators(const Source &source, const Passphrase &password);

}
