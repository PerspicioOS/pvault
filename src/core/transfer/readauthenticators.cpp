// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "common.h"

#include <QUrl>
#include <QUrlQuery>

using namespace Qt::StringLiterals;

namespace Transfer {
namespace {

// Junta os itens que não puderam ser lidos num único aviso, sem mostrar o conteúdo deles
struct Skipped {
    int unsupported = 0, trashed = 0;
    void report(QStringList &w) const
    {
        if (unsupported) w += counted(unsupported, u"1 conta não pôde ser lida ou usa um tipo de código que o PVault não gera, e ficou de fora."_s, u"%1 contas não puderam ser lidas ou usam um tipo de código que o PVault não gera, e ficaram de fora."_s);
        if (trashed) w += counted(trashed, u"1 conta que estava na lixeira não foi importada."_s, u"%1 contas que estavam na lixeira não foram importadas."_s);
    }
};

OtpAccount fromParts(const QString &type, const QString &secret, const QJsonObject &info, const QString &algorithmKey)
{
    OtpAccount a;
    const QString t = type.toLower();
    if (t == "hotp"_L1) a.type = OtpAccount::Hotp;
    else if (t == "steam"_L1) a.type = OtpAccount::Steam;
    else if (t != "totp"_L1 && !t.isEmpty()) throw PError(PError::Unsupported, {});
    const auto s = Base32::decode(secret);
    if (!s)
        throw PError(PError::Invalid, {});
    a.secret = *s;
    a.algorithm = a.type == OtpAccount::Steam ? OtpAccount::Sha1 : OtpAuth::algorithmFromName(info.value(algorithmKey).toString());
    a.digits = a.type == OtpAccount::Steam ? 5 : info.value("digits"_L1).toInt(6);
    a.period = info.value("period"_L1).toInt(30);
    a.counter = quint64(qMax<qint64>(0, info.value("counter"_L1).toInteger()));
    a.validate(OtpAccount::Digits::Compatible);
    return a;
}

Result aegis(const QJsonObject &db)
{
    if (!db.value("entries"_L1).isArray() || db.value("version"_L1).toInt() > 3)
        malformed();
    QHash<QString, QString> groups;
    for (const QJsonValue &g : db.value("groups"_L1).toArray())
        groups.insert(g["uuid"_L1].toString(), g["name"_L1].toString());
    Result out;
    Skipped n;
    for (const QJsonValue &e : db.value("entries"_L1).toArray()) {
        try {
            const QJsonObject info = e["info"_L1].toObject();
            OtpAccount a = fromParts(e["type"_L1].toString(), info.value("secret"_L1).toString(), info, u"algo"_s);
            a.issuer = text(e["issuer"_L1]);
            a.account = text(e["name"_L1]);
            Record r = otpRecord(a);
            r.notes = text(e["note"_L1]);
            r.favorite = e["favorite"_L1].toBool();
            const QString group = groups.value(e["groups"_L1].toArray().first().toString(), text(e["group"_L1])); // v1 e v2: nome direto
            if (!group.isEmpty())
                r.group = {group};
            out.records += r;
        } catch (const PError &) {
            ++n.unsupported;
        }
    }
    n.report(out.warnings);
    return out;
}

QByteArray aegisDecrypt(const QJsonObject &root, const Passphrase &password)
{
    const QJsonObject header = root.value("header"_L1).toObject();
    const QByteArray utf8 = password.view();
    SecureKey master;
    bool hasPasswordSlot = false;
    for (const QJsonValue &slot : header.value("slots"_L1).toArray()) {
        if (slot["type"_L1].toInt() != 1) // 1: senha; os outros são biometria
            continue;
        hasPasswordSlot = true;
        const QJsonObject params = slot["key_params"_L1].toObject();
        const SecureKey k = Crypto::scrypt(utf8, hex(slot["salt"_L1]), quint64(slot["n"_L1].toInteger()), quint32(slot["r"_L1].toInt()), quint32(slot["p"_L1].toInt()));
        try {
            QByteArray m = Crypto::aesGcmDecrypt(k.view(), hex(params.value("nonce"_L1)), hex(slot["key"_L1]) + hex(params.value("tag"_L1)));
            const auto clearMaster = qScopeGuard([&] { wipe(m); });
            if (m.size() == 32)
                master = SecureKey::take(m);
            break;
        } catch (const PError &e) {
            if (e.code() != PError::WrongKey)
                throw;
        }
    }
    if (!hasPasswordSlot)
        throw PError(PError::Unsupported, u"Este arquivo do Aegis não foi protegido por senha."_s);
    if (master.isEmpty())
        wrongPassword();
    const QJsonObject params = header.value("params"_L1).toObject();
    return Crypto::aesGcmDecrypt(master.view(), hex(params.value("nonce"_L1)), base64(root.value("db"_L1)) + hex(params.value("tag"_L1)));
}

Result twoFas(const QJsonArray &services, const QJsonArray &groupList)
{
    QHash<QString, QString> groups;
    for (const QJsonValue &g : groupList)
        groups.insert(g["id"_L1].toString(), g["name"_L1].toString());
    Result out;
    Skipped n;
    for (const QJsonValue &s : services) {
        try {
            const QJsonObject otp = s["otp"_L1].toObject();
            OtpAccount a = fromParts(otp.value("tokenType"_L1).toString(), s["secret"_L1].toString(), otp, u"algorithm"_s);
            a.issuer = text(s["name"_L1]);
            if (a.issuer.isEmpty())
                a.issuer = text(otp.value("issuer"_L1));
            a.account = text(otp.value("account"_L1));
            Record r = otpRecord(a);
            if (const QString g = groups.value(s["groupId"_L1].toString()); !g.isEmpty())
                r.group = {g};
            out.records += r;
        } catch (const PError &) {
            ++n.unsupported;
        }
    }
    n.report(out.warnings);
    return out;
}

Result protonAuthenticator(const QByteArray &data)
{
    const QJsonObject root = parseObject(data);
    if (!root.value("entries"_L1).isArray())
        malformed();
    if (root.value("version"_L1).toInt() != 1)
        throw PError(PError::Unsupported, u"Esta versão do arquivo do Proton Authenticator não é suportada."_s);
    Result out;
    Skipped n;
    for (const QJsonValue &e : root.value("entries"_L1).toArray()) {
        try {
            OtpAccount a = OtpAuth::parse(e["content"_L1]["uri"_L1].toString(), OtpAccount::Digits::Compatible);
            if (const QString name = text(e["content"_L1]["name"_L1]); !name.isEmpty())
                a.account = name;
            Record r = otpRecord(a);
            r.notes = text(e["note"_L1]);
            out.records += r;
        } catch (const PError &) {
            ++n.unsupported;
        }
    }
    n.report(out.warnings);
    return out;
}

// Um endereço otpauth por linha. O Ente acrescenta o parâmetro codeDisplay (JSON) com nota,
// etiquetas, fixado e lixeira; o Raivo e outros usam só o endereço.
Result otpList(const QByteArray &data)
{
    Result out;
    Skipped n;
    for (const QString &line : QString::fromUtf8(data).split(u'\n', Qt::SkipEmptyParts)) {
        if (line.trimmed().isEmpty())
            continue;
        try {
            Record r = otpRecord(OtpAuth::parse(line, OtpAccount::Digits::Compatible));
            const QUrlQuery query{QUrl(line.trimmed())};
            const QJsonObject d = QJsonDocument::fromJson(query.queryItemValue(u"codeDisplay"_s, QUrl::FullyDecoded).toUtf8()).object();
            if (d.value("trashed"_L1).toBool()) {
                ++n.trashed;
                continue;
            }
            r.favorite = d.value("pinned"_L1).toBool();
            r.notes = text(d.value("note"_L1));
            if (const QString tag = d.value("tags"_L1).toArray().first().toString(); !tag.isEmpty())
                r.group = {tag};
            out.records += r;
        } catch (const PError &) {
            ++n.unsupported;
        }
    }
    if (out.records.isEmpty())
        malformed();
    n.report(out.warnings);
    return out;
}

Result google(const QByteArray &data)
{
    Result out;
    QHash<int, QPair<int, QSet<int>>> batches; // id → (total, lidos)
    int skipped = 0;
    for (const QString &line : QString::fromUtf8(data).split(u'\n', Qt::SkipEmptyParts)) {
        const auto p = GoogleMigration::parse(line);
        auto &b = batches[p.batchId];
        b.first = p.batchSize;
        if (b.second.contains(p.batchIndex))
            continue;
        b.second.insert(p.batchIndex);
        skipped += p.skipped;
        for (const OtpAccount &a : p.accounts)
            out.records += otpRecord(a);
    }
    Skipped{skipped, 0}.report(out.warnings);
    for (const auto &b : std::as_const(batches))
        if (b.second.size() < b.first)
            out.warnings += u"Esta transferência tem %1 QR Codes e só %2 foram lidos. Importe os outros também."_s.arg(b.first).arg(b.second.size());
    return out;
}

}

Result readAuthenticators(const Source &s, const Passphrase &password)
{
    switch (s.format) {
    case Format::Aegis: return aegis(parseObject(s.data).value("db"_L1).toObject());
    case Format::AegisEncrypted: {
        const QJsonObject root = parseObject(s.data);
        if (root.value("version"_L1).toInt() != 1)
            throw PError(PError::Unsupported, u"Esta versão do arquivo do Aegis não é suportada."_s);
        QByteArray plain = aegisDecrypt(root, password);
        const auto clearPlain = qScopeGuard([&] { wipe(plain); });
        Result r = aegis(parseObject(plain));
        wipe(plain);
        return r;
    }
    case Format::TwoFas:
    case Format::TwoFasEncrypted: {
        const QJsonObject root = parseObject(s.data);
        if (root.value("schemaVersion"_L1).toInt() > 4)
            throw PError(PError::Unsupported, u"Esta versão do arquivo do 2FAS não é suportada."_s);
        const QJsonArray groups = root.value("groups"_L1).toArray();
        if (s.format == Format::TwoFas)
            return twoFas(root.value("services"_L1).toArray(), groups);
        const QStringList parts = root.value("servicesEncrypted"_L1).toString().split(u':');
        if (parts.size() != 3)
            malformed();
        const QByteArray utf8 = password.view();
        const SecureKey key = Crypto::pbkdf2Sha256(utf8, base64(parts.at(1)), 10000);
        QByteArray plain = Crypto::aesGcmDecrypt(key.view(), base64(parts.at(2)), base64(parts.at(0)));
        const auto clearPlain = qScopeGuard([&] { wipe(plain); });
        const QJsonArray services = parseArray(plain);
        wipe(plain);
        return twoFas(services, groups);
    }
    case Format::ProtonAuthenticator: return protonAuthenticator(s.data);
    case Format::ProtonAuthenticatorEncrypted: {
        const QJsonObject root = parseObject(s.data);
        if (root.value("version"_L1).toInt() != 1)
            throw PError(PError::Unsupported, u"Esta versão do arquivo do Proton Authenticator não é suportada."_s);
        const QByteArray content = base64(root.value("content"_L1));
        if (content.size() < 28)
            malformed();
        const SecureKey key = protonAuthenticatorKey(password, base64(root.value("salt"_L1)));
        QByteArray plain = Crypto::aesGcmDecrypt(key.view(), content.first(12), content.mid(12), protonAuthenticatorAad());
        const auto clearPlain = qScopeGuard([&] { wipe(plain); });
        Result r = protonAuthenticator(plain);
        wipe(plain);
        return r;
    }
    case Format::EnteEncrypted: {
        const QJsonObject root = parseObject(s.data), kdf = root.value("kdfParams"_L1).toObject();
        if (root.value("version"_L1).toInt() != 1)
            throw PError(PError::Unsupported, u"Esta versão do arquivo do Ente Auth não é suportada."_s);
        const SecureKey key = enteKey(password, base64(kdf.value("salt"_L1)), quint64(kdf.value("opsLimit"_L1).toInteger()), quint64(kdf.value("memLimit"_L1).toInteger()));
        QByteArray plain = Crypto::secretstreamDecrypt(key.view(), base64(root.value("encryptionNonce"_L1)), base64(root.value("encryptedData"_L1)));
        const auto clearPlain = qScopeGuard([&] { wipe(plain); });
        Result r = otpList(plain);
        wipe(plain);
        return r;
    }
    case Format::OtpAuthList: return otpList(s.data);
    case Format::GoogleMigration: return google(s.data);
    default: malformed();
    }
}

}
