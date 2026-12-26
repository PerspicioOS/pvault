// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "common.h"
#include "csv.h"
#include "../kdbx/kdbx.h"
#include "../vault.h"

using namespace Qt::StringLiterals;

namespace Transfer {
namespace {

QString iso(const QDateTime &t) { return (t.isValid() ? t : QDateTime::currentDateTimeUtc()).toUTC().toString(Qt::ISODateWithMs); }
QByteArray compact(const QJsonObject &o) { return QJsonDocument(o).toJson(QJsonDocument::Compact); }

QByteArray bitwarden(const QList<Record> &records)
{
    QHash<QString, QString> ids;
    QJsonArray folders, items;
    for (const Record &r : records) {
        QJsonObject o{{u"id"_s, newId()}, {u"organizationId"_s, QJsonValue()}, {u"folderId"_s, QJsonValue()}, {u"reprompt"_s, 0},
                      {u"name"_s, r.title}, {u"notes"_s, r.notes.isEmpty() ? QJsonValue() : QJsonValue(r.notes)}, {u"favorite"_s, r.favorite},
                      {u"collectionIds"_s, QJsonValue()}, {u"creationDate"_s, iso(r.created)}, {u"revisionDate"_s, iso(r.modified)}, {u"deletedDate"_s, QJsonValue()}};
        if (!r.group.isEmpty()) {
            const QString path = r.group.join(u'/');
            if (!ids.contains(path)) {
                ids.insert(path, newId());
                folders += QJsonObject{{u"id"_s, ids[path]}, {u"name"_s, path}};
            }
            o.insert(u"folderId"_s, ids[path]);
        }
        if (r.kind == Record::Note) {
            o.insert(u"type"_s, 2);
            o.insert(u"secureNote"_s, QJsonObject{{u"type"_s, 0}});
        } else {
            QJsonArray uris;
            if (!r.url.isEmpty())
                uris += QJsonObject{{u"match"_s, QJsonValue()}, {u"uri"_s, r.url}};
            QJsonValue totp;
            if (r.otp && r.otp->type == OtpAccount::Steam) totp = u"steam://"_s + Base32::encode(r.otp->secret);
            else if (r.otp) totp = OtpAuth::toUri(accountOf(r));
            o.insert(u"type"_s, 1);
            o.insert(u"login"_s, QJsonObject{{u"uris"_s, uris}, {u"username"_s, r.username}, {u"password"_s, r.password}, {u"totp"_s, totp}});
        }
        QJsonArray fields;
        for (const Record::Field &f : r.fields)
            fields += QJsonObject{{u"name"_s, f.name}, {u"value"_s, f.value}, {u"type"_s, f.secret ? 1 : 0}, {u"linkedId"_s, QJsonValue()}};
        if (!fields.isEmpty())
            o.insert(u"fields"_s, fields);
        items += o;
    }
    return QJsonDocument(QJsonObject{{u"encrypted"_s, false}, {u"folders"_s, folders}, {u"items"_s, items}}).toJson();
}

QByteArray bitwardenProtected(const QList<Record> &records, const Passphrase &password)
{
    QJsonObject o{{u"encrypted"_s, true}, {u"passwordProtected"_s, true}, {u"salt"_s, QString::fromLatin1(randomBytes(16).toBase64())},
                  {u"kdfType"_s, 0}, {u"kdfIterations"_s, 600000}};
    const BitwardenKeys keys = bitwardenKeys(o, password);
    QByteArray plain = bitwarden(records);
    const auto clearPlain = qScopeGuard([&] { wipe(plain); });
    o.insert(u"encKeyValidation_DO_NOT_EDIT"_s, bitwardenEncrypt(newId().toUtf8(), keys));
    o.insert(u"data"_s, bitwardenEncrypt(plain, keys));
    wipe(plain);
    return QJsonDocument(o).toJson();
}

QString mergedNotes(const Record &r)
{
    QString out = r.notes;
    for (const Record::Field &f : r.fields)
        out += (out.isEmpty() ? QString() : u"\n"_s) + f.name + u": "_s + f.value;
    return out;
}

QByteArray protonPassCsv(const QList<Record> &records)
{
    QList<QStringList> rows;
    for (const Record &r : records) {
        const bool email = r.username.contains(u'@');
        const auto secs = [](const QDateTime &t) { return QString::number((t.isValid() ? t : QDateTime::currentDateTime()).toSecsSinceEpoch()); };
        QString totp;
        if (r.otp)
            totp = r.otp->type == OtpAccount::Steam ? u"steam://"_s + Base32::encode(r.otp->secret) : OtpAuth::toUri(accountOf(r));
        rows += {r.kind == Record::Note ? u"note"_s : u"login"_s, r.title, r.url, email ? r.username : QString(), email ? QString() : r.username,
                 r.password, mergedNotes(r), totp, secs(r.created), secs(r.modified), r.group.isEmpty() ? u"PVault"_s : r.group.join(u" / "_s)};
    }
    return Csv::write({u"type"_s, u"name"_s, u"url"_s, u"email"_s, u"username"_s, u"password"_s, u"note"_s, u"totp"_s, u"createTime"_s, u"modifyTime"_s, u"vault"_s}, rows, false, "\r\n");
}

// Navegadores só aceitam senhas ligadas a um site
QByteArray browserCsv(const QList<Record> &records, bool firefox, QStringList *warnings)
{
    QList<QStringList> rows;
    int skipped = 0, otp = 0, notes = 0;
    for (const Record &r : records) {
        QString url = r.url.trimmed();
        if (!url.isEmpty() && !url.contains("://"_L1))
            url.prepend("https://"_L1);
        if (r.kind == Record::Note || r.password.isEmpty() || !(url.startsWith("http://"_L1) || url.startsWith("https://"_L1))) {
            ++skipped;
            continue;
        }
        otp += r.otp.has_value();
        if (firefox) {
            notes += !r.notes.isEmpty();
            const auto ms = [](const QDateTime &t) { return QString::number((t.isValid() ? t : QDateTime::currentDateTime()).toMSecsSinceEpoch()); };
            rows += {url, r.username, r.password, QString(), QString(), u'{' + newId() + u'}', ms(r.created), ms(r.modified), ms(r.modified)};
        } else {
            rows += {r.title, url, r.username, r.password, mergedNotes(r)};
        }
    }
    if (skipped) *warnings += counted(skipped, u"1 item sem senha ou sem endereço de site ficou de fora: navegadores não o aceitam."_s, u"%1 itens sem senha ou sem endereço de site ficaram de fora: navegadores não os aceitam."_s);
    if (otp) *warnings += counted(otp, u"O código 2FA de 1 item não cabe neste formato."_s, u"Os códigos 2FA de %1 itens não cabem neste formato."_s);
    if (notes) *warnings += counted(notes, u"As notas de 1 item não cabem neste formato."_s, u"As notas de %1 itens não cabem neste formato."_s);
    if (firefox)
        return Csv::write({u"url"_s, u"username"_s, u"password"_s, u"httpRealm"_s, u"formActionOrigin"_s, u"guid"_s, u"timeCreated"_s, u"timeLastUsed"_s, u"timePasswordChanged"_s}, rows, true, "\r\n");
    return Csv::write({u"name"_s, u"url"_s, u"username"_s, u"password"_s, u"note"_s}, rows);
}

QByteArray kdbx(const QList<Record> &records, const Passphrase &password)
{
    if (password.isEmpty())
        throw PError(PError::Invalid, u"Escolha uma senha para o arquivo exportado."_s);
    const Kdbx::Kdf kdf = Kdbx::Kdf::standard();
    Vault vault(Vault::createDocument(u"PVault"_s, kdf));
    vault.import(records);
    return Kdbx::write(*vault.document(), Kdbx::transformKey(Kdbx::compositeKey(password, {}), kdf));
}

// ---------- Autenticadores ----------

QJsonObject aegisDb(const QList<Record> &records)
{
    QHash<QString, QString> ids;
    QJsonArray entries, groups;
    for (const Record &r : records) {
        const OtpAccount a = accountOf(r);
        QJsonObject info{{u"secret"_s, Base32::encode(a.secret)}, {u"algo"_s, OtpAuth::algorithmName(a.algorithm)}, {u"digits"_s, a.type == OtpAccount::Steam ? 5 : a.digits}};
        if (a.type == OtpAccount::Hotp) info.insert(u"counter"_s, qint64(a.counter));
        else info.insert(u"period"_s, a.period);
        QJsonArray in;
        if (!r.group.isEmpty()) {
            const QString name = r.group.join(u" / "_s);
            if (!ids.contains(name)) {
                ids.insert(name, newId());
                groups += QJsonObject{{u"uuid"_s, ids[name]}, {u"name"_s, name}};
            }
            in += ids[name];
        }
        entries += QJsonObject{{u"type"_s, a.type == OtpAccount::Hotp ? u"hotp"_s : a.type == OtpAccount::Steam ? u"steam"_s : u"totp"_s},
                               {u"uuid"_s, newId()}, {u"name"_s, a.account}, {u"issuer"_s, a.issuer}, {u"note"_s, r.notes}, {u"favorite"_s, r.favorite},
                               {u"icon"_s, QJsonValue()}, {u"info"_s, info}, {u"groups"_s, in}};
    }
    return {{u"version"_s, 3}, {u"entries"_s, entries}, {u"groups"_s, groups}};
}

QByteArray aegis(const QList<Record> &records)
{
    return QJsonDocument(QJsonObject{{u"version"_s, 1}, {u"header"_s, QJsonObject{{u"slots"_s, QJsonValue()}, {u"params"_s, QJsonValue()}}}, {u"db"_s, aegisDb(records)}}).toJson();
}

QByteArray aegisEncrypted(const QList<Record> &records, const Passphrase &password)
{
    const auto h = [](const QByteArray &b) { return QString::fromLatin1(b.toHex()); };
    const SecureKey master = [] { QByteArray b = randomBytes(32); return SecureKey::take(b); }();
    const QByteArray salt = randomBytes(32), slotNonce = randomBytes(12), nonce = randomBytes(12);
    const QByteArray utf8 = password.view();
    const SecureKey k = Crypto::scrypt(utf8, salt, 32768, 8, 1);
    const QByteArray wrapped = Crypto::aesGcmEncrypt(k.view(), slotNonce, master.view());
    QByteArray plain = compact(aegisDb(records));
    const auto clearPlain = qScopeGuard([&] { wipe(plain); });
    const QByteArray db = Crypto::aesGcmEncrypt(master.view(), nonce, plain);
    wipe(plain);
    const QJsonObject slot{{u"type"_s, 1}, {u"uuid"_s, newId()}, {u"key"_s, h(wrapped.first(32))},
                           {u"key_params"_s, QJsonObject{{u"nonce"_s, h(slotNonce)}, {u"tag"_s, h(wrapped.last(16))}}},
                           {u"n"_s, 32768}, {u"r"_s, 8}, {u"p"_s, 1}, {u"salt"_s, h(salt)}, {u"repaired"_s, true}, {u"is_backup"_s, false}};
    return QJsonDocument(QJsonObject{{u"version"_s, 1},
                                     {u"header"_s, QJsonObject{{u"slots"_s, QJsonArray{slot}}, {u"params"_s, QJsonObject{{u"nonce"_s, h(nonce)}, {u"tag"_s, h(db.last(16))}}}}},
                                     {u"db"_s, QString::fromLatin1(db.first(db.size() - 16).toBase64())}}).toJson();
}

QByteArray twoFas(const QList<Record> &records)
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    QHash<QString, QString> ids;
    QJsonArray services, groups;
    int position = 0;
    for (const Record &r : records) {
        const OtpAccount a = accountOf(r);
        QJsonObject otp{{u"label"_s, a.account}, {u"account"_s, a.account}, {u"issuer"_s, a.issuer}, {u"digits"_s, a.type == OtpAccount::Steam ? 5 : a.digits},
                        {u"algorithm"_s, OtpAuth::algorithmName(a.algorithm)}, {u"source"_s, u"Manual"_s},
                        {u"tokenType"_s, a.type == OtpAccount::Hotp ? u"HOTP"_s : a.type == OtpAccount::Steam ? u"STEAM"_s : u"TOTP"_s}};
        if (a.type == OtpAccount::Hotp) otp.insert(u"counter"_s, qint64(a.counter));
        else otp.insert(u"period"_s, a.period);
        QJsonObject s{{u"name"_s, a.issuer}, {u"secret"_s, Base32::encode(a.secret)}, {u"updatedAt"_s, now}, {u"otp"_s, otp},
                      {u"order"_s, QJsonObject{{u"position"_s, position++}}},
                      {u"icon"_s, QJsonObject{{u"selected"_s, u"Label"_s}, {u"label"_s, QJsonObject{{u"text"_s, a.issuer.left(2).toUpper()}, {u"backgroundColor"_s, u"LightBlue"_s}}},
                                              {u"iconCollection"_s, QJsonObject{{u"id"_s, u"a5b3fb65-4ec5-43e6-8ec1-49e24ca9e7ad"_s}}}}}};
        if (!r.group.isEmpty()) {
            const QString name = r.group.join(u" / "_s);
            if (!ids.contains(name)) {
                ids.insert(name, newId());
                groups += QJsonObject{{u"id"_s, ids[name]}, {u"name"_s, name}, {u"isExpanded"_s, true}, {u"updatedAt"_s, now}};
            }
            s.insert(u"groupId"_s, ids[name]);
        }
        services += s;
    }
    return compact({{u"services"_s, services}, {u"groups"_s, groups}, {u"updatedAt"_s, now}, {u"schemaVersion"_s, 4},
                    {u"appVersionCode"_s, 5000000}, {u"appVersionName"_s, u"5.0.0"_s}, {u"appOrigin"_s, u"android"_s}});
}

QByteArray otpList(const QList<Record> &records)
{
    QByteArray out;
    for (const Record &r : records)
        out += OtpAuth::toUri(accountOf(r)).toUtf8() + '\n';
    return out;
}

QByteArray enteEncrypted(const QList<Record> &records, const Passphrase &password)
{
    // Limites "sensitive" da libsodium, os mesmos que o Ente usa
    const QByteArray salt = randomBytes(16);
    constexpr quint64 ops = 4, mem = 1073741824;
    const SecureKey key = enteKey(password, salt, ops, mem);
    QByteArray plain = otpList(records), header;
    const auto clearPlain = qScopeGuard([&] { wipe(plain); });
    const QByteArray data = Crypto::secretstreamEncrypt(key.view(), plain, &header);
    wipe(plain);
    return QJsonDocument(QJsonObject{{u"version"_s, 1},
                                     {u"kdfParams"_s, QJsonObject{{u"memLimit"_s, qint64(mem)}, {u"opsLimit"_s, qint64(ops)}, {u"salt"_s, QString::fromLatin1(salt.toBase64())}}},
                                     {u"encryptedData"_s, QString::fromLatin1(data.toBase64())}, {u"encryptionNonce"_s, QString::fromLatin1(header.toBase64())}}).toJson();
}

QByteArray protonAuthenticator(const QList<Record> &records, QStringList *warnings)
{
    QJsonArray entries;
    int skipped = 0;
    for (const Record &r : records) {
        const OtpAccount a = accountOf(r);
        if (a.type == OtpAccount::Hotp) { // o aplicativo só tem TOTP e Steam
            ++skipped;
            continue;
        }
        const bool steam = a.type == OtpAccount::Steam;
        entries += QJsonObject{{u"id"_s, newId()},
                               {u"content"_s, QJsonObject{{u"uri"_s, steam ? u"steam://"_s + Base32::encode(a.secret) : OtpAuth::toUri(a)},
                                                          {u"entry_type"_s, steam ? u"Steam"_s : u"Totp"_s}, {u"name"_s, a.account.isEmpty() ? a.issuer : a.account}}},
                               {u"note"_s, r.notes.isEmpty() ? QJsonValue() : QJsonValue(r.notes)}};
    }
    if (skipped)
        *warnings += counted(skipped, u"1 conta por contador (HOTP) ficou de fora: o Proton Authenticator não a aceita."_s, u"%1 contas por contador (HOTP) ficaram de fora: o Proton Authenticator não as aceita."_s);
    return compact({{u"version"_s, 1}, {u"entries"_s, entries}});
}

QByteArray protonAuthenticatorEncrypted(const QList<Record> &records, const Passphrase &password, QStringList *warnings)
{
    const QByteArray salt = randomBytes(16), nonce = randomBytes(12);
    QByteArray plain = protonAuthenticator(records, warnings);
    const auto clearPlain = qScopeGuard([&] { wipe(plain); });
    const QByteArray data = nonce + Crypto::aesGcmEncrypt(protonAuthenticatorKey(password, salt).view(), nonce, plain, protonAuthenticatorAad());
    wipe(plain);
    return compact({{u"version"_s, 1}, {u"salt"_s, QString::fromLatin1(salt.toBase64())}, {u"content"_s, QString::fromLatin1(data.toBase64())}});
}

}

QList<ExportFormat> exportFormats(bool passwords)
{
    if (passwords)
        return {{u"kdbx"_s, u"KeePass (KDBX, cifrado)"_s, u"kdbx"_s, u"PVault"_s, true, true},
                {u"bitwarden-enc"_s, u"Bitwarden (JSON com senha)"_s, u"json"_s, u"bitwarden"_s, true, true},
                {u"bitwarden"_s, u"Bitwarden (JSON aberto)"_s, u"json"_s, u"bitwarden"_s, false, true},
                {u"protonpass"_s, u"Proton Pass (CSV aberto)"_s, u"csv"_s, u"proton-pass"_s, false, true},
                {u"firefox"_s, u"Firefox (CSV aberto)"_s, u"csv"_s, u"firefox"_s, false, true},
                {u"chrome"_s, u"Chrome, Edge, Brave (CSV)"_s, u"csv"_s, u"chrome"_s, false, true}};
    return {{u"kdbx"_s, u"KeePass (KDBX, cifrado)"_s, u"kdbx"_s, u"PVault-2FA"_s, true, false},
            {u"aegis-enc"_s, u"Aegis (cifrado)"_s, u"json"_s, u"aegis"_s, true, false},
            {u"aegis"_s, u"Aegis (aberto)"_s, u"json"_s, u"aegis"_s, false, false},
            {u"ente-enc"_s, u"Ente Auth (cifrado)"_s, u"json"_s, u"ente-auth"_s, true, false},
            {u"ente"_s, u"Ente Auth (texto aberto)"_s, u"txt"_s, u"ente-auth"_s, false, false},
            {u"protonauth-enc"_s, u"Proton Authenticator (cifrado)"_s, u"json"_s, u"proton-authenticator"_s, true, false},
            {u"protonauth"_s, u"Proton Authenticator (aberto)"_s, u"json"_s, u"proton-authenticator"_s, false, false},
            {u"2fas"_s, u"2FAS (aberto)"_s, u"2fas"_s, u"2fas"_s, false, false}};
}

static QByteArray writeFormat(const QString &id, const QList<Record> &all, const Passphrase &password, QStringList *warnings);

QByteArray write(const QString &id, const QList<Record> &all, const Passphrase &password, QStringList *warnings)
{
    QByteArray out = writeFormat(id, all, password, warnings);
    auto cleanup = qScopeGuard([&] { wipe(out); });
    // Mexer na célula (um apóstrofo, por exemplo) neutralizaria a fórmula, mas entregaria a senha
    // errada ao aplicativo de destino. O dado sai exato e a pessoa é avisada.
    if (id == "protonpass"_L1 || id == "firefox"_L1 || id == "chrome"_L1)
        if (const int n = Csv::formulaCells(out))
            *warnings += counted(n, u"1 valor começa com =, +, - ou @. Não abra este CSV numa planilha: ela o trataria como fórmula. O valor foi mantido exato para a importação."_s,
                                 u"%1 valores começam com =, +, - ou @. Não abra este CSV numa planilha: ela os trataria como fórmulas. Os valores foram mantidos exatos para a importação."_s);
    cleanup.dismiss();
    return out;
}

static QByteArray writeFormat(const QString &id, const QList<Record> &all, const Passphrase &password, QStringList *warnings)
{
    // As derivações daqui usam parâmetros nossos ou do formato, não de um arquivo de fora
    const Crypto::DemandingScope ours(true);
    if (id == "kdbx"_L1) return kdbx(all, password);
    if (id == "bitwarden"_L1) return bitwarden(all);
    if (id == "bitwarden-enc"_L1) return bitwardenProtected(all, password);
    if (id == "protonpass"_L1) return protonPassCsv(all);
    if (id == "firefox"_L1) return browserCsv(all, true, warnings);
    if (id == "chrome"_L1) return browserCsv(all, false, warnings);
    QList<Record> otp;
    for (const Record &r : all)
        if (r.otp)
            otp += r;
    if (id == "aegis"_L1) return aegis(otp);
    if (id == "aegis-enc"_L1) return aegisEncrypted(otp, password);
    if (id == "2fas"_L1) return twoFas(otp);
    if (id == "ente"_L1) return otpList(otp);
    if (id == "ente-enc"_L1) return enteEncrypted(otp, password);
    if (id == "protonauth"_L1) return protonAuthenticator(otp, warnings);
    if (id == "protonauth-enc"_L1) return protonAuthenticatorEncrypted(otp, password, warnings);
    throw PError(PError::Unsupported, u"Formato desconhecido."_s);
}

}
