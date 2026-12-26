// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "common.h"
#include "csv.h"
#include "../kdbx/kdbx.h"

#include <QUuid>
#include <archive.h>
#include <archive_entry.h>
#include <memory>

using namespace Qt::StringLiterals;

namespace Transfer {

// ---------- Peças compartilhadas ----------

static QJsonDocument parseJson(const QByteArray &json)
{
    int depth = 0;
    bool text = false;
    for (qsizetype i = 0; i < json.size(); ++i) {
        const char c = json.at(i);
        if (text) {
            if (c == '\\') ++i;
            else if (c == '"') text = false;
        } else if (c == '"') {
            text = true;
        } else if (c == '{' || c == '[') {
            if (++depth > kMaxJsonDepth)
                malformed();
        } else if (c == '}' || c == ']') {
            --depth;
        }
    }
    QJsonParseError error;
    const QJsonDocument doc = QJsonDocument::fromJson(json, &error);
    if (error.error != QJsonParseError::NoError)
        malformed();
    return doc;
}

QJsonObject parseObject(const QByteArray &json)
{
    const QJsonDocument doc = parseJson(json);
    if (!doc.isObject())
        malformed();
    return doc.object();
}

QJsonArray parseArray(const QByteArray &json)
{
    const QJsonDocument doc = parseJson(json);
    if (!doc.isArray())
        malformed();
    return doc.array();
}

// O que passou dos limites é recusado por inteiro: importar uma parte pareceria sucesso
static void checkLimits(const Result &r)
{
    if (r.records.size() > kMaxRecords)
        throw PError(PError::Invalid, u"O arquivo tem itens demais para importar (o limite é %1)."_s.arg(kMaxRecords));
    for (const Record &x : r.records) {
        bool ok = x.fields.size() <= kMaxFields && x.group.size() <= 64;
        for (const QString *t : {&x.title, &x.username, &x.password, &x.url, &x.notes})
            ok = ok && t->size() <= kMaxText;
        for (const Record::Field &f : x.fields)
            ok = ok && f.name.size() <= kMaxText && f.value.size() <= kMaxText;
        if (!ok)
            throw PError(PError::Invalid, u"O arquivo tem um item grande demais para importar."_s);
    }
}

QByteArray base64(const QJsonValue &value)
{
    const auto r = QByteArray::fromBase64Encoding(value.toString().toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (!r || r.decoded.isEmpty())
        malformed();
    return r.decoded;
}

QByteArray hex(const QJsonValue &value)
{
    const QByteArray t = value.toString().toLatin1();
    const QByteArray out = QByteArray::fromHex(t);
    if (out.isEmpty() || out.size() * 2 != t.size())
        malformed();
    return out;
}

QString text(const QJsonValue &value) { return value.isObject() || value.isArray() ? QString() : value.toVariant().toString(); }
QString newId() { return QUuid::createUuid().toString(QUuid::WithoutBraces); }

void attachOtp(Record &r, const QString &value, QStringList &warnings)
{
    if (value.trimmed().isEmpty())
        return;
    try {
        OtpAccount a = OtpAuth::fromUserInput(value, OtpAccount::Digits::Compatible);
        a.issuer = r.title;
        a.account = r.username;
        r.otp = a;
    } catch (const PError &) {
        addField(r, u"TOTP"_s, value, true);
        const QString w = u"Alguns códigos 2FA não foram reconhecidos e ficaram guardados como campo extra."_s;
        if (!warnings.contains(w))
            warnings += w;
    }
}

Record otpRecord(const OtpAccount &a)
{
    Record r;
    r.kind = Record::Otp;
    r.title = a.issuer.isEmpty() ? a.account : a.issuer;
    r.username = a.issuer.isEmpty() ? QString() : a.account;
    r.otp = a;
    return r;
}

void addField(Record &r, const QString &name, const QString &value, bool secret)
{
    if (!value.isEmpty())
        r.fields += {name, value, secret};
}

OtpAccount accountOf(const Record &r)
{
    OtpAccount a = *r.otp;
    a.issuer = r.title;
    a.account = r.username;
    return a;
}

BitwardenKeys bitwardenKeys(const QJsonObject &file, const Passphrase &password)
{
    // Limites iguais aos do próprio Bitwarden ao importar
    const QString salt = file.value("salt"_L1).toString();
    const int iterations = file.value("kdfIterations"_L1).toInt();
    if (salt.isEmpty())
        malformed();
    SecureKey master;
    const QByteArray utf8 = password.view();
    if (file.value("kdfType"_L1).toInt(-1) == 0) {
        if (iterations < 5000 || iterations > 2'000'000)
            malformed();
        master = Crypto::pbkdf2Sha256(utf8, salt.toUtf8(), quint32(iterations));
    } else if (file.value("kdfType"_L1).toInt(-1) == 1) {
        Crypto::Argon2Params p;
        const int memory = file.value("kdfMemory"_L1).toInt(), lanes = file.value("kdfParallelism"_L1).toInt();
        if (iterations < 2 || iterations > 10 || memory < 16 || memory > 1024 || lanes < 1 || lanes > 16)
            malformed();
        p.iterations = quint32(iterations);
        p.memoryKiB = quint32(memory) * 1024;
        p.parallelism = quint32(lanes);
        p.salt = Crypto::digest(Crypto::Hash::Sha256, salt.toUtf8());
        master = Crypto::argon2(utf8, p);
    } else {
        throw PError(PError::Unsupported, u"A proteção deste arquivo do Bitwarden não é suportada."_s);
    }
    QByteArray enc = Crypto::hkdfExpandSha256(master.view(), "enc", 32);
    const auto clearEnc = qScopeGuard([&] { wipe(enc); });
    QByteArray mac = Crypto::hkdfExpandSha256(master.view(), "mac", 32);
    const auto clearMac = qScopeGuard([&] { wipe(mac); });
    return {SecureKey::take(enc), SecureKey::take(mac)};
}

QByteArray bitwardenDecrypt(const QString &encString, const BitwardenKeys &keys)
{
    if (!encString.startsWith("2."_L1)) // AES-256-CBC + HMAC-SHA-256
        throw PError(PError::Unsupported, u"A proteção deste arquivo do Bitwarden não é suportada."_s);
    const QStringList parts = encString.mid(2).split(u'|');
    if (parts.size() != 3)
        malformed();
    const QByteArray iv = base64(parts.at(0)), data = base64(parts.at(1)), mac = base64(parts.at(2));
    if (iv.size() != 16)
        malformed();
    if (!Crypto::constantTimeEquals(mac, Crypto::hmac(Crypto::Hash::Sha256, keys.mac.view(), iv + data)))
        wrongPassword();
    return Crypto::aesCbcDecrypt(keys.enc.view(), iv, data);
}

QString bitwardenEncrypt(const QByteArray &plain, const BitwardenKeys &keys)
{
    const QByteArray iv = randomBytes(16);
    const QByteArray data = Crypto::aesCbcEncrypt(keys.enc.view(), iv, plain);
    const QByteArray mac = Crypto::hmac(Crypto::Hash::Sha256, keys.mac.view(), iv + data);
    return u"2."_s + QString::fromLatin1(iv.toBase64() + '|' + data.toBase64() + '|' + mac.toBase64());
}

SecureKey protonAuthenticatorKey(const Passphrase &password, const QByteArray &salt)
{
    Crypto::Argon2Params p; // valores fixos do formato, versão 1
    p.iterations = 2;
    p.memoryKiB = 19 * 1024;
    p.parallelism = 1;
    p.salt = salt;
    const QByteArray utf8 = password.view();
    if (salt.size() < 8)
        malformed();
    SecureKey k = Crypto::argon2(utf8, p);
    return k;
}

SecureKey enteKey(const Passphrase &password, const QByteArray &salt, quint64 ops, quint64 mem)
{
    Crypto::checkArgon2Limits(ops, mem / 1024, 1);
    if (salt.size() != 16)
        malformed();
    Crypto::Argon2Params p; // crypto_pwhash da libsodium: Argon2id v1.3 com uma via
    p.iterations = quint32(ops);
    p.memoryKiB = quint32(mem / 1024);
    p.parallelism = 1;
    p.salt = salt;
    const QByteArray utf8 = password.view();
    SecureKey k = Crypto::argon2(utf8, p);
    return k;
}

// ---------- Reconhecimento ----------

namespace {

// Lê data.json de um ZIP do Proton Pass, só em memória
QByteArray protonZip(const QByteArray &zip)
{
    std::unique_ptr<archive, int (*)(archive *)> a(archive_read_new(), archive_read_free);
    archive_read_support_format_zip(a.get());
    if (archive_read_open_memory(a.get(), zip.constData(), std::size_t(zip.size())) != ARCHIVE_OK)
        malformed();
    archive_entry *entry = nullptr;
    for (int count = 0; count < 10000 && archive_read_next_header(a.get(), &entry) == ARCHIVE_OK; ++count) {
        const char *raw = archive_entry_pathname_utf8(entry);
        const QString name = QString::fromUtf8(raw ? raw : archive_entry_pathname(entry)).section(u'/', -1);
        if (name == "data.pgp"_L1)
            throw PError(PError::Unsupported, u"Este arquivo do Proton Pass está cifrado com PGP, que o PVault não lê. No Proton Pass, exporte em ZIP sem senha ou em CSV, importe e apague o arquivo em seguida."_s);
        if (name != "data.json"_L1)
            continue;
        QByteArray out, chunk(64 * 1024, Qt::Uninitialized);
        const auto clearChunk = qScopeGuard([&] { wipe(chunk); });
        auto clearPartial = qScopeGuard([&] { wipe(out); });
        for (;;) {
            const la_ssize_t n = archive_read_data(a.get(), chunk.data(), std::size_t(chunk.size()));
            if (n < 0 || out.size() + n > kMaxFile)
                malformed();
            if (n == 0) {
                clearPartial.dismiss();
                return out;
            }
            out.append(chunk.constData(), qsizetype(n));
        }
    }
    throw PError(PError::Unsupported, u"Este ZIP não é uma exportação do Proton Pass."_s);
}

Source fromJson(const QByteArray &data)
{
    const QJsonObject o = parseObject(data);
    if (o.contains("encrypted"_L1) && (o.contains("items"_L1) || o.contains("encKeyValidation_DO_NOT_EDIT"_L1))) {
        if (!o.value("encrypted"_L1).toBool())
            return {Format::BitwardenJson, u"Bitwarden"_s, false, data};
        if (o.value("passwordProtected"_L1).toBool())
            return {Format::BitwardenEncrypted, u"Bitwarden (protegido por senha)"_s, true, data};
        throw PError(PError::Unsupported, u"Este arquivo do Bitwarden só abre na conta em que foi criado. No Bitwarden, exporte de novo escolhendo “Protegido por senha”."_s);
    }
    if (o.value("vaults"_L1).isObject())
        return {Format::ProtonPassJson, u"Proton Pass"_s, false, data};
    if (o.contains("db"_L1) && o.contains("header"_L1)) {
        if (o.value("db"_L1).isString())
            return {Format::AegisEncrypted, u"Aegis (cifrado)"_s, true, data};
        return {Format::Aegis, u"Aegis"_s, false, data};
    }
    if (o.contains("schemaVersion"_L1) && (o.contains("services"_L1) || o.contains("servicesEncrypted"_L1))) {
        if (!o.value("servicesEncrypted"_L1).toString().isEmpty())
            return {Format::TwoFasEncrypted, u"2FAS (cifrado)"_s, true, data};
        return {Format::TwoFas, u"2FAS"_s, false, data};
    }
    if (o.contains("kdfParams"_L1) && o.contains("encryptedData"_L1))
        return {Format::EnteEncrypted, u"Ente Auth (cifrado)"_s, true, data};
    if (o.contains("salt"_L1) && o.contains("content"_L1) && o.contains("version"_L1))
        return {Format::ProtonAuthenticatorEncrypted, u"Proton Authenticator (cifrado)"_s, true, data};
    if (o.value("entries"_L1).isArray() && o.contains("version"_L1))
        return {Format::ProtonAuthenticator, u"Proton Authenticator"_s, false, data};
    throw PError(PError::Unsupported, u"O PVault não reconheceu este arquivo JSON."_s);
}

Source fromCsv(const QByteArray &data)
{
    const Csv::Table t = Csv::read(data);
    if (t.has("login_password"_L1) && t.has("login_uri"_L1))
        return {Format::BitwardenCsv, u"Bitwarden (CSV)"_s, false, data};
    if ((t.has("vault"_L1) || t.has("createtime"_L1)) && t.has("totp"_L1) && t.has("password"_L1))
        return {Format::ProtonPassCsv, u"Proton Pass (CSV)"_s, false, data};
    if (t.has("httprealm"_L1) && t.has("password"_L1))
        return {Format::FirefoxCsv, u"Firefox"_s, false, data};
    if (t.has("group"_L1) && t.has("title"_L1) && t.has("password"_L1))
        return {Format::KeePassXcCsv, u"KeePassXC (CSV)"_s, false, data};
    if (t.has("name"_L1) && t.has("url"_L1) && t.has("username"_L1) && t.has("password"_L1))
        return {Format::ChromeCsv, u"Chrome, Edge ou Brave"_s, false, data};
    throw PError(PError::Unsupported, u"O PVault não reconheceu as colunas deste CSV."_s);
}

}

Source detect(const QByteArray &data)
{
    if (data.isEmpty())
        throw PError(PError::Invalid, u"O arquivo está vazio."_s);
    if (Kdbx::isKdbx(data))
        return {Format::Kdbx, u"KeePass (KDBX)"_s, true, data};
    if (data.size() > kMaxFile)
        throw PError(PError::Invalid, u"O arquivo é grande demais."_s);
    if (data.startsWith("PK\x03\x04")) {
        auto json = protonZip(data);
        const auto clearJson = qScopeGuard([&] { wipe(json); });
        return fromJson(json);
    }
    if (data.startsWith("-----BEGIN PGP") || data.startsWith("\xC3") || data.startsWith("\x8C"))
        throw PError(PError::Unsupported, u"Este arquivo está cifrado com PGP, que o PVault não lê. No Proton Pass, exporte em ZIP sem senha ou em CSV, importe e apague o arquivo em seguida."_s);
    QByteArrayView head = QByteArrayView(data).first(qMin<qsizetype>(data.size(), 512));
    if (head.startsWith("\xEF\xBB\xBF"))
        head = head.sliced(3);
    head = head.trimmed();
    if (head.startsWith('{')) {
        auto json = data.startsWith("\xEF\xBB\xBF") ? data.mid(3) : data;
        const auto clearJson = qScopeGuard([&] { wipe(json); });
        return fromJson(json);
    }
    const auto begins = [head](QByteArrayView prefix) {
        return head.size() >= prefix.size() && head.first(prefix.size()).compare(prefix, Qt::CaseInsensitive) == 0;
    };
    if (begins("otpauth-migration://"))
        return {Format::GoogleMigration, u"Google Authenticator"_s, false, data};
    if (begins("otpauth://") || begins("steam://"))
        return {Format::OtpAuthList, u"Ente Auth ou lista de otpauth"_s, false, data};
    return fromCsv(data);
}

Source fromQrTexts(const QStringList &texts)
{
    if (texts.isEmpty())
        throw PError(PError::Invalid, u"Nenhum QR Code foi encontrado na imagem."_s);
    bool migration = true, plain = true;
    for (const QString &t : texts) {
        const bool m = GoogleMigration::isMigrationUri(t);
        migration = migration && m;
        plain = plain && !m && (t.startsWith("otpauth://"_L1, Qt::CaseInsensitive) || t.startsWith("steam://"_L1, Qt::CaseInsensitive));
    }
    if (!migration && !plain)
        throw PError(PError::Unsupported, u"O QR Code não é de verificação em duas etapas."_s);
    return {migration ? Format::GoogleMigration : Format::OtpAuthList,
            migration ? u"Google Authenticator"_s : u"QR Code"_s, false, texts.join(u'\n').toUtf8()};
}

Result read(const Source &s, const Passphrase &password, const QByteArray &keyFile)
{
    Result out;
    switch (s.format) {
    case Format::Kdbx: case Format::KeePassXcCsv:
    case Format::BitwardenJson: case Format::BitwardenEncrypted: case Format::BitwardenCsv:
    case Format::ProtonPassJson: case Format::ProtonPassCsv:
    case Format::FirefoxCsv: case Format::ChromeCsv:
        out = readPasswords(s, password, keyFile);
        break;
    default:
        out = readAuthenticators(s, password);
    }
    checkLimits(out);
    int shortCodes = 0;
    for (const Record &r : std::as_const(out.records))
        shortCodes += r.otp && r.otp->shortCode();
    if (shortCodes)
        out.warnings += counted(shortCodes, u"1 conta usa código com menos de 6 dígitos. Foi mantida como estava; confira se é isso mesmo no site."_s,
                                u"%1 contas usam códigos com menos de 6 dígitos. Foram mantidas como estavam; confira se é isso mesmo nos sites."_s);
    return out;
}

}
