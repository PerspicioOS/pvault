// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "otp.h"
#include "../crypto/crypto.h"
#include "../error.h"

#include <QUrl>
#include <QUrlQuery>
#include <QtEndian>

using namespace Qt::StringLiterals;

namespace {
constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr char kSteam[] = "23456789BCDFGHJKMNPQRTVWXY";
constexpr int kMaxSecret = 1024;
constexpr int kMaxUri = 64 * 1024;

[[noreturn]] void invalid(const QString &message) { throw PError(PError::Invalid, message); }
}

namespace Base32 {

std::optional<QByteArray> decode(const QString &text, bool *spareBits)
{
    QByteArray out;
    out.reserve(text.size() * 5 / 8 + 1);
    quint32 buffer = 0;
    int bits = 0, letters = 0, padding = 0;
    for (const QChar c : text) {
        if (c == u' ' || c == u'-' || c == u'\n' || c == u'\t')
            continue;
        if (c == u'=') {
            ++padding;
            continue;
        }
        const char16_t u = c.toUpper().unicode();
        int v = -1;
        if (u >= u'A' && u <= u'Z') v = u - u'A';
        else if (u >= u'2' && u <= u'7') v = u - u'2' + 26;
        if (v < 0 || padding)
            return std::nullopt;
        ++letters;
        buffer = (buffer << 5 | quint32(v)) & 0xFFFFFF;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out += char(buffer >> bits & 0xFF);
        }
    }
    const int rest = letters % 8;
    const bool impossible = rest == 1 || rest == 3 || rest == 6;
    if (impossible || (padding && (rest == 0 || rest + padding != 8))) {
        wipe(out);
        return std::nullopt;
    }
    if (spareBits)
        *spareBits = (buffer & ((1u << bits) - 1)) != 0;
    return out;
}

QString encode(const QByteArray &data)
{
    QString out;
    quint32 buffer = 0;
    int bits = 0;
    for (const char c : data) {
        buffer = (buffer << 8 | uchar(c)) & 0xFFFFF;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out += QLatin1Char(kAlphabet[buffer >> bits & 31]);
        }
    }
    if (bits > 0)
        out += QLatin1Char(kAlphabet[buffer << (5 - bits) & 31]);
    return out;
}

}

void OtpAccount::validate(Digits rule) const
{
    if (secret.isEmpty())
        invalid(u"A chave secreta está vazia."_s);
    if (secret.size() > kMaxSecret)
        invalid(u"A chave secreta é longa demais."_s);
    const int least = rule == Digits::Compatible ? kMinDigitsCompat : kMinDigits;
    if (type != Steam && (digits < least || digits > 10))
        invalid(u"A quantidade de dígitos deve ficar entre %1 e 10."_s.arg(least));
    if (type == Hotp && counter > kMaxCounter)
        invalid(u"O contador deste código é grande demais."_s);
    if (type != Hotp && (period < 1 || period > 86400))
        invalid(u"O período de troca do código é inválido."_s);
}

QString OtpAccount::codeForCounter(quint64 value) const
{
    QByteArray message(8, Qt::Uninitialized);
    qToBigEndian(value, message.data());
    const Crypto::Hash hash = type == Steam || algorithm == Sha1 ? Crypto::Hash::Sha1
        : algorithm == Sha256 ? Crypto::Hash::Sha256 : Crypto::Hash::Sha512;
    const QByteArray mac = Crypto::hmac(hash, secret, message);
    const int offset = mac.back() & 0x0F;
    quint32 number = qFromBigEndian<quint32>(mac.constData() + offset) & 0x7FFFFFFF;
    if (type == Steam) {
        QString out;
        for (int i = 0; i < 5; ++i, number /= 26)
            out += QLatin1Char(kSteam[number % 26]);
        return out;
    }
    quint64 modulus = 1;
    for (int i = 0; i < digits; ++i)
        modulus *= 10;
    return QString::number(number % modulus).rightJustified(digits, u'0');
}

QString OtpAccount::codeAt(qint64 unixSeconds) const { return codeForCounter(quint64(qMax<qint64>(0, unixSeconds)) / quint64(period)); }
int OtpAccount::secondsLeft(qint64 unixSeconds) const { return period - int(qMax<qint64>(0, unixSeconds) % period); }

namespace OtpAuth {

OtpAccount::Algorithm algorithmFromName(const QString &name)
{
    QString n = name.toUpper().remove(u'-');
    if (n.startsWith("HMAC"_L1))
        n = n.mid(4);
    if (n.isEmpty() || n == "SHA1"_L1) return OtpAccount::Sha1;
    if (n == "SHA256"_L1) return OtpAccount::Sha256;
    if (n == "SHA512"_L1) return OtpAccount::Sha512;
    invalid(u"O algoritmo deste código não é suportado."_s);
}

QString algorithmName(OtpAccount::Algorithm a)
{
    return a == OtpAccount::Sha256 ? u"SHA256"_s : a == OtpAccount::Sha512 ? u"SHA512"_s : u"SHA1"_s;
}

OtpAccount parse(const QString &input, OtpAccount::Digits rule)
{
    const QString text = input.trimmed();
    if (text.size() > kMaxUri)
        invalid(u"O endereço otpauth é longo demais."_s);
    OtpAccount out;
    if (text.startsWith("steam://"_L1, Qt::CaseInsensitive)) { // Bitwarden e Proton
        const auto secret = Base32::decode(text.mid(8));
        if (!secret)
            invalid(u"A chave secreta não está em Base32."_s);
        out.type = OtpAccount::Steam;
        out.digits = 5;
        out.secret = *secret;
        out.issuer = u"Steam"_s;
        out.validate();
        return out;
    }
    const QUrl url(text, QUrl::StrictMode);
    if (!url.isValid() || url.scheme().compare("otpauth"_L1, Qt::CaseInsensitive) != 0)
        invalid(u"Este não é um endereço otpauth válido."_s);
    const QString type = url.host().toLower();
    if (type == "totp"_L1) out.type = OtpAccount::Totp;
    else if (type == "hotp"_L1) out.type = OtpAccount::Hotp;
    else if (type == "steam"_L1) out.type = OtpAccount::Steam;
    else invalid(u"O tipo deste código não é suportado."_s);

    const QUrlQuery query(url);
    const auto value = [&](const QString &key) { return query.queryItemValue(key, QUrl::FullyDecoded); };
    const auto secret = Base32::decode(value(u"secret"_s));
    if (!secret)
        invalid(u"A chave secreta não está em Base32."_s);
    out.secret = *secret;
    out.algorithm = algorithmFromName(value(u"algorithm"_s));
    const auto number = [&](const QString &key, quint64 fallback) -> quint64 {
        const QString v = value(key);
        if (v.isEmpty())
            return fallback;
        bool ok = false;
        const quint64 n = v.toULongLong(&ok);
        if (!ok)
            invalid(u"O endereço otpauth tem um número inválido."_s);
        return n;
    };
    out.digits = int(qMin<quint64>(number(u"digits"_s, 6), 1000));
    out.period = int(qMin<quint64>(number(u"period"_s, 30), 1'000'000));
    out.counter = number(u"counter"_s, 0);
    if (out.type == OtpAccount::Steam || value(u"encoder"_s).compare("steam"_L1, Qt::CaseInsensitive) == 0) {
        out.type = OtpAccount::Steam;
        out.digits = 5;
        out.algorithm = OtpAccount::Sha1;
    }
    // Rótulo "Serviço:conta"; o parâmetro issuer tem prioridade
    const QString label = url.path(QUrl::FullyDecoded).mid(1);
    const qsizetype colon = label.indexOf(u':');
    out.account = (colon >= 0 ? label.mid(colon + 1) : label).trimmed();
    out.issuer = value(u"issuer"_s).replace(u'+', u' ').trimmed();
    if (out.issuer.isEmpty() && colon >= 0)
        out.issuer = label.left(colon).trimmed();
    out.validate(rule);
    return out;
}

QString toUri(const OtpAccount &a, bool keepassxcSteam)
{
    const auto enc = [](const QString &s) { return QString::fromLatin1(QUrl::toPercentEncoding(s)); };
    const bool steam = a.type == OtpAccount::Steam;
    QString out = u"otpauth://"_s + (a.type == OtpAccount::Hotp ? u"hotp/"_s : steam && !keepassxcSteam ? u"steam/"_s : u"totp/"_s);
    // ":" no meio do nome do serviço seria lido como separador
    if (!a.issuer.isEmpty())
        out += enc(QString(a.issuer).replace(u':', u' ')) + u':';
    out += enc(a.account) + u"?secret="_s + Base32::encode(a.secret);
    if (!a.issuer.isEmpty())
        out += u"&issuer="_s + enc(a.issuer);
    out += u"&algorithm="_s + algorithmName(a.algorithm) + u"&digits="_s + QString::number(steam ? 5 : a.digits);
    if (a.type == OtpAccount::Hotp)
        out += u"&counter="_s + QString::number(a.counter);
    else
        out += u"&period="_s + QString::number(a.period);
    if (steam && keepassxcSteam)
        out += u"&encoder=steam"_s;
    return out;
}

OtpAccount fromUserInput(const QString &text, OtpAccount::Digits rule, bool *spareBits)
{
    const QString t = text.trimmed();
    if (t.contains("://"_L1))
        return parse(t, rule);
    const auto secret = Base32::decode(t, spareBits);
    if (!secret || secret->isEmpty())
        invalid(u"Esta chave não é válida. Ela tem só letras de A a Z e números de 2 a 7; confira se foi copiada inteira."_s);
    OtpAccount out;
    out.secret = *secret;
    out.validate();
    return out;
}

}

// ---------- Google Authenticator ----------
namespace {

// Leitor mínimo de Protocol Buffers: só os dois tipos usados por esta mensagem
struct Proto {
    const QByteArray &data;
    qsizetype pos = 0;
    quint64 varint()
    {
        quint64 v = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (pos >= data.size())
                break;
            const uchar b = uchar(data.at(pos++));
            v |= quint64(b & 0x7F) << shift;
            if (!(b & 0x80))
                return v;
        }
        invalid(u"O QR Code do Google Authenticator está danificado."_s);
    }
    QByteArray bytes()
    {
        const quint64 n = varint();
        if (n > quint64(data.size() - pos))
            invalid(u"O QR Code do Google Authenticator está danificado."_s);
        const QByteArray out = data.mid(pos, qsizetype(n));
        pos += qsizetype(n);
        return out;
    }
    // Devolve o número do campo; preenche number ou blob. blobs: máscara dos campos conhecidos que
    // são textos ou bytes; o tipo errado num campo conhecido é erro, não um valor zero
    int next(quint64 *number, QByteArray *blob, quint32 blobs, int known)
    {
        const quint64 tag = varint(), field = tag >> 3;
        const bool isBlob = (tag & 7) == 2;
        if (field == 0 || field > 536870911 || (!isBlob && (tag & 7) != 0))
            invalid(u"O QR Code do Google Authenticator está danificado."_s);
        if (field <= quint64(known) && isBlob != bool(blobs >> field & 1))
            invalid(u"O QR Code do Google Authenticator está danificado."_s);
        if (isBlob) *blob = bytes();
        else *number = varint();
        return int(field);
    }
};

void putVarint(QByteArray &out, quint64 v)
{
    while (v >= 0x80) {
        out += char(v | 0x80);
        v >>= 7;
    }
    out += char(v);
}
void putNumber(QByteArray &out, int field, quint64 v) { putVarint(out, quint64(field) << 3); putVarint(out, v); }
void putBytes(QByteArray &out, int field, const QByteArray &v) { putVarint(out, quint64(field) << 3 | 2); putVarint(out, quint64(v.size())); out += v; }

}

namespace GoogleMigration {

bool isMigrationUri(const QString &uri) { return uri.trimmed().startsWith("otpauth-migration://"_L1, Qt::CaseInsensitive); }

Payload parse(const QString &uri)
{
    const QUrl url(uri.trimmed());
    if (!isMigrationUri(uri) || uri.size() > kMaxUri)
        invalid(u"Este não é um QR Code de transferência do Google Authenticator."_s);
    QString encoded = QUrlQuery(url).queryItemValue(u"data"_s, QUrl::FullyDecoded);
    encoded.replace(u' ', u'+');
    const auto decoded = QByteArray::fromBase64Encoding(encoded.toLatin1(), QByteArray::AbortOnBase64DecodingErrors);
    if (!decoded || decoded.decoded.isEmpty())
        invalid(u"O QR Code do Google Authenticator está danificado."_s);
    Payload out;
    Proto p{decoded.decoded};
    while (p.pos < p.data.size()) {
        quint64 n = 0;
        QByteArray blob;
        switch (p.next(&n, &blob, 1u << 1, 5)) {
        case 1: {
            OtpAccount a;
            QString name;
            quint64 algorithm = 0, digits = 0, type = 0; // 0: não informado, que vale o padrão
            Proto q{blob};
            while (q.pos < q.data.size()) {
                quint64 m = 0;
                QByteArray b;
                switch (q.next(&m, &b, 1u << 1 | 1u << 2 | 1u << 3, 7)) {
                case 1: a.secret = b; break;
                case 2: name = QString::fromUtf8(b); break;
                case 3: a.issuer = QString::fromUtf8(b); break;
                case 4: algorithm = m; break;
                case 5: digits = m; break;
                case 6: type = m; break;
                case 7: a.counter = m; break;
                default: break;
                }
            }
            // Um valor que não conhecemos geraria códigos errados: a conta fica de fora, com aviso
            if (algorithm > 3 || digits > 2 || type > 2 || (type == 1 && a.counter > OtpAccount::kMaxCounter)) {
                ++out.skipped;
                break;
            }
            if (out.accounts.size() >= 500)
                invalid(u"O QR Code do Google Authenticator está danificado."_s);
            a.algorithm = algorithm == 2 ? OtpAccount::Sha256 : algorithm == 3 ? OtpAccount::Sha512 : OtpAccount::Sha1;
            a.digits = digits == 2 ? 8 : 6;
            a.type = type == 1 ? OtpAccount::Hotp : OtpAccount::Totp;
            const qsizetype colon = name.indexOf(u':');
            if (colon > 0) {
                if (a.issuer.isEmpty())
                    a.issuer = name.left(colon).trimmed();
                name = name.mid(colon + 1);
            }
            a.account = name.trimmed();
            a.validate();
            out.accounts.append(a);
            break;
        }
        case 2:
            if (n > 2)
                throw PError(PError::Unsupported, u"Este QR Code é de uma versão do Google Authenticator que o PVault não conhece."_s);
            break;
        case 3: out.batchSize = int(qMin<quint64>(n, 1000)); break;
        case 4: out.batchIndex = int(qMin<quint64>(n, 1000)); break;
        case 5: out.batchId = int(n); break;
        default: break; // campos novos sem efeito no código (ex.: identificador)
        }
    }
    out.batchSize = qMax(1, out.batchSize);
    if (out.batchSize > 100 || out.batchIndex >= out.batchSize)
        invalid(u"O QR Code do Google Authenticator está danificado."_s);
    return out;
}

bool canExport(const OtpAccount &a)
{
    return a.type != OtpAccount::Steam && (a.digits == 6 || a.digits == 8) && (a.type == OtpAccount::Hotp || a.period == 30);
}

QStringList toUris(const QList<OtpAccount> &accounts, int perCode)
{
    QStringList out;
    const int batches = int((accounts.size() + perCode - 1) / perCode);
    int batchId = 0;
    const QByteArray random = randomBytes(4);
    batchId = int(qFromLittleEndian<quint32>(random.constData()) & 0x7FFFFFFF);
    for (int b = 0; b < batches; ++b) {
        QByteArray payload;
        for (const OtpAccount &a : accounts.mid(b * perCode, perCode)) {
            QByteArray item;
            putBytes(item, 1, a.secret);
            putBytes(item, 2, (a.issuer.isEmpty() ? a.account : a.issuer + u':' + a.account).toUtf8());
            putBytes(item, 3, a.issuer.toUtf8());
            putNumber(item, 4, a.algorithm == OtpAccount::Sha256 ? 2 : a.algorithm == OtpAccount::Sha512 ? 3 : 1);
            putNumber(item, 5, a.digits == 8 ? 2 : 1);
            putNumber(item, 6, a.type == OtpAccount::Hotp ? 1 : 2);
            if (a.type == OtpAccount::Hotp)
                putNumber(item, 7, a.counter);
            putBytes(payload, 1, item);
        }
        putNumber(payload, 2, 1);
        putNumber(payload, 3, quint64(batches));
        putNumber(payload, 4, quint64(b));
        putNumber(payload, 5, quint64(batchId));
        out += u"otpauth-migration://offline?data="_s + QString::fromLatin1(QUrl::toPercentEncoding(QString::fromLatin1(payload.toBase64())));
    }
    return out;
}

}
