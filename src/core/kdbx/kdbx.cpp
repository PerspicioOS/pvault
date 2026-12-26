// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "kdbx.h"
#include "../bytes.h"
#include "../gzip.h"

#include <QRegularExpression>
#include <QThread>
#include <QXmlStreamReader>

using namespace Qt::StringLiterals;
using namespace Crypto;

namespace Kdbx {
namespace {

constexpr quint32 kSignature1 = 0x9AA2D903, kSignature2 = 0xB54BFB67;
enum HeaderField : quint8 { EndOfHeader = 0, CipherId = 2, Compression = 3, MasterSeed = 4, EncryptionIv = 7, KdfParameters = 11, PublicCustomData = 12 };
enum InnerField : quint8 { InnerEnd = 0, InnerStreamId = 1, InnerStreamKey = 2, InnerBinary = 3 };
enum InnerStream : quint32 { InnerSalsa20 = 2, InnerChaCha20 = 3 };

const QByteArray kAes = QByteArray::fromHex("31c1f2e6bf714350be5805216afc5aff");
const QByteArray kChaCha20 = QByteArray::fromHex("d6038a2b8b6f4cb5a524339a31dbb59a");
const QByteArray kTwofish = QByteArray::fromHex("ad68f29f576f4bb9a36ad47af965346c");
const QByteArray kKdfAes3 = QByteArray::fromHex("c9d9f39a628a4460bf740d08c18a4fea");
const QByteArray kKdfAes4 = QByteArray::fromHex("7c02bb8279a74ac0927d114a00648238");
const QByteArray kKdfArgon2d = QByteArray::fromHex("ef636ddf8c29444b91f7a9a403e30a0c");
const QByteArray kKdfArgon2id = QByteArray::fromHex("9e298b1956db4773b23dfc3ec6f0a1e6");
const QByteArray kEndMark = QByteArrayLiteral("\r\n\r\n");

// ---------- VariantDictionary ----------
struct Variant { quint8 type; QByteArray value; };
using Dictionary = QList<QPair<QByteArray, Variant>>;

Dictionary readDictionary(const QByteArray &data)
{
    ByteReader r(data);
    if ((r.number<quint16>() >> 8) != 1)
        throw PError(PError::Unsupported, u"A versão dos parâmetros deste cofre não é suportada."_s);
    Dictionary out;
    while (const quint8 type = r.number<quint8>()) {
        const QByteArray key = r.take(r.number<quint32>());
        out.append({key, {type, r.take(r.number<quint32>())}});
    }
    return out;
}

quint64 toNumber(const Variant &v)
{
    if (v.value.size() == 4) return qFromLittleEndian<quint32>(v.value.constData());
    if (v.value.size() == 8) return qFromLittleEndian<quint64>(v.value.constData());
    throw PError(PError::Corrupted, u"Os parâmetros deste cofre estão danificados."_s);
}

Kdf readKdf(const QByteArray &data)
{
    Kdf kdf;
    kdf.salt.clear();
    QHash<QByteArray, Variant> d;
    for (const auto &item : readDictionary(data))
        d.insert(item.first, item.second);
    const auto number = [&](const char *key) -> quint64 {
        if (!d.contains(key))
            throw PError(PError::Corrupted, u"Os parâmetros deste cofre estão danificados."_s);
        return toNumber(d.value(key));
    };
    kdf.uuid = d.value("$UUID").value;
    kdf.salt = d.value("S").value;
    if (kdf.uuid == kKdfAes3 || kdf.uuid == kKdfAes4) {
        kdf.type = KdfType::AesKdf;
        kdf.iterations = number("R");
    } else if (kdf.uuid == kKdfArgon2d || kdf.uuid == kKdfArgon2id) {
        kdf.type = kdf.uuid == kKdfArgon2d ? KdfType::Argon2d : KdfType::Argon2id;
        kdf.iterations = number("I");
        kdf.memoryBytes = number("M");
        const quint64 p = number("P");
        const quint64 v = number("V");
        kdf.secret = d.value("K").value;
        kdf.associatedData = d.value("A").value;
        if (v != 0x10 && v != 0x13)
            throw PError(PError::Unsupported, u"A versão do Argon2 deste cofre não é suportada."_s);
        {
            // Aqui só os limites absolutos; o aviso de operação pesada vem na hora de derivar
            const DemandingScope any(true);
            checkArgon2Limits(kdf.iterations, kdf.memoryBytes / 1024, p);
        }
        kdf.parallelism = quint32(p);
        kdf.version = quint32(v);
        if (kdf.salt.size() < 8 || kdf.salt.size() > 1024)
            throw PError(PError::Corrupted, u"Os parâmetros deste cofre estão danificados."_s);
    } else {
        throw PError(PError::Unsupported, u"A derivação de chave deste cofre não é suportada."_s);
    }
    return kdf;
}

QByteArray writeKdf(const Kdf &kdf)
{
    QByteArray out = littleEndian<quint16>(0x0100);
    const auto item = [&](quint8 type, const QByteArray &key, const QByteArray &value) {
        out += char(type) + littleEndian<quint32>(quint32(key.size())) + key + littleEndian<quint32>(quint32(value.size())) + value;
    };
    constexpr quint8 U32 = 0x04, U64 = 0x05, Bytes = 0x42;
    item(Bytes, "$UUID", kdf.uuid);
    item(Bytes, "S", kdf.salt);
    if (kdf.type == KdfType::AesKdf) {
        item(U64, "R", littleEndian<quint64>(kdf.iterations));
    } else {
        item(U32, "P", littleEndian<quint32>(kdf.parallelism));
        item(U64, "M", littleEndian<quint64>(kdf.memoryBytes));
        item(U64, "I", littleEndian<quint64>(kdf.iterations));
        item(U32, "V", littleEndian<quint32>(kdf.version));
        if (!kdf.secret.isEmpty()) item(Bytes, "K", kdf.secret);
        if (!kdf.associatedData.isEmpty()) item(Bytes, "A", kdf.associatedData);
    }
    return out + '\0';
}

struct RawHeader {
    Header header;
    QByteArray masterSeed, iv;
    qsizetype size = 0;
};

RawHeader parseHeader(const QByteArray &file)
{
    if (file.size() > kMaxFileSize)
        throw PError(PError::Invalid, u"O arquivo é grande demais para ser um cofre."_s);
    if (!isKdbx(file))
        throw PError(PError::Unsupported, u"Este arquivo não é um cofre KeePass (KDBX)."_s);
    ByteReader r(file, 8);
    RawHeader out;
    out.header.minorVersion = r.number<quint16>();
    const quint16 major = r.number<quint16>();
    if (major < 4)
        throw PError(PError::Unsupported, u"Este cofre usa um formato antigo (KDBX %1). Abra-o no KeePassXC e salve em KDBX 4 para usá-lo aqui."_s.arg(major));
    if (major > 4 || out.header.minorVersion > 1)
        throw PError(PError::Unsupported, u"Este cofre usa uma versão do KDBX mais nova do que a suportada."_s);
    bool hasCipher = false, hasKdf = false;
    quint32 seen = 0;
    for (;;) {
        const quint8 id = r.number<quint8>();
        const QByteArray data = r.take(r.number<quint32>());
        if (id == EndOfHeader)
            break;
        if (id < 32) { // campo repetido: ambíguo, nenhum programa grava assim
            if (seen & (1u << id))
                throw PError(PError::Corrupted, u"O cabeçalho deste cofre está danificado."_s);
            seen |= 1u << id;
        }
        switch (id) {
        case CipherId:
            if (data == kAes) out.header.cipher = Cipher::Aes256;
            else if (data == kChaCha20) out.header.cipher = Cipher::ChaCha20;
            else if (data == kTwofish) throw PError(PError::Unsupported, u"Cofres cifrados com Twofish não são suportados. No KeePassXC, mude a cifra para AES-256 ou ChaCha20."_s);
            else throw PError(PError::Unsupported, u"A cifra deste cofre não é suportada."_s);
            hasCipher = true;
            break;
        case Compression: {
            const quint32 c = ByteReader(data).number<quint32>();
            if (c > 1) throw PError(PError::Unsupported, u"A compactação deste cofre não é suportada."_s);
            out.header.compressed = c == 1;
            break;
        }
        case MasterSeed: out.masterSeed = data; break;
        case EncryptionIv: out.iv = data; break;
        case KdfParameters: out.header.kdf = readKdf(data); hasKdf = true; break;
        case PublicCustomData: out.header.publicCustomData = data; break;
        default: break; // campos sem efeito na leitura (ex.: comentário)
        }
    }
    const int ivSize = out.header.cipher == Cipher::Aes256 ? 16 : 12;
    if (!hasCipher || !hasKdf || out.masterSeed.size() != 32 || out.iv.size() != ivSize)
        throw PError(PError::Corrupted, u"O cabeçalho deste cofre está danificado."_s);
    out.size = r.pos();
    return out;
}

SecureKey hmacBaseKey(const QByteArray &masterSeed, const SecureKey &transformed)
{
    SecureKey in(masterSeed.size() + transformed.size() + 1);
    std::copy_n(masterSeed.constData(), masterSeed.size(), in.data());
    std::copy_n(transformed.data(), transformed.size(), in.data() + masterSeed.size());
    in.data()[in.size() - 1] = 1;
    QByteArray h = digest(Hash::Sha512, in.view());
    return SecureKey::take(h);
}

SecureKey encryptionKey(const QByteArray &masterSeed, const SecureKey &transformed)
{
    SecureKey in(masterSeed.size() + transformed.size());
    std::copy_n(masterSeed.constData(), masterSeed.size(), in.data());
    std::copy_n(transformed.data(), transformed.size(), in.data() + masterSeed.size());
    QByteArray h = digest(Hash::Sha256, in.view());
    return SecureKey::take(h);
}

QByteArray blockHmac(const SecureKey &base, quint64 index, const QByteArray &data)
{
    QByteArray in = littleEndian(index) + base.view();
    QByteArray key = digest(Hash::Sha512, in);
    wipe(in);
    const QByteArray out = hmac(Hash::Sha256, key, data);
    wipe(key);
    return out;
}

std::unique_ptr<StreamCipher> innerStream(quint32 id, const QByteArray &key)
{
    if (id == InnerChaCha20) {
        QByteArray h = digest(Hash::Sha512, key);
        const SecureKey streamKey(h.constData(), 32);
        const QByteArray nonce = h.sliced(32, 12);
        wipe(h);
        return std::make_unique<StreamCipher>(StreamCipher::ChaCha20, streamKey.view(), nonce);
    }
    if (id == InnerSalsa20) {
        QByteArray h = digest(Hash::Sha256, key);
        const SecureKey streamKey = SecureKey::take(h);
        return std::make_unique<StreamCipher>(StreamCipher::Salsa20, streamKey.view(), QByteArray::fromHex("e830094b97205d2a"));
    }
    throw PError(PError::Unsupported, u"A proteção interna deste cofre não é suportada."_s);
}

// Atributo Hash do arquivo-chave XML 2.0: 4 primeiros bytes do SHA-256 da chave
QByteArray xmlKeyFile(const QByteArray &content)
{
    QXmlStreamReader r(content);
    QString version;
    while (!r.atEnd()) {
        const auto token = r.readNext();
        if (token == QXmlStreamReader::DTD)
            break;
        if (token != QXmlStreamReader::StartElement)
            continue;
        if (r.name() == "Version"_L1) {
            version = r.readElementText().trimmed();
        } else if (r.name() == "Data"_L1) {
            const QByteArray expected = QByteArray::fromHex(r.attributes().value("Hash"_L1).toLatin1());
            QString text = r.readElementText();
            const auto clearText = qScopeGuard([&] { wipe(text); });
            text.remove(QRegularExpression(u"\\s"_s));
            const bool v2 = version.startsWith("2."_L1);
            auto encoded = text.toLatin1();
            const auto clearEncoded = qScopeGuard([&] { wipe(encoded); });
            QByteArray key = v2 ? QByteArray::fromHex(encoded)
                                : QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
            auto clearKey = qScopeGuard([&] { wipe(key); });
            if (key.size() != 32 || (v2 && digest(Hash::Sha256, key).first(4) != expected))
                throw PError(PError::Invalid, u"O arquivo-chave está danificado."_s);
            clearKey.dismiss();
            return key;
        }
    }
    return {};
}

}

Kdf Kdf::standard()
{
    Kdf kdf;
    kdf.type = KdfType::Argon2id;
    kdf.uuid = kKdfArgon2id;
    kdf.parallelism = quint32(qBound(1, QThread::idealThreadCount(), 4));
    kdf.iterations = calibrateArgon2(quint32(kdf.memoryBytes / 1024), kdf.parallelism, 1000);
    kdf.renewSalt();
    return kdf;
}

void Kdf::renewSalt() { salt = randomBytes(32); }

QString Kdf::description() const
{
    if (type == KdfType::AesKdf)
        return u"AES-KDF, %1 rodadas"_s.arg(iterations);
    return u"%1, %2 MiB, %3 iterações"_s.arg(type == KdfType::Argon2id ? u"Argon2id"_s : u"Argon2d"_s).arg(memoryBytes >> 20).arg(iterations);
}

Document::~Document()
{
    for (Binary &b : binaries)
        wipe(b.data); // só zera quando este é o último dono
}

std::shared_ptr<Document> Document::clone() const
{
    auto out = std::make_shared<Document>();
    out->header = header;
    out->binaries = binaries;
    out->root = root->clone();
    return out;
}

QByteArray keyFileHash(const QByteArray &content)
{
    if (content.isEmpty() || content.size() > (10 << 20))
        throw PError(PError::Invalid, u"O arquivo-chave está vazio ou é grande demais."_s);
    if (content.size() < 64 * 1024 && content.contains("<KeyFile")) {
        const QByteArray key = xmlKeyFile(content);
        if (!key.isEmpty())
            return key;
    }
    if (content.size() == 32)
        return content;
    if (content.size() == 64) {
        static const QRegularExpression hex(u"^[0-9a-fA-F]{64}$"_s);
        auto text = QString::fromLatin1(content);
        const auto clearText = qScopeGuard([&] { wipe(text); });
        if (hex.match(text).hasMatch())
            return QByteArray::fromHex(content);
    }
    return digest(Hash::Sha256, content);
}

SecureKey compositeKey(const Passphrase &password, const QByteArray &keyFile, bool hasPassword)
{
    QByteArray parts;
    const auto cleanparts = qScopeGuard([&] { wipe(parts); });
    parts.reserve(64);
    const auto part = [&](QByteArray hash) {
        parts += hash;
        wipe(hash);
    };
    if (hasPassword)
        part(digest(Hash::Sha256, password.view()));
    if (!keyFile.isEmpty())
        part(keyFileHash(keyFile));
    QByteArray h = digest(Hash::Sha256, parts);
    wipe(parts);
    return SecureKey::take(h);
}

SecureKey transformKey(const SecureKey &composite, const Kdf &kdf)
{
    if (kdf.type == KdfType::AesKdf)
        return aesKdf(composite.view(), kdf.salt, kdf.iterations);
    checkArgon2Limits(kdf.iterations, kdf.memoryBytes / 1024, kdf.parallelism);
    Argon2Params p;
    p.type = kdf.type == KdfType::Argon2d ? Argon2Type::D : Argon2Type::Id;
    p.version = kdf.version;
    p.iterations = quint32(kdf.iterations);
    p.memoryKiB = quint32(kdf.memoryBytes / 1024);
    p.parallelism = kdf.parallelism;
    p.salt = kdf.salt;
    p.secret = kdf.secret;
    p.associatedData = kdf.associatedData;
    return argon2(composite.view(), p);
}

bool isKdbx(const QByteArray &file)
{
    return file.size() >= 12 && qFromLittleEndian<quint32>(file.constData()) == kSignature1
        && qFromLittleEndian<quint32>(file.constData() + 4) == kSignature2;
}

Header readHeader(const QByteArray &file) { return parseHeader(file).header; }

std::shared_ptr<Document> read(const QByteArray &file, const SecureKey &transformed)
{
    const RawHeader raw = parseHeader(file);
    const QByteArray headerBytes = file.first(raw.size);
    ByteReader r(file, raw.size);
    if (!constantTimeEquals(r.take(32), digest(Hash::Sha256, headerBytes)))
        throw PError(PError::Corrupted, u"O cabeçalho deste cofre está danificado."_s);
    const SecureKey base = hmacBaseKey(raw.masterSeed, transformed);
    if (!constantTimeEquals(r.take(32), blockHmac(base, ~quint64(0), headerBytes)))
        throw PError(PError::WrongKey, u"Senha incorreta."_s);

    // Cada bloco é autenticado antes de qualquer decifragem
    QByteArray cipherText;
    cipherText.reserve(file.size() - raw.size);
    for (quint64 index = 0;; ++index) {
        const QByteArray mac = r.take(32);
        const quint32 size = r.number<quint32>();
        const QByteArray data = r.take(size);
        if (!constantTimeEquals(mac, blockHmac(base, index, littleEndian(index) + littleEndian(size) + data)))
            throw PError(PError::Corrupted, u"O cofre está danificado: a verificação de integridade falhou."_s);
        if (size == 0)
            break;
        cipherText += data;
    }
    if (!r.atEnd()) // o bloco vazio autenticado é o fim: nada pode vir depois dele
        throw PError(PError::Corrupted, u"O cofre está danificado: há dados indevidos depois do fim."_s);

    const SecureKey key = encryptionKey(raw.masterSeed, transformed);
    QByteArray plain = raw.header.cipher == Cipher::Aes256
        ? aesCbcDecrypt(key.view(), raw.iv, cipherText)
        : StreamCipher(StreamCipher::ChaCha20, key.view(), raw.iv).process(cipherText);
    const auto cleanplain = qScopeGuard([&] { wipe(plain); });
    if (raw.header.compressed) {
        QByteArray inflated = Gzip::decompress(plain, kMaxPlainSize);
        wipe(plain);
        plain = std::move(inflated);
    }

    auto doc = std::make_shared<Document>();
    doc->header = raw.header;
    qsizetype xmlStart = 0;
    std::unique_ptr<StreamCipher> inner;
    {
        ByteReader in(plain);
        quint32 streamId = 0;
        QByteArray streamKey;
        const auto cleanstreamKey = qScopeGuard([&] { wipe(streamKey); });
        for (;;) {
            const quint8 id = in.number<quint8>();
            const QByteArray data = in.take(in.number<quint32>());
            if (id == InnerEnd)
                break;
            if (doc->binaries.size() > 100'000)
                throw PError(PError::Corrupted, u"O conteúdo do cofre está malformado."_s);
            if (id == InnerStreamId) streamId = ByteReader(data).number<quint32>();
            else if (id == InnerStreamKey) streamKey = data;
            else if (id == InnerBinary && !data.isEmpty()) doc->binaries.append({quint8(data.at(0)), data.mid(1)});
        }
        inner = innerStream(streamId, streamKey);
        wipe(streamKey);
        xmlStart = in.pos();
    }
    try {
        doc->root = KdbxXml::read(QByteArray::fromRawData(plain.constData() + xmlStart, plain.size() - xmlStart), *inner);
    } catch (...) {
        wipe(plain);
        throw;
    }
    wipe(plain);
    if (doc->root->name != "KeePassFile"_L1 || !doc->root->child(u"Root") || !doc->root->child(u"Root")->child(u"Group"))
        throw PError(PError::Corrupted, u"O conteúdo do cofre está malformado."_s);
    if (!doc->root->child(u"Meta"))
        doc->root->children.insert(doc->root->children.begin(), std::make_unique<XmlNode>(u"Meta"_s));
    return doc;
}

QByteArray write(const Document &doc, const SecureKey &transformed)
{
    const Header &h = doc.header;
    const QByteArray masterSeed = randomBytes(32);
    const QByteArray iv = randomBytes(h.cipher == Cipher::Aes256 ? 16 : 12);
    QByteArray innerKey = randomBytes(64);
    const auto cleaninnerKey = qScopeGuard([&] { wipe(innerKey); });

    QByteArray header = littleEndian(kSignature1) + littleEndian(kSignature2) + littleEndian(h.minorVersion) + littleEndian<quint16>(4);
    const auto field = [](QByteArray &out, quint8 id, const QByteArray &data) {
        out += char(id) + littleEndian<quint32>(quint32(data.size())) + data;
    };
    field(header, CipherId, h.cipher == Cipher::Aes256 ? kAes : kChaCha20);
    field(header, Compression, littleEndian<quint32>(h.compressed ? 1 : 0));
    field(header, MasterSeed, masterSeed);
    field(header, EncryptionIv, iv);
    field(header, KdfParameters, writeKdf(h.kdf));
    if (!h.publicCustomData.isEmpty())
        field(header, PublicCustomData, h.publicCustomData);
    field(header, EndOfHeader, kEndMark);

    auto inner = innerStream(InnerChaCha20, innerKey);
    QByteArray xml = KdbxXml::write(*doc.root, *inner);
    const auto cleanxml = qScopeGuard([&] { wipe(xml); });
    // Tamanho exato de uma vez: realocações deixariam cópias não zeradas
    qsizetype total = xml.size() + 256;
    for (const Binary &b : doc.binaries)
        total += b.data.size() + 8;
    QByteArray plain;
    const auto cleanplain = qScopeGuard([&] { wipe(plain); });
    plain.reserve(total);
    field(plain, InnerStreamId, littleEndian<quint32>(InnerChaCha20));
    field(plain, InnerStreamKey, innerKey);
    for (const Binary &b : doc.binaries)
        plain += char(InnerBinary) + littleEndian<quint32>(quint32(b.data.size() + 1)) + char(b.flags) + b.data;
    field(plain, InnerEnd, {});
    wipe(innerKey);
    plain += xml;
    wipe(xml);
    if (h.compressed) {
        QByteArray packed = Gzip::compress(plain);
        wipe(plain);
        plain = std::move(packed);
    }
    const SecureKey key = encryptionKey(masterSeed, transformed);
    const QByteArray cipherText = h.cipher == Cipher::Aes256
        ? aesCbcEncrypt(key.view(), iv, plain)
        : StreamCipher(StreamCipher::ChaCha20, key.view(), iv).process(plain);
    wipe(plain);

    const SecureKey base = hmacBaseKey(masterSeed, transformed);
    QByteArray out = header + digest(Hash::Sha256, header) + blockHmac(base, ~quint64(0), header);
    constexpr qsizetype kBlock = 1 << 20;
    quint64 index = 0;
    for (qsizetype pos = 0;; pos += kBlock, ++index) {
        const QByteArray block = pos < cipherText.size() ? cipherText.mid(pos, kBlock) : QByteArray();
        const QByteArray size = littleEndian<quint32>(quint32(block.size()));
        out += blockHmac(base, index, littleEndian(index) + size + block) + size + block;
        if (block.isEmpty())
            break;
    }
    return out;
}

}
