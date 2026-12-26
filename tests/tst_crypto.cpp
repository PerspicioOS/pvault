// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Vetores oficiais: garantem que cada biblioteca é chamada do jeito certo.
#include "common.h"
#include "core/generator.h"

using namespace Crypto;
static QByteArray h(const char *hex) { return QByteArray::fromHex(hex); }

class TestCrypto : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { initCrypto(); }

    void hashes()
    {
        QCOMPARE(digest(Hash::Sha256, "abc").toHex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        QCOMPARE(digest(Hash::Sha1, "abc").toHex(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        // RFC 4231, caso 2
        QCOMPARE(hmac(Hash::Sha256, "Jefe", "what do ya want for nothing?").toHex(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }
    void aesCbc() // NIST SP 800-38A F.2.5
    {
        const QByteArray key = h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), iv = h("000102030405060708090a0b0c0d0e0f");
        const QByteArray plain = h("6bc1bee22e409f96e93d7e117393172a");
        const QByteArray c = aesCbcEncrypt(key, iv, plain);
        QCOMPARE(c.first(16).toHex(), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        QCOMPARE(aesCbcDecrypt(key, iv, c), plain);
        QCOMPARE(errorCode([&] { aesCbcDecrypt(key, iv, c.first(17)); }), int(PError::Corrupted));
    }
    void aesGcm() // McGrew e Viega, caso 14 e casos com AAD
    {
        QCOMPARE(aesGcmEncrypt(QByteArray(32, '\0'), QByteArray(12, '\0'), QByteArray(16, '\0')).toHex(), "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
        const QByteArray key = randomBytes(32), nonce = randomBytes(12);
        QByteArray c = aesGcmEncrypt(key, nonce, "segredo", "aad");
        QCOMPARE(aesGcmDecrypt(key, nonce, c, "aad"), QByteArray("segredo"));
        QCOMPARE(errorCode([&] { aesGcmDecrypt(key, nonce, c, "outro"); }), int(PError::WrongKey));
        c[2] = char(c[2] ^ 1);
        QCOMPARE(errorCode([&] { aesGcmDecrypt(key, nonce, c, "aad"); }), int(PError::WrongKey));
    }
    void streams()
    {
        // RFC 8439 A.1, vetor 1
        QCOMPARE(StreamCipher(StreamCipher::ChaCha20, QByteArray(32, '\0'), QByteArray(12, '\0')).process(QByteArray(64, '\0')).toHex(),
                 "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586");
        // eSTREAM Salsa20/20 256 bits, conjunto 1, vetor 0
        QCOMPARE(StreamCipher(StreamCipher::Salsa20, h("80") + QByteArray(31, '\0'), QByteArray(8, '\0')).process(QByteArray(64, '\0')).toHex(),
                 "e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844b22c97559e2723c7cbbd3fe4fc8d9a0744652a83e72a9c461876af4d7ef1a117");
        // Em pedaços de tamanhos irregulares, o resultado é o mesmo
        const QByteArray key = randomBytes(32), plain = randomBytes(1000);
        for (const auto kind : {StreamCipher::ChaCha20, StreamCipher::Salsa20}) {
            const QByteArray nonce(kind == StreamCipher::ChaCha20 ? 12 : 8, 'n');
            StreamCipher pieces(kind, key, nonce);
            QByteArray out;
            for (int pos = 0, n = 1; pos < plain.size(); pos += n, n = n * 3 % 101 + 1)
                out += pieces.process(plain.mid(pos, n));
            QCOMPARE(out, StreamCipher(kind, key, nonce).process(plain));
        }
    }
    void argon2Vectors() // RFC 9106, 5.1 e 5.3
    {
        Argon2Params p;
        p.iterations = 3; p.memoryKiB = 32; p.parallelism = 4;
        p.salt = QByteArray(16, 2); p.secret = QByteArray(8, 3); p.associatedData = QByteArray(12, 4);
        QCOMPARE(argon2(QByteArray(32, 1), p).view().toHex(), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
        p.type = Argon2Type::D;
        QCOMPARE(argon2(QByteArray(32, 1), p).view().toHex(), "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb");
    }
    void otherKdfs()
    {
        QCOMPARE(pbkdf2Sha256("passwd", "salt", 1).view().toHex(), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"); // RFC 7914, 11
        QCOMPARE(Crypto::scrypt("password", "NaCl", 1024, 8, 16).view().toHex(), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"); // RFC 7914, 12
        QCOMPARE(hkdfExpandSha256(h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), h("f0f1f2f3f4f5f6f7f8f9"), 42).toHex(), // RFC 5869, caso 1
                 "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        // AES-KDF: igual a cifrar o bloco repetidamente
        const QByteArray seed = randomBytes(32), key = randomBytes(32), zero(16, '\0');
        QByteArray a = key.first(16), b = key.last(16);
        for (int i = 0; i < 5000; ++i) {
            a = aesCbcEncrypt(seed, zero, a).first(16);
            b = aesCbcEncrypt(seed, zero, b).first(16);
        }
        QCOMPARE(aesKdf(key, seed, 5000).view(), digest(Hash::Sha256, a + b));
    }
    void limits() // arquivos maliciosos não podem esgotar o computador
    {
        QVERIFY(errorCode([] { checkArgon2Limits(2, quint64(1) << 40, 1); }) >= 0);
        QVERIFY(errorCode([] { checkArgon2Limits(~0u, 65536, 1); }) >= 0);
        QVERIFY(errorCode([] { checkArgon2Limits(2, 65536, 100000); }) >= 0);
        QVERIFY(errorCode([] { checkArgon2Limits(0, 65536, 1); }) >= 0);
        QVERIFY(errorCode([] { Crypto::scrypt("x", "y", quint64(1) << 40, 8, 1); }) >= 0);
        QVERIFY(errorCode([] { aesKdf(QByteArray(32, 'a'), QByteArray(32, 'b'), ~quint64(0)); }) >= 0);
    }
    void secretstream()
    {
        const QByteArray key = randomBytes(32);
        QByteArray header, c = secretstreamEncrypt(key, "otpauth", &header);
        QCOMPARE(secretstreamDecrypt(key, header, c), QByteArray("otpauth"));
        c[3] = char(c[3] ^ 1);
        QCOMPARE(errorCode([&] { secretstreamDecrypt(key, header, c); }), int(PError::WrongKey));
    }
    void secretMemory()
    {
        QByteArray b("0123456789abcdef");
        b.detach();
        const char *raw = b.constData();
        SecureKey k = SecureKey::take(b);
        QVERIFY(b.isEmpty());
        Q_UNUSED(raw);
        QCOMPARE(k.view(), QByteArray("0123456789abcdef"));
        SecureKey copy = k, moved = std::move(k);
        QVERIFY(k.isEmpty() && copy.equals(moved));
        copy.data()[0] ^= 1;
        QVERIFY(!copy.equals(moved));
    }
    void generator()
    {
        PasswordRules r;
        QSet<QString> seen;
        QHash<QChar, int> frequency;
        for (int i = 0; i < 2000; ++i) {
            const QString p = r.generate();
            QCOMPARE(p.size(), 20);
            seen.insert(p);
            for (const QChar c : p) ++frequency[c];
        }
        QCOMPARE(seen.size(), 2000);
        QCOMPARE(frequency.size(), r.alphabetSize());
        const double mean = 40000.0 / r.alphabetSize();
        for (const int n : std::as_const(frequency))
            QVERIFY2(n > mean * 0.7 && n < mean * 1.3, "distribuição desigual");
        r.symbols = r.upper = false;
        r.avoidAmbiguous = true;
        for (int i = 0; i < 200; ++i) {
            const QString p = r.generate();
            for (const QChar c : p)
                QVERIFY((c.isLower() || c.isDigit()) && !u"l1o0"_s.contains(c));
        }
        r.length = 1;
        QCOMPARE(r.generate().size(), 4);
        QVERIFY(passwordScore(u"12345678"_s) == 0 && passwordScore(u"aaaaaaaaaaaaaaaa"_s) == 0);
        QVERIFY(passwordScore(u"correto cavalo bateria grampo"_s) >= 3);
    }
};
QTEST_GUILESS_MAIN(TestCrypto)
#include "tst_crypto.moc"
