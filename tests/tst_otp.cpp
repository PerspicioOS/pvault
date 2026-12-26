// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "common.h"
#include "core/otp/qrcode.h"

#include <QPainter>

class TestOtp : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { initCrypto(); }

    void hotp() // RFC 4226, apêndice D
    {
        OtpAccount a;
        a.type = OtpAccount::Hotp;
        a.secret = "12345678901234567890";
        const char *expected[] = {"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"};
        for (int i = 0; i < 10; ++i)
            QCOMPARE(a.codeForCounter(quint64(i)), QLatin1StringView(expected[i]));
    }
    void totp() // RFC 6238, apêndice B
    {
        const qint64 times[] = {59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000};
        const char *sha1[] = {"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"};
        const char *sha256[] = {"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"};
        const char *sha512[] = {"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"};
        OtpAccount a;
        a.digits = 8;
        for (int i = 0; i < 6; ++i) {
            a.algorithm = OtpAccount::Sha1; a.secret = "12345678901234567890";
            QCOMPARE(a.codeAt(times[i]), QLatin1StringView(sha1[i]));
            a.algorithm = OtpAccount::Sha256; a.secret = "12345678901234567890123456789012";
            QCOMPARE(a.codeAt(times[i]), QLatin1StringView(sha256[i]));
            a.algorithm = OtpAccount::Sha512; a.secret = "1234567890123456789012345678901234567890123456789012345678901234";
            QCOMPARE(a.codeAt(times[i]), QLatin1StringView(sha512[i]));
        }
        QCOMPARE(a.secondsLeft(59), 1);
        QCOMPARE(a.secondsLeft(60), 30);
    }
    void base32()
    {
        QCOMPARE(Base32::encode("foobar"), u"MZXW6YTBOI"_s); // RFC 4648, sem o preenchimento
        QCOMPARE(*Base32::decode(u"mzxw 6ytb-oi======"_s), QByteArray("foobar"));
        QVERIFY(!Base32::decode(u"0189"_s) && !Base32::decode(u"MZ=XW"_s));
        for (int n = 0; n < 64; ++n) {
            const QByteArray b = randomBytes(n);
            QCOMPARE(*Base32::decode(Base32::encode(b)), b);
        }
    }
    void uri()
    {
        const OtpAccount a = OtpAuth::parse(u"otpauth://totp/Air%20Canada:ana%2Bx@exemplo.com?secret=JBSWY3DPEHPK3PXP&issuer=Air+Canada&algorithm=SHA256&digits=7&period=20"_s);
        QCOMPARE(a.issuer, u"Air Canada"_s);
        QCOMPARE(a.account, u"ana+x@exemplo.com"_s);
        QVERIFY(a.algorithm == OtpAccount::Sha256 && a.digits == 7 && a.period == 20);
        OtpAccount b = a;
        b.issuer = u"Ção: & 50% #1?"_s;
        for (const auto type : {OtpAccount::Totp, OtpAccount::Hotp, OtpAccount::Steam}) {
            b.type = type;
            b.counter = 42;
            for (const bool keepassxc : {false, true}) {
                const OtpAccount c = OtpAuth::parse(OtpAuth::toUri(b, keepassxc));
                QVERIFY(c.type == type && c.secret == b.secret && c.issuer == b.issuer && c.account == b.account);
                if (type == OtpAccount::Hotp) QCOMPARE(c.counter, quint64(42));
            }
        }
        const char *bad[] = {"", "http://x", "otpauth://totp/x", "otpauth://totp/x?secret=", "otpauth://totp/x?secret=0189", "otpauth://yaotp/x?secret=JBSWY3DP",
                             "otpauth://totp/x?secret=JBSWY3DP&digits=99", "otpauth://totp/x?secret=JBSWY3DP&digits=-1", "otpauth://totp/x?secret=JBSWY3DP&period=0",
                             "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", "otpauth://totp/x?secret=JBSWY3DP&period=abc"};
        for (const char *u : bad)
            QVERIFY2(errorCode([&] { OtpAuth::parse(QString::fromLatin1(u)); }) == PError::Invalid, u);
        QCOMPARE(OtpAuth::fromUserInput(u" jbsw y3dp ehpk 3pxp "_s).secret, *Base32::decode(u"JBSWY3DPEHPK3PXP"_s));
        QVERIFY(errorCode([] { OtpAuth::fromUserInput(u"senha!"_s); }) >= 0);
    }
    void googleMigration()
    {
        // Exemplo público muito usado nas implementações abertas deste formato
        const auto p = GoogleMigration::parse(u"otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTACEAEYASAAKPq6vuEB"_s);
        QCOMPARE(p.accounts.size(), 1);
        QCOMPARE(p.accounts.first().secret, QByteArray("Hello!\xDE\xAD\xBE\xEF"));
        QCOMPARE(p.accounts.first().issuer, u"Example"_s);
        QCOMPARE(p.accounts.first().account, u"alice@google.com"_s);
        QList<OtpAccount> list;
        for (int i = 0; i < 23; ++i) {
            OtpAccount a;
            a.secret = randomBytes(20);
            a.issuer = u"Serviço %1"_s.arg(i);
            a.account = u"ana"_s;
            a.digits = i % 2 ? 6 : 8;
            a.algorithm = OtpAccount::Algorithm(i % 3);
            if (i % 5 == 0) { a.type = OtpAccount::Hotp; a.counter = 1000; }
            QVERIFY(GoogleMigration::canExport(a));
            list += a;
        }
        const QStringList uris = GoogleMigration::toUris(list);
        QCOMPARE(uris.size(), 3);
        QList<OtpAccount> back;
        for (int i = 0; i < 3; ++i) {
            // Passa pela imagem: o que se testa é o QR Code de verdade
            const QStringList read = QrCode::read(QrCode::create(uris.at(i), 720));
            QCOMPARE(read, QStringList{uris.at(i)});
            const auto q = GoogleMigration::parse(read.first());
            QVERIFY(q.batchSize == 3 && q.batchIndex == i);
            back += q.accounts;
        }
        QCOMPARE(back.size(), 23);
        for (int i = 0; i < 23; ++i)
            QVERIFY(back[i].secret == list[i].secret && back[i].issuer == list[i].issuer && back[i].digits == list[i].digits
                    && back[i].algorithm == list[i].algorithm && back[i].type == list[i].type && back[i].counter == list[i].counter);
        const QByteArray good = QByteArray::fromBase64("CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTACEAEYASAAKPq6vuEB");
        for (qsizetype i = 1; i < good.size(); ++i) { // cortado ou alterado: erro ou resultado válido, nunca falha
            QByteArray bad = good;
            bad[i] = char(bad[i] ^ 0x5A);
            errorCode([&] { GoogleMigration::parse(u"otpauth-migration://offline?data="_s + QString::fromLatin1(bad.toBase64().toPercentEncoding())); });
            errorCode([&] { GoogleMigration::parse(u"otpauth-migration://offline?data="_s + QString::fromLatin1(good.first(i).toBase64().toPercentEncoding())); });
        }
    }
    void qrImages()
    {
        const QString uri = u"otpauth://totp/Servi%C3%A7o:ana?secret=JBSWY3DPEHPK3PXP&issuer=Servi%C3%A7o"_s;
        QImage screen(1600, 900, QImage::Format_ARGB32); // QR no meio de uma captura de tela
        screen.fill(QColor(40, 44, 52));
        QPainter(&screen).drawImage(700, 300, QrCode::create(uri, 220));
        QCOMPARE(QrCode::read(screen), QStringList{uri});
        QImage inverted = QrCode::create(uri, 300);
        inverted.invertPixels();
        QCOMPARE(QrCode::read(inverted), QStringList{uri});
        QVERIFY(QrCode::read(QImage()).isEmpty());
        QTemporaryDir dir;
        screen.save(dir.filePath(u"tela.png"_s));
        QCOMPARE(QrCode::read(QrCode::loadImage(dir.filePath(u"tela.png"_s))), QStringList{uri});
        QVERIFY(errorCode([] { QrCode::loadImage(QStringLiteral(TEST_DATA "/chrome.csv")); }) >= 0);
    }
};
QTEST_GUILESS_MAIN(TestOtp)
#include "tst_otp.moc"
