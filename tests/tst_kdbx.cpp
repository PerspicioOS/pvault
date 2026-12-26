// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Os arquivos .kdbx de tests/data foram feitos com o pykeepass. Se o keepassxc-cli estiver
// instalado, os cofres também vão e voltam por ele.
#include "common.h"
#include "core/bytes.h"

static std::shared_ptr<Kdbx::Document> open(const QByteArray &file, const QString &password = kPassword, const QByteArray &key = {})
{
    return Kdbx::read(file, Kdbx::transformKey(Kdbx::compositeKey(password, key), Kdbx::readHeader(file).kdf));
}
static QString uidOf(const Vault &v, const QString &title)
{
    for (const auto &e : v.entries())
        if (e.title == title) return e.uid;
    return {};
}
static bool keepassxc(const QStringList &args, const QStringList &input, QString *out)
{
    QProcess p;
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(u"LC_ALL"_s, u"C.UTF-8"_s);
    p.setProcessEnvironment(env);
    p.start(u"keepassxc-cli"_s, args);
    p.write((input.join(u'\n') + u'\n').toUtf8());
    p.closeWriteChannel();
    if (!p.waitForFinished(60000)) return false;
    *out = QString::fromUtf8(p.readAllStandardOutput());
    if (p.exitCode() != 0) qWarning() << args << p.readAllStandardError();
    return p.exitCode() == 0;
}

class TestKdbx : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { initCrypto(); }

    void opens_data()
    {
        QTest::addColumn<QString>("file");
        QTest::addColumn<QByteArray>("key");
        QTest::newRow("Argon2d + AES-256") << u"argon2d-aes.kdbx"_s << QByteArray();
        QTest::newRow("Argon2id + ChaCha20") << u"argon2id-chacha20.kdbx"_s << QByteArray();
        QTest::newRow("arquivo-chave 2.0") << u"com-chave.kdbx"_s << data(u"chave.keyx"_s);
    }
    void opens()
    {
        QFETCH(QString, file);
        QFETCH(QByteArray, key);
        const auto doc = open(data(file), kPassword, key);
        const auto check = [](const Vault &v) {
            QCOMPARE(v.entries().size(), 5);
            const QString uid = uidOf(v, u"GitHub"_s);
            const Record r = v.record(uid);
            QCOMPARE(r.username, u"ana@exemplo.com"_s);
            QCOMPARE(r.password, u"nova çã 😀"_s);
            QCOMPARE(r.url, u"https://github.com"_s);
            QCOMPARE(r.notes, u"linha 1\nlinha 2"_s);
            QCOMPARE(r.group, QStringList({u"Trabalho"_s, u"Servidores"_s}));
            QVERIFY(r.favorite && r.otp && r.otp->type == OtpAccount::Totp);
            QCOMPARE(r.fields.size(), 2);
            QCOMPARE(r.fields.at(1).value, u"0000"_s);
            QVERIFY(r.fields.at(1).secret);
            QCOMPARE(v.attachments(uid), QStringList{u"anexo.bin"_s});
            QCOMPARE(v.document()->binaries.at(0).data, QByteArray("conteudo do anexo\x00\xff", 19));
            const auto k = v.otp(uidOf(v, u"KeePass 2"_s));
            QVERIFY(k && k->digits == 8 && k->algorithm == OtpAccount::Sha256);
            const auto h = v.otp(uidOf(v, u"Contador"_s));
            QVERIFY(h && h->type == OtpAccount::Hotp);
            QCOMPARE(h->codeForCounter(h->counter), u"287082"_s); // RFC 4226, contador 1
            for (const auto &e : v.entries()) {
                QCOMPARE(e.trashed, e.title == u"Apagada"_s);
                QCOMPARE(e.kind == Vault::Kind::Note, e.title == u"Só nota"_s);
            }
        };
        check(Vault(doc));
        // Gravar e abrir de novo: a árvore inteira é igual, anexos inclusive
        const SecureKey k = Kdbx::transformKey(Kdbx::compositeKey(kPassword, key), doc->header.kdf);
        const QByteArray a = Kdbx::write(*doc, k), b = Kdbx::write(*doc, k);
        const auto again = Kdbx::read(a, k);
        QVERIFY(again->root->equals(*doc->root));
        QVERIFY(again->binaries == doc->binaries);
        QCOMPARE(int(again->header.cipher), int(doc->header.cipher));
        QCOMPARE(again->header.kdf.salt, doc->header.kdf.salt);
        check(Vault(again));
        QVERIFY(a.mid(100) != b.mid(100)); // sementes e vetores nunca se repetem
        for (const char *secret : {"GitHub", "0000", "ana@exemplo", "KeePassFile"})
            QVERIFY(!a.contains(secret));
    }
    void wrongKey()
    {
        const QByteArray f = data(u"argon2d-aes.kdbx"_s);
        QCOMPARE(errorCode([&] { open(f, u"errada"_s); }), int(PError::WrongKey));
        QCOMPARE(errorCode([&] { open(data(u"com-chave.kdbx"_s)); }), int(PError::WrongKey));
        QCOMPARE(errorCode([&] { open(f, kPassword, "outra chave"); }), int(PError::WrongKey));
    }
    void corruption() // qualquer byte trocado ou cortado: erro claro, nunca conteúdo errado
    {
        const QByteArray good = data(u"argon2d-aes.kdbx"_s);
        const SecureKey k = Kdbx::transformKey(Kdbx::compositeKey(kPassword, {}), Kdbx::readHeader(good).kdf);
        for (qsizetype i = 0; i < good.size(); i += 3) {
            QByteArray bad = good;
            bad[i] = char(bad[i] ^ 0x41);
            const int code = errorCode([&] { Kdbx::read(bad, k); });
            QVERIFY2(code == PError::Corrupted || code == PError::WrongKey || code == PError::Unsupported || code == PError::Invalid, qPrintable(QString::number(i)));
        }
        for (qsizetype n = 0; n < good.size(); n += 7)
            QVERIFY(errorCode([&] { Kdbx::read(good.first(n), k); }) >= 0);
    }
    void hostileHeaders()
    {
        const auto field = [](quint8 id, const QByteArray &d) { return char(id) + littleEndian<quint32>(quint32(d.size())) + d; };
        const auto header = [&](quint16 major, const QByteArray &cipher, quint64 memory) {
            const auto item = [](quint8 t, const QByteArray &key, const QByteArray &v) { return char(t) + littleEndian<quint32>(quint32(key.size())) + key + littleEndian<quint32>(quint32(v.size())) + v; };
            const QByteArray kdf = littleEndian<quint16>(0x100) + item(0x42, "$UUID", QByteArray::fromHex("9e298b1956db4773b23dfc3ec6f0a1e6")) + item(0x42, "S", QByteArray(32, 's'))
                + item(4, "P", littleEndian<quint32>(1)) + item(5, "M", littleEndian<quint64>(memory)) + item(5, "I", littleEndian<quint64>(2)) + item(4, "V", littleEndian<quint32>(0x13)) + '\0';
            return littleEndian<quint32>(0x9AA2D903) + littleEndian<quint32>(0xB54BFB67) + littleEndian<quint16>(0) + littleEndian<quint16>(major) + field(2, cipher)
                + field(3, littleEndian<quint32>(1)) + field(4, QByteArray(32, 'm')) + field(7, QByteArray(16, 'i')) + field(11, kdf) + field(0, "\r\n\r\n");
        };
        const QByteArray aes = QByteArray::fromHex("31c1f2e6bf714350be5805216afc5aff");
        Kdbx::readHeader(header(4, aes, 1 << 20));
        QCOMPARE(errorCode([&] { Kdbx::readHeader(header(4, aes, quint64(1) << 50)); }), int(PError::Unsupported));                                // memória absurda
        QCOMPARE(errorCode([&] { Kdbx::readHeader(header(3, aes, 1 << 20)); }), int(PError::Unsupported));                                         // KDBX 3
        QCOMPARE(errorCode([&] { Kdbx::readHeader(header(5, aes, 1 << 20)); }), int(PError::Unsupported));
        QCOMPARE(errorCode([&] { Kdbx::readHeader(header(4, QByteArray::fromHex("ad68f29f576f4bb9a36ad47af965346c"), 1 << 20)); }), int(PError::Unsupported)); // Twofish
        QCOMPARE(errorCode([&] { Kdbx::readHeader("PK\x03\x04 qualquer coisa"); }), int(PError::Unsupported));
    }
    void xmlIsStrict()
    {
        const auto parse = [](const QByteArray &xml) {
            Crypto::StreamCipher s(Crypto::StreamCipher::ChaCha20, QByteArray(32, 'k'), QByteArray(12, 'n'));
            return KdbxXml::read(xml, s);
        };
        QVERIFY(errorCode([&] { parse("<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>"); }) >= 0);
        QVERIFY(errorCode([&] { parse("<a><b></a>"); }) >= 0);
        QVERIFY(errorCode([&] { parse(QByteArray("<a>").repeated(5000) + QByteArray("</a>").repeated(5000)); }) >= 0);
        QCOMPARE(KdbxXml::sanitized(u"a\x01 b\r\nc\rd\te"_s + QChar(0xD800)), u"a b\nc\nd\te"_s);
    }
    void unknownDataSurvives()
    {
        const QByteArray f = data(u"argon2id-chacha20.kdbx"_s);
        auto doc = open(f);
        XmlNode *entry = doc->root->child(u"Root")->child(u"Group")->child(u"Entry");
        XmlNode *future = entry->add(u"ElementoDoFuturo"_s);
        future->attributes.append({u"versão"_s, u"9"_s});
        future->add(u"Filho"_s, u"valor <&>"_s);
        doc->header.publicCustomData = QByteArray::fromHex("000100");
        Vault v(doc);
        Record r = v.record(entry->childText(u"UUID"));
        r.password = u"trocada"_s;
        v.update(entry->childText(u"UUID"), r, {});
        const SecureKey k = Kdbx::transformKey(Kdbx::compositeKey(kPassword, {}), doc->header.kdf);
        const auto again = Kdbx::read(Kdbx::write(*doc, k), k);
        const XmlNode *kept = again->root->child(u"Root")->child(u"Group")->child(u"Entry")->child(u"ElementoDoFuturo");
        QVERIFY(kept && kept->childText(u"Filho") == u"valor <&>"_s && kept->attributes.size() == 1);
        QCOMPARE(again->header.publicCustomData, QByteArray::fromHex("000100"));
    }
    void keyFiles()
    {
        const QByteArray raw(32, 'r');
        QCOMPARE(Kdbx::keyFileHash(raw), raw);
        QCOMPARE(Kdbx::keyFileHash(raw.toHex()), raw);
        QCOMPARE(Kdbx::keyFileHash("foto qualquer"), Crypto::digest(Crypto::Hash::Sha256, "foto qualquer"));
        QCOMPARE(Kdbx::keyFileHash("<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>" + raw.toBase64() + "</Data></Key></KeyFile>"), raw);
        QByteArray bad = data(u"chave.keyx"_s);
        bad.replace("A7007945", "A7007946");
        QCOMPARE(errorCode([&] { Kdbx::keyFileHash(bad); }), int(PError::Invalid));
        QVERIFY(errorCode([&] { Kdbx::keyFileHash({}); }) >= 0);
    }

    // ---------- ida e volta pelo KeePassXC ----------
    void keepassxcReadsOurs()
    {
        if (QStandardPaths::findExecutable(u"keepassxc-cli"_s).isEmpty()) QSKIP("keepassxc-cli não instalado");
        QTemporaryDir dir;
        for (const auto cipher : {Kdbx::Cipher::Aes256, Kdbx::Cipher::ChaCha20}) {
            const QString path = dir.filePath(u"pvault%1.kdbx"_s.arg(int(cipher)));
            const auto kdf = fastKdf();
            Vault v(Vault::createDocument(u"Cofre ção"_s, kdf, cipher));
            Record r;
            r.title = u"Conta & <x>"_s; r.username = u"ana"_s; r.password = u"p\"ção' 😀"_s; r.url = u"https://exemplo.com"_s; r.notes = u"um\ndois"_s;
            r.otp = OtpAuth::parse(u"otpauth://totp/X:ana?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&algorithm=SHA1&period=60"_s);
            r.fields = {{u"PIN"_s, u"0000"_s, true}};
            r.favorite = true;
            v.add(r, v.addGroup(u"Trabalho"_s));
            Record steam;
            steam.title = u"Steam"_s;
            steam.otp = OtpAuth::parse(u"steam://JRZCL47CMXVOQMNP"_s);
            v.add(steam);
            Record junk;
            junk.title = u"Lixo"_s;
            v.moveToTrash(v.add(junk));
            VaultFile::writeAtomically(path, Kdbx::write(*v.document(), Kdbx::transformKey(Kdbx::compositeKey(kPassword, {}), kdf)));
            QString out;
            QVERIFY(keepassxc({u"ls"_s, u"-q"_s, u"-R"_s, u"-f"_s, path}, {kPassword}, &out));
            QVERIFY2(out.contains(u"Trabalho/Conta & <x>"_s) && out.contains(u"Lixeira/Lixo"_s), qPrintable(out));
            QVERIFY(keepassxc({u"show"_s, u"-q"_s, u"-s"_s, u"-a"_s, u"UserName"_s, u"-a"_s, u"Password"_s, u"-a"_s, u"URL"_s, u"-a"_s, u"PIN"_s, u"-a"_s, u"Tags"_s, path, u"Trabalho/Conta & <x>"_s}, {kPassword}, &out));
            QCOMPARE(out, u"ana\np\"ção' 😀\nhttps://exemplo.com\n0000\nFavorite\n"_s);
            for (const QString &entry : {u"Trabalho/Conta & <x>"_s, u"Steam"_s}) {
                const OtpAccount a = *(entry == u"Steam"_s ? steam.otp : r.otp);
                const qint64 before = QDateTime::currentSecsSinceEpoch();
                QVERIFY(keepassxc({u"show"_s, u"-q"_s, u"-t"_s, path, entry}, {kPassword}, &out));
                QVERIFY2(out.trimmed() == a.codeAt(before) || out.trimmed() == a.codeAt(QDateTime::currentSecsSinceEpoch()), qPrintable(out));
            }
            // Alterado lá, lido aqui
            QVERIFY(keepassxc({u"add"_s, u"-q"_s, u"-u"_s, u"bia"_s, u"-p"_s, path, u"Trabalho/Do KeePassXC"_s}, {kPassword, u"senha dela"_s}, &out));
            const Vault back(open(VaultFile::readAll(path, 1 << 24)));
            QCOMPARE(back.record(uidOf(back, u"Do KeePassXC"_s)).password, u"senha dela"_s);
            const Record same = back.record(uidOf(back, u"Conta & <x>"_s));
            QVERIFY(same.password == r.password && same.otp && same.otp->period == 60 && same.favorite);
        }
    }
    void weReadKeepassxc() // cofre com arquivo-chave, regravado inteiro pelo KeePassXC
    {
        if (QStandardPaths::findExecutable(u"keepassxc-cli"_s).isEmpty()) QSKIP("keepassxc-cli não instalado");
        QTemporaryDir dir;
        const QString path = dir.filePath(u"novo.kdbx"_s), key = QStringLiteral(TEST_DATA "/chave.keyx");
        VaultFile::writeAtomically(path, data(u"com-chave.kdbx"_s));
        QString out;
        QVERIFY(keepassxc({u"add"_s, u"-q"_s, u"-k"_s, key, u"-u"_s, u"ana"_s, u"--url"_s, u"https://x.exemplo"_s, u"-p"_s, path, u"Item"_s}, {kPassword, u"ção"_s}, &out));
        QVERIFY(keepassxc({u"rm"_s, u"-q"_s, u"-k"_s, key, path, u"Contador"_s}, {kPassword}, &out));
        const Vault v(open(VaultFile::readAll(path, 1 << 24), kPassword, VaultFile::readAll(key, 1 << 20)));
        QCOMPARE(v.record(uidOf(v, u"Item"_s)).password, u"ção"_s);
        QCOMPARE(v.record(uidOf(v, u"GitHub"_s)).password, u"nova çã 😀"_s);
        QCOMPARE(v.document()->binaries.size(), 1);
        for (const auto &e : v.entries())
            QCOMPARE(e.trashed, e.title == u"Contador"_s || e.title == u"Apagada"_s);
    }
};
QTEST_GUILESS_MAIN(TestKdbx)
#include "tst_kdbx.moc"
