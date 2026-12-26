// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Importação e exportação. Os arquivos cifrados de tests/data foram feitos por generate.py, com
// bibliotecas independentes das do PVault.
#include "common.h"
#include "core/transfer/transfer.h"

#include <QDirIterator>
#include <QJsonDocument>
#include <QJsonObject>

using Transfer::Format;

static Transfer::Result import(const QString &file, const QString &password = kPassword)
{
    const auto s = Transfer::detect(data(file));
    return Transfer::read(s, s.needsPassword ? password : QString());
}
static Record find(const QList<Record> &list, const QString &title)
{
    for (const Record &r : list)
        if (r.title == title) return r;
    qFatal("não encontrado: %s", qPrintable(title));
}
static QString field(const Record &r, const QString &name)
{
    for (const auto &f : r.fields)
        if (f.name == name) return f.value;
    return {};
}

class TestTransfer : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { initCrypto(); }

    void detection_data()
    {
        QTest::addColumn<int>("format");
        const QList<QPair<const char *, Format>> all = {
            {"argon2d-aes.kdbx", Format::Kdbx}, {"bitwarden.json", Format::BitwardenJson}, {"bitwarden-pbkdf2.json", Format::BitwardenEncrypted},
            {"bitwarden-argon2.json", Format::BitwardenEncrypted}, {"bitwarden.csv", Format::BitwardenCsv}, {"proton-pass.zip", Format::ProtonPassJson},
            {"proton-pass.csv", Format::ProtonPassCsv}, {"firefox.csv", Format::FirefoxCsv}, {"chrome.csv", Format::ChromeCsv},
            {"aegis.json", Format::Aegis}, {"aegis-cifrado.json", Format::AegisEncrypted}, {"2fas.2fas", Format::TwoFas}, {"2fas-cifrado.2fas", Format::TwoFasEncrypted},
            {"ente.txt", Format::OtpAuthList}, {"ente-cifrado.json", Format::EnteEncrypted}, {"proton-authenticator.json", Format::ProtonAuthenticator},
            {"proton-authenticator-cifrado.json", Format::ProtonAuthenticatorEncrypted}};
        for (const auto &a : all)
            QTest::newRow(a.first) << int(a.second);
    }
    void detection()
    {
        QFETCH(int, format);
        QCOMPARE(int(Transfer::detect(data(QString::fromLatin1(QTest::currentDataTag()))).format), format);
    }
    void refusals() // o que não lemos é dito com clareza
    {
        for (const char *f : {"bitwarden-conta.json", "proton-pass-pgp.zip"})
            QCOMPARE(errorCode([&] { Transfer::detect(data(QString::fromLatin1(f))); }), int(PError::Unsupported));
        for (const QByteArray &x : {QByteArray("{}"), QByteArray("a,b\n1,2\n"), QByteArray("PK\x03\x04lixo"), QByteArray(), QByteArray("\xff\xfe\x00x", 4), QByteArray("[1]")})
            QVERIFY(errorCode([&] { Transfer::detect(x); }) >= 0);
    }
    void wrongPasswords()
    {
        for (const char *f : {"bitwarden-pbkdf2.json", "bitwarden-argon2.json", "aegis-cifrado.json", "2fas-cifrado.2fas", "ente-cifrado.json", "proton-authenticator-cifrado.json", "argon2d-aes.kdbx"})
            QVERIFY2(errorCode([&] { import(QString::fromLatin1(f), u"errada"_s); }) == PError::WrongKey, f);
    }

    void bitwarden_data()
    {
        QTest::addColumn<bool>("csv");
        QTest::newRow("bitwarden.json") << false;
        QTest::newRow("bitwarden-pbkdf2.json") << false;
        QTest::newRow("bitwarden-argon2.json") << false;
        QTest::newRow("bitwarden.csv") << true;
    }
    void bitwarden()
    {
        QFETCH(bool, csv);
        const auto r = import(QString::fromLatin1(QTest::currentDataTag()));
        QCOMPARE(r.records.size(), csv ? 2 : 5);
        const Record g = find(r.records, u"GitHub"_s);
        QCOMPARE(g.password, u"s3nh@ \"ção\", <&>"_s);
        QCOMPARE(g.notes, u"linha 1\nlinha 2"_s);
        QCOMPARE(g.group, QStringList({u"Trabalho"_s, u"Servidores"_s}));
        QVERIFY(g.favorite && g.otp && g.otp->secret == *Base32::decode(u"JBSWY3DPEHPK3PXP"_s));
        QCOMPARE(field(g, u"Endereço 2"_s), u"https://gist.github.com"_s);
        QCOMPARE(field(g, u"Dica"_s), u"a mesma"_s);
        QVERIFY(find(r.records, u"Nota"_s).kind == Record::Note);
        if (csv) return;
        QVERIFY(find(r.records, u"Steam"_s).otp->type == OtpAccount::Steam);
        QCOMPARE(field(find(r.records, u"2FA estranho"_s), u"TOTP"_s), u"não é base32!"_s); // nada se perde
        QCOMPARE(field(find(r.records, u"Cartão"_s), u"Número"_s), u"4242424242424242"_s);
        QCOMPARE(r.warnings.size(), 4); // 2FA estranho, cartão, lixeira e passkey
    }
    void protonPass()
    {
        const auto r = import(u"proton-pass.zip"_s);
        QCOMPARE(r.records.size(), 5);
        const Record l = find(r.records, u"Loja"_s);
        QCOMPARE(l.username, u"ana"_s);
        QCOMPARE(field(l, u"E-mail"_s), u"ana@exemplo.com"_s);
        QCOMPARE(l.password, u"çé\"',"_s);
        QCOMPARE(l.url, u"https://loja.exemplo"_s);
        QCOMPARE(l.group, QStringList({u"Pessoal"_s, u"Lojas"_s}));
        QCOMPARE(field(l, u"PIN"_s), u"0000"_s);
        QVERIFY(l.otp && l.favorite);
        const Record old = find(r.records, u"Antes da 1.18"_s);
        QCOMPARE(old.username, u"velho@exemplo.com"_s);
        QCOMPARE(field(old, u"Endereço 2"_s), u"https://b.exemplo"_s);
        QCOMPARE(find(r.records, u"Apelido"_s).username, u"x@passmail.net"_s);
        const auto c = import(u"proton-pass.csv"_s);
        QCOMPARE(c.records.size(), 3);
        QCOMPARE(find(c.records, u"Loja"_s).password, u"çé\"',"_s);
        QVERIFY(find(c.records, u"Loja"_s).otp);
        QCOMPARE(field(find(c.records, u"Cartão"_s), u"Número"_s), u"4242424242424242"_s);
        QCOMPARE(find(c.records, u"Cartão"_s).notes, u"n"_s);
    }
    void browsers()
    {
        const auto f = import(u"firefox.csv"_s);
        QCOMPARE(f.records.size(), 1); // o registro interno da conta Mozilla fica de fora
        QCOMPARE(f.records.first().title, u"exemplo.com"_s);
        QCOMPARE(f.records.first().password, u"a\"b,c"_s);
        const auto c = import(u"chrome.csv"_s);
        QCOMPARE(c.records.size(), 2);
        QCOMPARE(c.records.first().notes, u"nota\ncom duas linhas"_s);
        QCOMPARE(c.records.last().password, u"çãé"_s);
    }
    void keepassxcCsv() // CSV feito pelo próprio KeePassXC
    {
        if (QStandardPaths::findExecutable(u"keepassxc-cli"_s).isEmpty()) QSKIP("keepassxc-cli não instalado");
        QProcess p;
        p.start(u"keepassxc-cli"_s, {u"export"_s, u"-q"_s, u"-f"_s, u"csv"_s, QStringLiteral(TEST_DATA "/argon2d-aes.kdbx")});
        p.write(kPassword.toUtf8() + '\n');
        p.closeWriteChannel();
        QVERIFY(p.waitForFinished(30000) && p.exitCode() == 0);
        const auto s = Transfer::detect(p.readAllStandardOutput());
        QCOMPARE(int(s.format), int(Format::KeePassXcCsv));
        const Record g = find(Transfer::read(s).records, u"GitHub"_s);
        QCOMPARE(g.password, u"nova çã 😀"_s);
        QCOMPARE(g.group, QStringList({u"Trabalho"_s, u"Servidores"_s}));
        QVERIFY(g.otp && g.created.isValid());
    }
    void authenticators_data()
    {
        QTest::addColumn<int>("count");
        for (const char *f : {"aegis.json", "aegis-cifrado.json", "2fas.2fas", "2fas-cifrado.2fas", "ente.txt", "ente-cifrado.json"})
            QTest::newRow(f) << 4;
        QTest::newRow("proton-authenticator.json") << 3;
        QTest::newRow("proton-authenticator-cifrado.json") << 3;
    }
    void authenticators()
    {
        QFETCH(int, count);
        const auto r = import(QString::fromLatin1(QTest::currentDataTag()));
        QCOMPARE(r.records.size(), count);
        const Record g = find(r.records, u"GitHub"_s);
        QCOMPARE(g.username, u"ana@exemplo.com"_s);
        QCOMPARE(g.otp->codeAt(59), u"996554"_s);
        const Record s = find(r.records, u"Serviço Ação"_s);
        QCOMPARE(s.username, u"ana+2fa"_s);
        QVERIFY(s.otp->digits == 8 && s.otp->period == 60 && s.otp->algorithm == OtpAccount::Sha256);
        QVERIFY(find(r.records, u"Steam"_s).otp->type == OtpAccount::Steam);
        if (count == 4) {
            QCOMPARE(find(r.records, u"Banco"_s).otp->counter, quint64(7));
            QCOMPARE(g.group, QStringList{u"Trabalho"_s});
        }
    }

    void exportsRoundTrip_data()
    {
        QTest::addColumn<bool>("passwords");
        for (const bool p : {true, false})
            for (const auto &f : Transfer::exportFormats(p))
                QTest::newRow(qPrintable((p ? u"senhas/"_s : u"2fa/"_s) + f.id)) << p;
    }
    void exportsRoundTrip()
    {
        QFETCH(bool, passwords);
        const QString id = QString::fromLatin1(QTest::currentDataTag()).section(u'/', 1);
        const QList<Record> original = import(passwords ? u"bitwarden.json"_s : u"aegis.json"_s).records;
        Transfer::ExportFormat f;
        for (const auto &x : Transfer::exportFormats(passwords))
            if (x.id == id) f = x;
        QStringList warnings;
        const QByteArray out = Transfer::write(id, original, f.encrypted ? u"saída ç"_s : QString(), &warnings);
        // Para conferir com bibliotecas independentes: tests/verify_exports.py
        if (const QString dir = qEnvironmentVariable("PVAULT_EXPORT_DIR"); !dir.isEmpty())
            VaultFile::writeAtomically(dir + u'/' + id + u'.' + f.suffix, out);
        if (f.encrypted) {
            QVERIFY(!out.contains("GitHub") && !out.contains("JBSWY3DPEHPK3PXP") && !out.contains("s3nh@"));
            QCOMPARE(errorCode([&] { Transfer::read(Transfer::detect(out), u"errada"_s); }), int(PError::WrongKey));
        }
        const auto source = Transfer::detect(out);
        QCOMPARE(source.needsPassword, f.encrypted);
        const auto back = Transfer::read(source, u"saída ç"_s).records;
        const bool browser = id == u"firefox"_s || id == u"chrome"_s;
        const bool protonAuth = id.startsWith(u"protonauth"_s);
        QCOMPARE(back.size(), browser ? 1 : protonAuth ? 3 : original.size());
        QCOMPARE(warnings.isEmpty(), !(browser || protonAuth));
        const Record a = find(original, u"GitHub"_s), &b = find(back, id == u"firefox"_s ? u"github.com"_s : u"GitHub"_s);
        QCOMPARE(b.username, a.username);
        QCOMPARE(b.password, a.password);
        if (!browser)
            QVERIFY(b.otp && b.otp->secret == a.otp->secret);
        for (const Record &r : original) {
            if (browser || (protonAuth && r.otp->type == OtpAccount::Hotp)) continue;
            const Record x = find(back, r.title);
            QCOMPARE(x.otp.has_value(), r.otp.has_value());
            if (r.otp)
                QVERIFY(x.otp->type == r.otp->type && x.otp->secret == r.otp->secret && x.otp->digits == r.otp->digits && x.otp->period == r.otp->period && x.otp->counter == r.otp->counter);
            if (id == u"bitwarden"_s || id == u"kdbx"_s || id == u"bitwarden-enc"_s) {
                QCOMPARE(x.notes, r.notes);
                QCOMPARE(x.group, r.group);
                QCOMPARE(x.favorite, r.favorite);
                QCOMPARE(x.fields.size(), r.fields.size());
            }
        }
    }
    void googleQr()
    {
        const QList<Record> records = import(u"aegis.json"_s).records;
        QList<OtpAccount> accounts;
        for (const Record &r : records)
            if (GoogleMigration::canExport(*r.otp)) accounts += *r.otp;
        QCOMPARE(accounts.size(), 2); // período de 60 s e Steam não cabem no Google Authenticator
        const auto s = Transfer::fromQrTexts(GoogleMigration::toUris(accounts));
        QCOMPARE(int(s.format), int(Format::GoogleMigration));
        QCOMPARE(Transfer::read(s).records.size(), 2);
        QVERIFY(errorCode([] { Transfer::fromQrTexts({u"https://exemplo.com"_s}); }) == PError::Unsupported);
        QVERIFY(errorCode([] { Transfer::fromQrTexts({}); }) >= 0);
        // Falta um dos QR Codes: a pessoa precisa saber
        QList<OtpAccount> many;
        for (int i = 0; i < 15; ++i) many += accounts.first();
        QCOMPARE(Transfer::read(Transfer::fromQrTexts({GoogleMigration::toUris(many).first()})).warnings.size(), 1);
    }
    void damagedFiles() // nenhum arquivo alterado derruba o programa
    {
        QDirIterator it(QStringLiteral(TEST_DATA), QDir::Files);
        quint32 seed = 7;
        while (it.hasNext()) {
            const QString name = it.nextFileInfo().fileName();
            if (name.endsWith(u".py"_s) || name.endsWith(u".kdbx"_s)) continue; // KDBX tem teste próprio
            const QByteArray good = data(name);
            for (int i = 0; i < 60; ++i) {
                QByteArray bad = good;
                seed = seed * 1664525 + 1013904223;
                if (i % 3 == 0) bad.truncate(qsizetype(seed % quint32(good.size())));
                else bad[qsizetype(seed % quint32(good.size()))] = char(seed >> 24);
                errorCode([&] {
                    const auto s = Transfer::detect(bad);
                    if (!s.needsPassword) Transfer::read(s); // os cifrados autenticam antes de ler
                });
            }
        }
    }

    // Arquivos de teste dos projetos de origem (Aegis, Proton…), que têm outras licenças e não são
    // distribuídos aqui. Uso: PVAULT_REFERENCES=/pasta ctest -R transfer. Veja docs/FORMATOS.md.
    void references()
    {
        const QString dir = qEnvironmentVariable("PVAULT_REFERENCES");
        if (dir.isEmpty()) QSKIP("PVAULT_REFERENCES não definido");
        QFile list(dir + u"/lista.txt"_s); // arquivo<TAB>senha<TAB>quantidade (-1: só conferir que há itens)
        QVERIFY(list.open(QIODevice::ReadOnly));
        for (const QString &line : QString::fromUtf8(list.readAll()).split(u'\n', Qt::SkipEmptyParts)) {
            const QStringList p = line.split(u'\t');
            QFile f(dir + u'/' + p.at(0));
            QVERIFY2(f.open(QIODevice::ReadOnly), qPrintable(p.at(0)));
            try {
                const auto r = Transfer::read(Transfer::detect(f.readAll()), p.at(1));
                qInfo().noquote() << p.at(0) << r.records.size() << r.warnings;
                QVERIFY2(p.at(2).toInt() < 0 ? !r.records.isEmpty() : r.records.size() == p.at(2).toInt(), qPrintable(p.at(0)));
            } catch (const PError &e) {
                QFAIL(qPrintable(p.at(0) + u": "_s + e.message()));
            }
        }
    }
};
QTEST_GUILESS_MAIN(TestTransfer)
#include "tst_transfer.moc"
