// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Regras do cofre e recuperação de dados: gravação atômica, backups, falhas e conflitos.
#include "common.h"

#include <QFileInfo>
#include <csignal>
#include <sys/resource.h>

static Record login(const QString &title, const QString &password = u"p"_s)
{
    Record r;
    r.title = title;
    r.username = u"ana"_s;
    r.password = password;
    return r;
}
static const Vault::Entry entry(const Vault &v, const QString &uid)
{
    for (const auto &e : v.entries())
        if (e.uid == uid) return e;
    return {};
}

class TestVault : public QObject
{
    Q_OBJECT
    QTemporaryDir m_dir;
    int m_n = 0;
    std::unique_ptr<VaultFile> make(QString *path, QString *backups)
    {
        const QString base = m_dir.filePath(u"t%1"_s.arg(++m_n));
        *path = base + u"/senhas.kdbx"_s;
        *backups = base + u"/backups"_s;
        return VaultFile::create(*path, *backups, u"Senhas"_s, kPassword, {}, fastKdf());
    }
private slots:
    void initTestCase() { initCrypto(); }

    void entries()
    {
        Vault v(Vault::createDocument(u"X"_s, fastKdf()));
        const QString work = v.addGroup(u"Trabalho"_s), sub = v.addGroup(u"Servidores"_s, work);
        QCOMPARE(v.addGroup(u"trabalho"_s), work); // sem categorias repetidas
        Record r = login(u"A"_s);
        r.kind = Record::Note;
        const QString note = v.add(r);
        QVERIFY(entry(v, note).kind == Vault::Kind::Note);
        const QString uid = v.add(login(u"B"_s), sub);
        v.setFavorite(uid, true);
        QVERIFY(entry(v, uid).favorite);
        r = v.record(uid);
        QCOMPARE(r.group, QStringList({u"Trabalho"_s, u"Servidores"_s}));
        for (int i = 0; i < 15; ++i) {
            r.password = u"nova%1"_s.arg(i);
            v.update(uid, r, work);
        }
        QCOMPARE(v.password(uid), u"nova14"_s);
        QCOMPARE(entry(v, uid).groupUid, work);
        const XmlNode *node = nullptr;
        for (const XmlNode *g : v.document()->root->child(u"Root")->child(u"Group")->all(u"Group"))
            for (const XmlNode *e : g->all(u"Entry"))
                if (e->childText(u"UUID") == uid) node = e;
        QVERIFY(node);
        QCOMPARE(node->child(u"History")->children.size(), std::size_t(10)); // limite do cofre

        v.moveToTrash(uid);
        QVERIFY(entry(v, uid).trashed);
        QCOMPARE(v.records().size(), 1);
        QCOMPARE(v.groups().size(), 2); // a lixeira não é categoria
        v.restore(uid);
        QCOMPARE(entry(v, uid).groupUid, work);
        v.removeGroup(work);
        QCOMPARE(v.groups().size(), 0);
        QCOMPARE(v.entries().size(), 2); // os itens ficam
        v.moveToTrash(uid);
        v.emptyTrash();
        QVERIFY(!v.contains(uid));
        QVERIFY(errorCode([&] { v.password(uid); }) >= 0);
        QCOMPARE(v.document()->root->child(u"Root")->child(u"DeletedObjects")->children.size(), std::size_t(2));
    }
    void otpForms()
    {
        Vault v(Vault::createDocument(u"X"_s, fastKdf()));
        Record r = login(u"GitHub"_s);
        r.otp = OtpAuth::parse(u"otpauth://hotp/GitHub:ana?secret=GEZDGNBVGY3TQOJQ&digits=8&algorithm=SHA512&counter=9"_s);
        const QString uid = v.add(r);
        v.setHotpCounter(uid, 10);
        const auto a = v.otp(uid);
        QVERIFY(a && a->counter == 10 && a->digits == 8 && a->algorithm == OtpAccount::Sha512);
        r = v.record(uid);
        QVERIFY(r.fields.isEmpty());
        r.otp->type = OtpAccount::Totp;
        v.update(uid, r, {});
        QVERIFY(v.otp(uid)->type == OtpAccount::Totp && v.record(uid).fields.isEmpty());
        v.clearOtp(uid);
        QVERIFY(!v.otp(uid));
    }
    void importSkipsDuplicates()
    {
        Vault v(Vault::createDocument(u"X"_s, fastKdf()));
        QList<Record> list;
        for (int i = 0; i < 3000; ++i) {
            list += login(u"Item %1"_s.arg(i));
            list.last().group = {u"Grupo %1"_s.arg(i % 7), u"Sub"_s};
        }
        int repeated = 0;
        QElapsedTimer t;
        t.start();
        QCOMPARE(v.import(list, &repeated), 3000);
        QCOMPARE(v.import(list, &repeated), 0);
        QCOMPARE(repeated, 3000);
        QCOMPARE(v.groups().size(), 14);
        QVERIFY2(t.elapsed() < 5000, "importação lenta");
    }

    // ---------- arquivo ----------
    void createAndReopen()
    {
        QString path, backups;
        auto f = make(&path, &backups);
        QCOMPARE(int(QFileInfo(path).permissions() & 0x0077), 0); // só o dono lê
        QString uid;
        f->apply([&](Vault &v) { uid = v.add(login(u"GitHub"_s, u"segredo-único"_s)); });
        QCOMPARE(f->vault().password(uid), u"segredo-único"_s);
        const auto g = VaultFile::open(path, backups, kPassword, {});
        QCOMPARE(g->vault().password(uid), u"segredo-único"_s);
        QCOMPARE(errorCode([&] { VaultFile::open(path, backups, u"x"_s, {}); }), int(PError::WrongKey));
        QVERIFY(errorCode([&] { VaultFile::create(path, backups, u"X"_s, kPassword, {}, fastKdf()); }) >= 0); // nunca por cima
        QVERIFY(errorCode([&] { VaultFile::create(path + u"2"_s, backups, u"X"_s, {}, {}, fastKdf()); }) >= 0);
        QCOMPARE(QDir(QFileInfo(path).absolutePath()).entryList(QDir::Files | QDir::Hidden), QStringList{u"senhas.kdbx"_s}); // sem sobras
    }
    void changePassword()
    {
        QString path, backups;
        auto f = make(&path, &backups);
        f->apply([](Vault &v) { v.add(login(u"A"_s)); });
        QCOMPARE(errorCode([&] { f->changePassword(u"errada"_s, {}, u"nova"_s); }), int(PError::WrongKey));
        const QByteArray salt = f->header().kdf.salt;
        f->changePassword(kPassword, {}, u"nova"_s);
        QVERIFY(f->header().kdf.salt != salt);
        QVERIFY(f->checkPassword(u"nova"_s, {}) && !f->checkPassword(kPassword, {}));
        QCOMPARE(errorCode([&] { VaultFile::open(path, backups, kPassword, {}); }), int(PError::WrongKey));
        QCOMPARE(VaultFile::open(path, backups, u"nova"_s, {})->vault().entries().size(), 1);
        QVERIFY(!VaultFile::backups(backups, path).isEmpty());
    }
    void failedWriteChangesNothing() // disco cheio, simulado pelo limite de tamanho de arquivo
    {
        QString path, backups;
        auto f = make(&path, &backups);
        QString uid;
        f->apply([&](Vault &v) { uid = v.add(login(u"A"_s)); });
        const QByteArray before = VaultFile::readAll(path, 1 << 24);
        rlimit old{};
        getrlimit(RLIMIT_FSIZE, &old);
        std::signal(SIGXFSZ, SIG_IGN);
        rlimit tiny = old;
        tiny.rlim_cur = 512;
        setrlimit(RLIMIT_FSIZE, &tiny);
        const int code = errorCode([&] { f->apply([&](Vault &v) { v.moveToTrash(uid); }); });
        setrlimit(RLIMIT_FSIZE, &old);
        QCOMPARE(code, int(PError::Io));
        QCOMPARE(VaultFile::readAll(path, 1 << 24), before);
        QVERIFY(!f->vault().entries().first().trashed); // a memória também não muda
        QCOMPARE(QDir(QFileInfo(path).absolutePath()).entryList(QDir::Files | QDir::Hidden).size(), 1);
        f->apply([&](Vault &v) { v.moveToTrash(uid); }); // e dá para tentar de novo
        QVERIFY(f->vault().entries().first().trashed);
    }
    void failingChangeIsRolledBack()
    {
        QString path, backups;
        auto f = make(&path, &backups);
        QVERIFY(errorCode([&] { f->apply([](Vault &v) { v.add(login(u"A"_s)); v.password(u"não existe"_s); }); }) >= 0);
        QVERIFY(f->vault().entries().isEmpty());
    }
    void conflict() // outro programa gravou no meio
    {
        QString path, backups;
        auto a = make(&path, &backups);
        auto b = VaultFile::open(path, backups, kPassword, {});
        b->apply([](Vault &v) { v.add(login(u"de B"_s)); });
        const auto change = [](Vault &v) { v.add(login(u"de A"_s)); };
        QCOMPARE(errorCode([&] { a->apply(change); }), int(PError::Conflict));
        QCOMPARE(VaultFile::open(path, backups, kPassword, {})->vault().entries().first().title, u"de B"_s);
        a->resolveKeepingMine(change);
        QCOMPARE(VaultFile::open(path, backups, kPassword, {})->vault().entries().first().title, u"de A"_s);
        bool kept = false; // a versão de B está guardada
        for (const auto &x : VaultFile::backups(backups, path))
            for (const auto &e : VaultFile::open(x.path, backups, kPassword, {})->vault().entries())
                kept = kept || e.title == u"de B"_s;
        QVERIFY(kept);
    }
    void backupsAndRecovery()
    {
        QString path, backups;
        make(&path, &backups)->apply([](Vault &v) { v.add(login(u"Importante"_s)); });
        for (int i = 0; i < 14; ++i) { // cada abertura guarda a versão anterior uma vez
            auto f = VaultFile::open(path, backups, kPassword, {});
            f->apply([&](Vault &v) { v.add(login(u"N%1"_s.arg(i))); });
            f->apply([&](Vault &v) { v.add(login(u"M%1"_s.arg(i))); });
            QTest::qWait(2);
        }
        auto list = VaultFile::backups(backups, path);
        QCOMPARE(list.size(), 10);
        QVERIFY(list.first().when >= list.last().when);
        for (const auto &b : std::as_const(list)) {
            QVERIFY(!VaultFile::readAll(b.path, 1 << 24).contains("Importante")); // cifrados
            QCOMPARE(int(QFileInfo(b.path).permissions() & 0x0077), 0);
        }
        // Cofre danificado: o erro é claro e o backup devolve os dados
        QByteArray damaged = VaultFile::readAll(path, 1 << 24);
        damaged[damaged.size() - 200] = char(damaged[damaged.size() - 200] ^ 1);
        VaultFile::writeAtomically(path, damaged);
        QCOMPARE(errorCode([&] { VaultFile::open(path, backups, kPassword, {}); }), int(PError::Corrupted));
        VaultFile::restore(list.first().path, path, backups, kPassword, {});
        const auto f = VaultFile::open(path, backups, kPassword, {});
        QVERIFY(f->vault().entries().size() >= 26);
        QCOMPARE(f->vault().entries().first().title, u"Importante"_s);
        QCOMPARE(errorCode([&] { VaultFile::restore(QStringLiteral(TEST_DATA "/chrome.csv"), path, backups, kPassword, {}); }), int(PError::Unsupported));
    }
    void symlinkIsKept() // cofre numa pasta sincronizada por atalho
    {
        QString path, backups;
        make(&path, &backups);
        const QString link = m_dir.filePath(u"atalho.kdbx"_s);
        QVERIFY(QFile::link(path, link));
        VaultFile::open(link, backups, kPassword, {})->apply([](Vault &v) { v.add(login(u"A"_s)); });
        QVERIFY(QFileInfo(link).isSymLink());
        QCOMPARE(VaultFile::open(path, backups, kPassword, {})->vault().entries().size(), 1);
    }
};
QTEST_GUILESS_MAIN(TestVault)
#include "tst_vault.moc"
