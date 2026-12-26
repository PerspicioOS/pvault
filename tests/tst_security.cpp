// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
// Regressões da revisão de segurança (PV-001 a PV-030) corrigidas na 0.1.1.
#include "app/application.h"
#include "app/hardening.h"
#include "app/models.h"
#include "app/qrprovider.h"
#include "app/settings.h"
#include "app/singleinstance.h"
#include "common.h"
#include "core/generator.h"
#include "core/gzip.h"
#include "core/otp/qrcode.h"
#include "core/safefile.h"
#include "core/transfer/csv.h"
#include "core/transfer/transfer.h"

#include <QBuffer>
#include <QClipboard>
#include <QDBusContext>
#include <QDBusMessage>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QGuiApplication>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMimeData>
#include <QSignalSpy>
#include <cmath>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <malloc.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>
#include <atomic>

// Injeta EIO na primeira sincronização depois da troca do destino.
static std::atomic_bool failAfterExchange{false}, failNextSync{false};
extern "C" {
int __real_renameat2(int, const char *, int, const char *, unsigned);
int __real_fsync(int);
int __wrap_renameat2(int d, const char *a, int e, const char *b, unsigned flags)
{
    const int rc = __real_renameat2(d, a, e, b, flags);
    if (rc == 0 && flags == RENAME_EXCHANGE && failAfterExchange.exchange(false))
        failNextSync = true;
    return rc;
}
int __wrap_fsync(int fd)
{
    if (failNextSync.exchange(false)) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
}

namespace {

Record login(const QString &title, const QString &password = u"p"_s)
{
    Record r;
    r.title = title;
    r.password = password;
    return r;
}

int mode(const QString &path)
{
    struct stat st{};
    return ::stat(QFile::encodeName(path).constData(), &st) == 0 ? st.st_mode & 0777 : -1;
}

// Quantas vezes um texto aparece na memória gravável do processo. O texto chega mascarado, para a
// própria busca não o deixar na memória.
int inMemory(const QByteArray &masked)
{
    QFile maps(u"/proc/self/maps"_s);
    if (!maps.open(QIODevice::ReadOnly))
        return -1;
    const int mem = ::open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    int found = 0;
    static char block[1 << 16];
    const auto same = [&](const char *p) {
        for (qsizetype i = 0; i < masked.size(); ++i)
            if ((p[i] ^ 0x5A) != masked.at(i)) return false;
        return true;
    };
    for (const QByteArray &line : maps.readAll().split('\n')) {
        const auto parts = line.simplified().split(' ');
        if (parts.size() < 2 || !parts.at(1).startsWith("rw"))
            continue;
        const auto range = parts.at(0).split('-');
        const quint64 from = range.at(0).toULongLong(nullptr, 16), to = range.at(1).toULongLong(nullptr, 16);
        for (quint64 at = from; at < to; at += sizeof block - quint64(masked.size())) {
            const ssize_t n = ::pread(mem, block, qMin<quint64>(sizeof block, to - at), off_t(at));
            if (n <= 0) break;
            for (ssize_t i = 0; i + masked.size() <= n; ++i)
                if ((block[i] ^ 0x5A) == masked.at(0) && (at + quint64(i) < quint64(block) || at + quint64(i) >= quint64(block) + sizeof block) && same(block + i)) ++found;
        }
    }
    std::memset(block, 0, sizeof block);
    ::close(mem);
    return found;
}
QByteArray mask(const char *text, bool utf16)
{
    QByteArray out;
    for (; *text; ++text) {
        out += char(*text ^ 0x5A);
        if (utf16) out += char(0 ^ 0x5A);
    }
    return out;
}

struct Bus {
    QProcess daemon;
    QDBusConnection server{u"nenhum"_s}, client{u"nenhum"_s};
    bool start()
    {
        daemon.start(u"dbus-daemon"_s, {u"--session"_s, u"--nofork"_s, u"--print-address"_s});
        if (!daemon.waitForReadyRead(5000)) return false;
        const QString address = QString::fromUtf8(daemon.readLine()).trimmed();
        server = QDBusConnection::connectToBus(address, u"seg-servidor"_s);
        client = QDBusConnection::connectToBus(address, u"seg-cliente"_s);
        return server.isConnected() && client.isConnected();
    }
    ~Bus()
    {
        QDBusConnection::disconnectFromBus(u"seg-servidor"_s);
        QDBusConnection::disconnectFromBus(u"seg-cliente"_s);
        daemon.kill();
        daemon.waitForFinished();
    }
};

class Login : public QObject, protected QDBusContext
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.login1.Manager")
public:
    bool refuse = false;
    int reader = -1;
    bool released() const { char c; return reader >= 0 && ::read(reader, &c, 1) == 0; }
public slots:
    QDBusUnixFileDescriptor Inhibit(const QString &, const QString &, const QString &, const QString &)
    {
        if (refuse) {
            sendErrorReply(QDBusError::AccessDenied, u"não"_s);
            return {};
        }
        int fd[2];
        if (::pipe2(fd, O_CLOEXEC | O_NONBLOCK) != 0) qFatal("pipe");
        reader = fd[0];
        QDBusUnixFileDescriptor out(fd[1]);
        ::close(fd[1]);
        return out;
    }
signals:
    void PrepareForSleep(bool start);
};

class Browser : public QObject // recebe o que iria para o navegador
{
    Q_OBJECT
public:
    QList<QUrl> urls;
public slots:
    void open(const QUrl &u) { urls += u; }
};

}

class TestSecurity : public QObject
{
    Q_OBJECT
    QTemporaryDir m_dir;
    std::unique_ptr<Settings> m_settings;
    QrProvider m_qr;
    int m_n = 0;

    QString fresh() { const QString p = m_dir.filePath(u"s%1"_s.arg(++m_n)); QDir().mkpath(p); return p; }
    std::unique_ptr<VaultFile> make(QString *path, QString *backups, const QString &password = kPassword)
    {
        const QString base = fresh();
        *path = base + u"/senhas.kdbx"_s;
        *backups = base + u"/backups"_s;
        return VaultFile::create(*path, *backups, u"Senhas"_s, password, {}, fastKdf());
    }
    static QByteArray bytes(const QString &path) { return VaultFile::readAll(path, 1 << 28); }
    std::unique_ptr<App> app()
    {
        m_settings.reset();
        QFile::remove(m_dir.filePath(u"config/Perspicio/PVault.conf"_s));
        m_settings = std::make_unique<Settings>(nullptr);
        return std::make_unique<App>(fresh(), &m_qr, nullptr);
    }
    // Cofres com derivação rápida, já desbloqueados
    void openBoth(App *a)
    {
        for (Session *s : {a->passwords(), a->auth()}) {
            VaultFile::create(s->path(), QFileInfo(s->path()).absolutePath() + u"/b"_s, u"x"_s, kPassword, {}, fastKdf());
            s->unlock(kPassword);
            QTRY_VERIFY_WITH_TIMEOUT(s->unlocked(), 30000);
        }
    }
    static QStringList leftovers(const QString &path)
    {
        return QDir(QFileInfo(path).absolutePath()).entryList({u".pvault-*"_s}, QDir::Files | QDir::Hidden);
    }

private slots:
    void initTestCase()
    {
        initCrypto();
        ::umask(0022); // o pior caso: nada pode depender da máscara do programa
        qputenv("XDG_CONFIG_HOME", m_dir.filePath(u"config"_s).toUtf8());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, m_dir.filePath(u"config"_s));
    }

    // ---------- PV-001 ----------
    void uncertainQueue()
    {
        auto a = app();
        openBoth(a.get());
        auto *s = a->passwords();
        int cancelled = 0;
        QSignalSpy failures(s, &Session::failed);
        QVERIFY(s->change([](Vault &v) { v.add(login(u"gravado"_s)); }, false,
                          [&](bool ok) { if (!ok) ++cancelled; }));
        QVERIFY(s->change([](Vault &) { throw PError::allocation(true); }, false,
                          [&](bool ok) { if (!ok) ++cancelled; }));
        QVERIFY(s->change([](Vault &v) { v.add(login(u"cancelado"_s)); }, false,
                          [&](bool ok) { if (!ok) ++cancelled; }));
        QTRY_COMPARE(cancelled, 2);
        QVERIFY(!s->unlocked() && !s->working() && !s->saving() && !s->busy());
        QVERIFY(a->auth()->unlocked());
        QCOMPARE(failures.size(), 1);
        QVERIFY(!s->change([](Vault &) {}));
        s->unlock(kPassword);
        QTRY_VERIFY(s->unlocked());
        QCOMPARE(s->entries().size(), 1);
        QVERIFY(s->change([](Vault &v) { v.add(login(u"novo"_s)); }));
        QTRY_COMPARE(s->entries().size(), 2);
    }

    void uncertainPair()
    {
        auto a = app();
        openBoth(a.get());
        auto *left = a->passwords(), *right = a->auth();
        const auto change = [](Vault &v) { v.add(login(u"dupla"_s)); };
        int rejected = 0;
        failAfterExchange = true;
        Session::changeBoth(left, change, right, change, u"falha simulada"_s,
                            [&](bool ok) { if (!ok) ++rejected; });
        QVERIFY(right->change(change, false, [&](bool ok) { if (!ok) ++rejected; }));
        QTRY_COMPARE(rejected, 2);
        QVERIFY(!left->unlocked() && !right->unlocked());
        QVERIFY(!left->working() && !right->working() && !right->saving());
        QVERIFY(!left->change(change) && !right->change(change));
        const auto journal = qEnvironmentVariable("XDG_DATA_HOME") + u"/pvault-transactions/pair.v1"_s;
        QVERIFY(QFileInfo::exists(journal));
        for (auto *s : {left, right}) {
            s->unlock(kPassword);
            QTRY_VERIFY(s->unlocked());
            QCOMPARE(s->entries().size(), 1);
        }
        QVERIFY(!QFileInfo::exists(journal));
    }

    void restoreAuthenticatesFirst()
    {
        QString path, backups;
        make(&path, &backups);
        VaultFile::open(path, backups, kPassword, {})->apply([](Vault &v) { v.add(login(u"Atual"_s)); });
        const QByteArray before = bytes(path);
        const QString good = VaultFile::backups(backups, path).first().path; // a versão vazia
        const auto stays = [&](const QString &file, const QString &password, int code) {
            QCOMPARE(errorCode([&] { VaultFile::restore(file, path, backups, password, {}); }), code);
            QCOMPARE(bytes(path), before);
        };
        // Um byte trocado em qualquer região: nunca substitui o cofre
        const QByteArray original = bytes(good);
        for (qsizetype at : {qsizetype(9), qsizetype(40), qsizetype(120), original.size() / 2, original.size() - 100, original.size() - 5}) {
            QByteArray bad = original;
            bad[at] = char(bad[at] ^ 0x20);
            const QString file = path + u".mexido"_s;
            VaultFile::writeAtomically(file, bad);
            QVERIFY(errorCode([&] { VaultFile::restore(file, path, backups, kPassword, {}); }) >= 0);
            QCOMPARE(bytes(path), before);
        }
        VaultFile::writeAtomically(path + u".curto"_s, original.first(original.size() - 40));
        stays(path + u".curto"_s, kPassword, PError::Corrupted);
        stays(good, u"outra senha"_s, PError::WrongKey);
        VaultFile::restore(good, path, backups, kPassword, {});
        QCOMPARE(bytes(path), original); // exatamente os bytes conferidos
        QVERIFY(VaultFile::open(path, backups, kPassword, {})->vault().entries().isEmpty());
        bool kept = false; // e o que havia antes está nos backups
        for (const auto &b : VaultFile::backups(backups, path)) kept = kept || bytes(b.path) == before;
        QVERIFY(kept);
    }
    void restoreFromTheWindow()
    {
        auto a = app();
        openBoth(a.get());
        Session *s = a->passwords();
        QVERIFY(s->save({{u"title"_s, u"Um"_s}}));
        QTRY_COMPARE(s->entries().size(), 1);
        QTRY_VERIFY(!s->backups().isEmpty());
        const QString file = s->backups().first().toMap().value(u"path"_s).toString();
        QSignalSpy failed(s, &Session::failed), restored(s, &Session::restored);
        s->restoreBackup(file, u"errada"_s);
        QTRY_COMPARE_WITH_TIMEOUT(failed.count(), 1, 30000);
        QVERIFY(s->unlocked());                 // nada mudou, nem o bloqueio
        QCOMPARE(s->entries().size(), 1);
        s->restoreBackup(file, kPassword);
        QTRY_COMPARE_WITH_TIMEOUT(restored.count(), 1, 30000);
        QVERIFY(!s->unlocked());
        s->unlock(kPassword);
        QTRY_VERIFY_WITH_TIMEOUT(s->unlocked(), 30000);
        QVERIFY(s->entries().isEmpty());
    }

    // ---------- PV-002 ----------
    void concurrentProcessesLoseNothing()
    {
        QString path, backups;
        make(&path, &backups);
        constexpr int kProcesses = 4, kEach = 25;
        QList<QProcess *> all;
        for (int i = 0; i < kProcesses; ++i) {
            auto *p = new QProcess(this);
            p->start(QStringLiteral(TEST_WRITER), {path, backups, u"p%1"_s.arg(i), QString::number(kEach)});
            all += p;
        }
        for (QProcess *p : all) {
            QVERIFY(p->waitForFinished(120000));
            QCOMPARE(p->exitCode(), 0);
        }
        QSet<QString> titles;
        for (const auto &e : VaultFile::open(path, backups, kPassword, {})->vault().entries()) titles += e.title;
        QCOMPARE(titles.size(), kProcesses * kEach); // cada gravação confirmada está lá
        QVERIFY(leftovers(path).isEmpty());
    }
    void foreignProgramIsNotOverwritten() // outro programa, que não conhece a trava
    {
        QString path, backups;
        auto f = make(&path, &backups);
        auto other = VaultFile::open(path, backups, kPassword, {});
        auto pending = f->build([](Vault &v) { v.add(login(u"meu"_s)); });
        // A alteração chega depois da conferência inicial: só a troca com devolução a percebe
        const QByteArray expected = SafeFile::hash(bytes(path));
        other->apply([](Vault &v) { v.add(login(u"dele"_s)); });
        const QByteArray theirs = bytes(path);
        QCOMPARE(errorCode([&] { SafeFile::write(path, pending.data, SafeFile::Expected::content(expected)); }), int(PError::Conflict));
        QCOMPARE(bytes(path), theirs);
        QCOMPARE(errorCode([&] { f->write(pending, false); }), int(PError::Conflict));
        QCOMPARE(bytes(path), theirs);
        const auto displaced = leftovers(path);
        QCOMPARE(displaced.size(), 1);
        QCOMPARE(bytes(QFileInfo(path).dir().filePath(displaced.first())), pending.data);
        // "Não pode existir" também é uma expectativa
        QCOMPARE(errorCode([&] { SafeFile::write(path, "x", SafeFile::Expected::nothing()); }), int(PError::Conflict));
        QCOMPARE(bytes(path), theirs);
        // Com o outro trocando o arquivo o tempo todo, o cofre nunca fica ilegível
        QProcess noisy, ours;
        noisy.start(QStringLiteral(TEST_WRITER), {u"--foreign"_s, path, u"200"_s});
        ours.start(QStringLiteral(TEST_WRITER), {path, backups, u"n"_s, u"20"_s});
        QVERIFY(ours.waitForFinished(120000) && noisy.waitForFinished(120000));
        QCOMPARE(ours.exitCode(), 0);
        QCOMPARE(errorCode([&] { VaultFile::open(path, backups, kPassword, {}); }), -1);
    }
    void killedWhileSaving()
    {
        QString path, backups;
        make(&path, &backups);
        QSet<QString> confirmed;
        for (int round = 0; round < 12; ++round) {
            QProcess p;
            p.start(QStringLiteral(TEST_WRITER), {path, backups, u"k%1"_s.arg(round), u"1000"_s});
            QVERIFY(p.waitForReadyRead(20000));
            QTest::qWait(5 + round * 7);
            p.kill();
            p.waitForFinished();
            for (const QByteArray &line : p.readAllStandardOutput().split('\n'))
                if (line.startsWith('k')) confirmed += QString::fromUtf8(line);
        }
        const auto f = VaultFile::open(path, backups, kPassword, {});
        QSet<QString> titles;
        for (const auto &e : f->vault().entries()) titles += e.title;
        QVERIFY(titles.contains(confirmed)); // o que foi dado como gravado está gravado
        QMap<QString, QByteArray> saved;
        for (const auto &name : leftovers(path)) {
            const auto file = QFileInfo(path).dir().filePath(name);
            saved.insert(file, bytes(file));
        }
        f->apply([](Vault &v) { v.add(login(u"depois"_s)); });
        for (auto it = saved.cbegin(); it != saved.cend(); ++it)
            QCOMPARE(bytes(it.key()), it.value());
    }
    void failedWriteChangesNothing() // disco cheio
    {
        QString path, backups;
        auto f = make(&path, &backups);
        const QByteArray before = bytes(path);
        rlimit old{};
        ::getrlimit(RLIMIT_FSIZE, &old);
        std::signal(SIGXFSZ, SIG_IGN);
        const rlimit tiny{600, old.rlim_max};
        ::setrlimit(RLIMIT_FSIZE, &tiny);
        const int code = errorCode([&] { f->apply([](Vault &v) { v.add(login(u"A"_s)); }); });
        ::setrlimit(RLIMIT_FSIZE, &old);
        QCOMPARE(code, int(PError::Io));
        QCOMPARE(bytes(path), before);
        QVERIFY(f->vault().entries().isEmpty() && leftovers(path).isEmpty() && VaultFile::backups(backups, path).isEmpty());
        f->apply([](Vault &v) { v.add(login(u"A"_s)); }); // e dá para tentar de novo
        QCOMPARE(VaultFile::open(path, backups, kPassword, {})->vault().entries().size(), 1);
    }

    // ---------- PV-003, temporários e atalhos ----------
    void sensitiveFilesArePrivate()
    {
        QString path, backups;
        make(&path, &backups);
        ::chmod(QFile::encodeName(path).constData(), 0666);
        const auto f = VaultFile::open(path, backups, kPassword, {});
        QCOMPARE(mode(path), 0600); // já ao abrir
        QVERIFY(!f->exposed());
        ::chmod(QFile::encodeName(path).constData(), 0644);
        f->apply([](Vault &v) { v.add(login(u"A"_s)); });
        QCOMPARE(mode(path), 0600);
        QCOMPARE(mode(backups), 0700);
        QCOMPARE(mode(VaultFile::backups(backups, path).first().path), 0600);
        const QString config = m_dir.filePath(u"config/Perspicio/PVault.conf"_s);
        { Settings s(nullptr); s.setLockMinutes(7); }
        ::chmod(QFile::encodeName(config).constData(), 0644);
        { Settings s(nullptr); s.setLockMinutes(8); }
        QCOMPARE(mode(config), 0600);
    }
    void exportsNeverFollowLinks()
    {
        const QString dir = fresh(), target = dir + u"/alvo.txt"_s, link = dir + u"/saida.csv"_s;
        VaultFile::writeAtomically(target, "importante");
        QVERIFY(QFile::link(target, link));
        SafeFile::write(link, "dados", SafeFile::Expected::any(), SafeFile::Links::Replace);
        QCOMPARE(bytes(target), QByteArray("importante"));
        QVERIFY(!QFileInfo(link).isSymLink());
        QCOMPARE(bytes(link), QByteArray("dados"));
        QCOMPARE(mode(link), 0600);
        // Atalho quebrado, FIFO e pasta: erro claro, sem travar
        QVERIFY(QFile::link(dir + u"/nada"_s, dir + u"/quebrado.kdbx"_s));
        QCOMPARE(errorCode([&] { SafeFile::write(dir + u"/quebrado.kdbx"_s, "x"); }), int(PError::Io));
        ::mkfifo(QFile::encodeName(dir + u"/fifo"_s).constData(), 0600);
        QCOMPARE(errorCode([&] { SafeFile::readAll(dir + u"/fifo"_s, 10); }), int(PError::Invalid));
        QCOMPARE(errorCode([&] { SafeFile::write(dir + u"/fifo"_s, "x"); }), int(PError::Io));
        QVERIFY(errorCode([&] { SafeFile::readAll(dir, 10); }) >= 0);
    }
    void ambiguousTemporaryIsPreserved()
    {
        const QString dir = fresh(), path = dir + u"/a.kdbx"_s;
        SafeFile::write(path, "1");
        const QString stale = dir + u"/.pvault-"_s + QString::fromLatin1(SafeFile::hash("a.kdbx").first(4).toHex()) + u"-00.tmp"_s;
        QFile f(stale);
        QVERIFY(f.open(QIODevice::WriteOnly) && f.write("sobra") == 5);
        f.close();
        const QString foreign = dir + u"/.outro.tmp"_s;
        VaultFile::writeAtomically(foreign, "de outro programa");
        SafeFile::write(path, "2");
        QCOMPARE(bytes(stale), QByteArray("sobra"));
        QCOMPARE(bytes(foreign), QByteArray("de outro programa"));
    }

    // ---------- PV-004 ----------
    void keyDerivationLimits()
    {
        using namespace Crypto;
        QCOMPARE(errorCode([] { checkArgon2Limits(10, 65536, 2); }), -1);           // KeePassXC, KeePass 2
        QCOMPARE(errorCode([] { checkArgon2Limits(2, 256 << 10, 8); }), -1);
        QCOMPARE(errorCode([] { checkArgon2Limits(500, 1 << 20, 1); }), int(PError::Demanding));
        QCOMPARE(errorCode([] { checkArgon2Limits(1u << 24, 1 << 20, 1); }), int(PError::Unsupported));
        QCOMPARE(errorCode([] { checkArgon2Limits(1, 16ull << 20, 1); }), int(PError::Unsupported));
        QCOMPARE(errorCode([] { checkArgon2Limits(1, 1024, 0); }), int(PError::Invalid));
        QCOMPARE(errorCode([] { checkScryptLimits(32768, 8, 1); }), -1);            // Aegis
        QVERIFY(errorCode([] { checkScryptLimits(1u << 24, 64, 1); }) == PError::Unsupported);
        QCOMPARE(errorCode([] { checkAesKdfLimits(100'000'000); }), -1);
        QCOMPARE(errorCode([] { checkAesKdfLimits(5'000'000'000); }), int(PError::Demanding));
        {
            const DemandingScope ok(true);
            QCOMPARE(errorCode([] { checkArgon2Limits(500, 1 << 20, 1); }), errorCode([] { checkArgon2Limits(1, 1 << 20, 1); }));
            QCOMPARE(errorCode([] { checkArgon2Limits(1u << 24, 1 << 20, 1); }), int(PError::Unsupported)); // nem confirmando
        }
        QCOMPARE(errorCode([] { checkArgon2Limits(500, 1 << 20, 1); }), int(PError::Demanding)); // o escopo terminou
    }
    void demandingVaultAsks()
    {
        auto a = app();
        Session *s = a->passwords();
        auto kdf = fastKdf();
        kdf.iterations = 100'000; // com 1 MiB cada: minutos de cálculo
        const auto doc = Vault::createDocument(u"x"_s, kdf);
        VaultFile::writeAtomically(s->path(), Kdbx::write(*doc, Kdbx::transformKey(Kdbx::compositeKey(kPassword, {}, true), fastKdf())));
        QSignalSpy ask(s, &Session::demanding);
        s->unlock(kPassword);
        QTRY_COMPARE_WITH_TIMEOUT(ask.count(), 1, 5000); // pergunta antes de calcular
        QVERIFY(!s->unlocked() && s->error().isEmpty());
    }

    // ---------- PV-005 ----------
    void nothingAfterTheEnd()
    {
        QString path, backups;
        make(&path, &backups);
        const QByteArray good = bytes(path);
        for (const QByteArray &extra : {QByteArray(1, 0), QByteArray("lixo"), QByteArray(36, 0), good}) {
            VaultFile::writeAtomically(path, good + extra);
            QCOMPARE(errorCode([&] { VaultFile::open(path, backups, kPassword, {}); }), int(PError::Corrupted));
        }
        const QByteArray z = Gzip::compress("texto");
        QCOMPARE(Gzip::decompress(z, 100), QByteArray("texto"));
        QCOMPARE(errorCode([&] { Gzip::decompress(z + "x", 100); }), int(PError::Corrupted));
    }

    // ---------- PV-006 ----------
    void secretsLeaveMemory()
    {
#ifdef __SANITIZE_ADDRESS__
        QSKIP("o AddressSanitizer guarda de propósito a memória liberada");
#endif
        const auto count = [](const QList<QByteArray> &needles) { int n = 0; for (const auto &m : needles) n += inMemory(m); return n; };
        const QList<QByteArray> master = {mask("MestraNaMemoria#42", false), mask("MestraNaMemoria#42", true)};
        const QList<QByteArray> secret = {mask("SegredoNaMemoria#77", false), mask("SegredoNaMemoria#77", true)};
        const auto text = [](const QByteArray &m) { QString s; for (qsizetype i = 0; i < m.size(); i += 2) s += QChar(uchar(m.at(i) ^ 0x5A)); return s; };
        QString path, backups;
        {
            QString password = text(master.at(1));
            const Passphrase p(password);
            wipe(password);
            const QString base = fresh();
            path = base + u"/m.kdbx"_s;
            backups = base + u"/b"_s;
            const auto f = VaultFile::create(path, backups, u"m"_s, p, {}, fastKdf());
            f->apply([&](Vault &v) { Record r = login(u"t"_s, {}); r.password = text(secret.at(1)); r.notes = text(secret.at(1)); v.add(r); });
            f->apply([&](Vault &v) { v.addGroup(u"g"_s); });
            QVERIFY(count(secret) > 0); // a busca funciona: com o cofre aberto o segredo está lá
        }
        QCOMPARE(count(master), 0);
        QCOMPARE(count(secret), 0);
        {
            QString password = text(master.at(1));
            const Passphrase p(password);
            wipe(password);
            const auto f = VaultFile::open(path, backups, p, {});
            const QList<Record> records = f->vault().records();
            QCOMPARE(records.size(), 1);
        }
        QCOMPARE(count(master), 0);
        QCOMPARE(count(secret), 0);
    }

    // ---------- PV-007 ----------
    void processProtection()
    {
        // Num processo à parte: mudaria o resto deste teste
        const pid_t child = ::fork();
        if (child == 0) {
            const bool before = Hardening::active();
            bool applied = Hardening::apply();
#ifdef __SANITIZE_ADDRESS__
            applied = !applied && Hardening::active(); // o alocador dele não tem o ajuste, e isso é informado
#endif
            bool scrubbed = true;
#ifndef __SANITIZE_ADDRESS__
            // A memória liberada é sobrescrita (lida por /proc, sem tocar no ponteiro já liberado)
            char *block = static_cast<char *>(::malloc(4096));
            std::memset(block, 'S', 4096);
            const off_t where = off_t(reinterpret_cast<quintptr>(block)) + 2048;
            const int mem = ::open("/proc/self/mem", O_RDONLY);
            ::free(block);
            char seen = 0;
            scrubbed = ::pread(mem, &seen, 1, where) != 1 || seen != 'S';
#endif
            ::prctl(PR_SET_DUMPABLE, 1);
            ::_exit(!before && applied && scrubbed && !Hardening::active() ? 0 : 1);
        }
        int status = -1;
        ::waitpid(child, &status, 0);
        QCOMPARE(status, 0);
        auto a = app();
        const auto before = a->warnings().size();
        QSignalSpy changed(a.get(), &App::warningsChanged);
        a->setHardened(false);
        QCOMPARE(a->warnings().size(), before + 1);
        QCOMPARE(changed.count(), 1);
    }

    // ---------- PV-008 ----------
    void heavyWorkLeavesTheWindowFree()
    {
        auto a = app();
        openBoth(a.get());
        Importer *i = a->importer();
        i->loadFiles({QStringLiteral(TEST_DATA "/bitwarden.json")});
        QVERIFY(i->busy() && i->stage() == u"idle"_s);   // voltou antes de ler
        QTRY_COMPARE(i->stage(), u"ready"_s);
        i->commit(false);
        QVERIFY(i->busy() && a->passwords()->entries().isEmpty());
        QTRY_COMPARE(i->stage(), u"idle"_s);
        const auto size = a->passwords()->entries().size();
        QVERIFY(size > 0);
        QVERIFY(a->passwords()->save({{u"title"_s, u"X"_s}}));
        QVERIFY(a->passwords()->saving() && a->passwords()->entries().size() == size);
        // Em sequência, sem esperar: todas entram, na ordem
        for (int n = 0; n < 5; ++n) QVERIFY(a->passwords()->save({{u"title"_s, u"Y%1"_s.arg(n)}}));
        QTRY_COMPARE(a->passwords()->entries().size(), size + 6);
        QVERIFY(!a->passwords()->saving());
        // Bloquear no meio não perde o que já estava a caminho
        QVERIFY(a->passwords()->save({{u"title"_s, u"Z"_s}}));
        a->passwords()->lock();
        QTRY_VERIFY(!a->passwords()->unlocked());
        a->passwords()->unlock(kPassword);
        QTRY_COMPARE_WITH_TIMEOUT(a->passwords()->entries().size(), size + 7, 30000);
        // Nem fechar o programa
        QVERIFY(a->passwords()->save({{u"title"_s, u"W"_s}}));
        QVERIFY(a->finish());
        QVERIFY(!a->passwords()->unlocked());
        a->passwords()->unlock(kPassword);
        QTRY_COMPARE_WITH_TIMEOUT(a->passwords()->entries().size(), size + 8, 30000);
    }
    void conflictStillAsks()
    {
        auto a = app();
        openBoth(a.get());
        Session *s = a->passwords();
        QSignalSpy conflict(s, &Session::conflict), saved(s, &Session::saved);
        const auto outside = [&](const QString &t) { VaultFile::open(s->path(), fresh(), kPassword, {})->apply([&](Vault &v) { v.add(login(t)); }); };
        outside(u"fora"_s);
        s->save({{u"title"_s, u"A"_s}});
        s->save({{u"title"_s, u"B"_s}}); // espera a resposta
        QTRY_COMPARE(conflict.count(), 1);
        QTest::qWait(100);
        QCOMPARE(saved.count(), 0);
        s->resolveConflict(true);
        QTRY_COMPARE(saved.count(), 2);
        QCOMPARE(s->entries().size(), 2);
        outside(u"fora"_s);
        s->save({{u"title"_s, u"D"_s}});
        QTRY_COMPARE(conflict.count(), 2);
        QElapsedTimer closing;
        closing.start();
        QVERIFY(a->finish()); // fechar com a pergunta aberta não prende o programa
        QVERIFY(closing.elapsed() < 5000 && !s->unlocked());
        s->unlock(kPassword);
        QTRY_VERIFY_WITH_TIMEOUT(s->unlocked(), 30000);
        outside(u"fora"_s);
        s->save({{u"title"_s, u"C"_s}});
        QTRY_COMPARE(conflict.count(), 3);
        s->resolveConflict(false);
        QVERIFY(!s->unlocked() && !s->saving());
        s->unlock(kPassword);
        QTRY_VERIFY_WITH_TIMEOUT(s->unlocked(), 30000);
        QCOMPARE(s->entries().size(), 4); // A, B e os dois de fora
    }

    // ---------- PV-009 e PV-010 ----------
    void imageLimits()
    {
        const auto header = [](quint32 w, quint32 h) { // PNG minúsculo que se diz enorme
            QByteArray ihdr("IHDR");
            ihdr.append(QByteArray::fromHex(QByteArray::number(w, 16).rightJustified(8, '0')));
            ihdr.append(QByteArray::fromHex(QByteArray::number(h, 16).rightJustified(8, '0')));
            ihdr.append(QByteArray::fromHex("0100000000"));
            const quint32 crc = quint32(::crc32(0, reinterpret_cast<const Bytef *>(ihdr.constData()), uInt(ihdr.size())));
            return QByteArray::fromHex("89504e470d0a1a0a0000000d") + ihdr + QByteArray::fromHex(QByteArray::number(crc, 16).rightJustified(8, '0'));
        };
        for (const auto &[w, h] : {std::pair{60000u, 60000u}, {9000u, 100u}, {7000u, 7000u}}) {
            QCOMPARE(errorCode([&] { QrCode::loadImage(header(w, h)); }), int(PError::Invalid));
        }
        QCOMPARE(errorCode([] { QrCode::loadImage(QByteArray(QrCode::kMaxFile + 1, 'x')); }), int(PError::Invalid));
        QCOMPARE(errorCode([] { QrCode::loadImage(QByteArray("<svg xmlns='http://www.w3.org/2000/svg' width='10' height='10'/>")); }), int(PError::Invalid));
        QCOMPARE(errorCode([] { QrCode::checkSize({7680, 4320}); }), -1); // captura de tela 8K
        QImage big(9000, 10, QImage::Format_Mono);
        QCOMPARE(errorCode([&] { QrCode::read(big); }), int(PError::Invalid));

        // Pela área de transferência
        auto a = app();
        QSignalSpy failed(a.get(), &App::failed);
        auto *bomb = new QMimeData;
        bomb->setData(u"image/png"_s, header(60000, 60000));
        QGuiApplication::clipboard()->setMimeData(bomb);
        a->importer()->loadClipboard();
        QTRY_COMPARE(failed.count(), 1);
        QVERIFY(failed.first().at(1).toString().contains(u"grande demais"_s));
        QByteArray png;
        QBuffer buffer(&png);
        buffer.open(QIODevice::WriteOnly);
        QrCode::create(u"otpauth://totp/GitHub:ana?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"_s, 400).save(&buffer, "PNG");
        for (const bool raw : {true, false}) {
            if (raw) {
                auto *good = new QMimeData;
                good->setData(u"image/png"_s, png);
                QGuiApplication::clipboard()->setMimeData(good);
            } else {
                QGuiApplication::clipboard()->setImage(QImage::fromData(png));
            }
            a->importer()->loadClipboard();
            QTRY_COMPARE(a->importer()->stage(), u"ready"_s);
            QCOMPARE(a->importer()->codes(), 1);
            a->importer()->reset();
        }
        QGuiApplication::clipboard()->clear();
        a->importer()->loadFiles(QStringList(21, QStringLiteral(TEST_DATA "/chrome.csv")));
        QTRY_COMPARE(failed.count(), 2);
    }

    // ---------- PV-011 ----------
    void importIsAllOrNothing()
    {
        auto a = app();
        openBoth(a.get());
        const auto load = [&] {
            a->importer()->loadFiles({QStringLiteral(TEST_DATA "/bitwarden.json")});
            QTRY_COMPARE(a->importer()->stage(), u"ready"_s);
        };
        load();
        const QByteArray authBefore = bytes(a->auth()->path());
        // O segundo cofre (senhas) falha: foi alterado por fora
        VaultFile::open(a->passwords()->path(), fresh(), kPassword, {})->apply([](Vault &v) { v.add(login(u"fora"_s)); });
        QSignalSpy failed(a.get(), &App::failed), finished(a->importer(), &Importer::finished);
        a->importer()->commit(true);
        QTRY_COMPARE(failed.count(), 1);
        QCOMPARE(bytes(a->auth()->path()), authBefore); // o primeiro voltou ao que era
        QVERIFY(a->auth()->entries().isEmpty() && a->passwords()->entries().isEmpty());
        QVERIFY(!a->importer()->busy() && a->importer()->stage() == u"ready"_s && finished.isEmpty());
        // Reabre e repete: entra tudo, uma vez só
        a->passwords()->lock();
        a->passwords()->unlock(kPassword);
        QTRY_VERIFY_WITH_TIMEOUT(a->passwords()->unlocked(), 30000);
        for (int again = 0; again < 2; ++again) {
            load();
            a->importer()->commit(true);
            QTRY_COMPARE(finished.count(), again + 1);
            QCOMPARE(a->auth()->entries().size(), 2);
            QCOMPARE(a->passwords()->entries().size(), 6);
        }
    }
    void moveCodeIsAllOrNothing()
    {
        auto a = app();
        openBoth(a.get());
        Record r = login(u"GitHub"_s);
        r.otp = OtpAuth::parse(u"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"_s);
        a->passwords()->change([r](Vault &v) { v.add(r); });
        QTRY_COMPARE(a->passwords()->entries().size(), 1);
        const QString uid = a->passwords()->entries().first().uid;
        VaultFile::open(a->passwords()->path(), fresh(), kPassword, {})->apply([](Vault &v) { v.addGroup(u"fora"_s); });
        QSignalSpy failed(a.get(), &App::failed);
        a->moveOtpToAuth(uid);
        QTRY_COMPARE(failed.count(), 1);
        QVERIFY(a->auth()->entries().isEmpty() && a->passwords()->vault()->otp(uid));
        a->passwords()->lock();
        a->passwords()->unlock(kPassword);
        QTRY_VERIFY_WITH_TIMEOUT(a->passwords()->unlocked(), 30000);
        a->moveOtpToAuth(uid);
        QTRY_COMPARE(a->auth()->entries().size(), 1);
        QTRY_VERIFY(!a->passwords()->vault()->otp(uid));
    }
    void duplicatesAreComparedInFull()
    {
        Vault v(Vault::createDocument(u"x"_s, fastKdf()));
        Record r = login(u"HOTP"_s);
        r.otp = OtpAccount();
        r.otp->type = OtpAccount::Hotp;
        r.otp->secret = "12345678901234567890";
        r.fields = {{u"Título"_s, u"1"_s}, {u"Título"_s, u"2"_s}, {QString(), u"3"_s}};
        int repeated = 0;
        QCOMPARE(v.import({r}), 1);
        r.otp->counter = 9; // o contador andou no outro aplicativo: ainda é a mesma conta
        QCOMPARE(v.import({r}, &repeated), 0);
        QCOMPARE(repeated, 1);
        r.otp->digits = 8;  // outra configuração: não é repetida
        QCOMPARE(v.import({r}), 1);
        r.fields[0].name = u"Outro"_s;
        QCOMPARE(v.import({r}), 1);
    }

    // ---------- PV-012 ----------
    void importLimits()
    {
        const auto read = [](const QByteArray &d) { return errorCode([&] { Transfer::read(Transfer::detect(d)); }); };
        QByteArray many = "{\"encrypted\":false,\"items\":[";
        for (int i = 0; i <= Transfer::kMaxRecords; ++i) many += "{\"type\":1,\"name\":\"a\"},";
        many.chop(1);
        QCOMPARE(read(many + "]}"), int(PError::Invalid));
        QByteArray fields = "{\"encrypted\":false,\"items\":[{\"type\":1,\"name\":\"a\",\"fields\":[";
        for (int i = 0; i <= Transfer::kMaxFields; ++i) fields += "{\"name\":\"a\",\"value\":\"b\",\"type\":0},";
        fields.chop(1);
        QCOMPARE(read(fields + "]}]}"), int(PError::Invalid));
        const auto nested = [](int n) { return "{\"encrypted\":false,\"x\":" + QByteArray(n, '[') + QByteArray(n, ']') + ",\"items\":[{\"type\":1,\"name\":\"a\"}]}"; };
        QCOMPARE(read(nested(20)), -1);
        QVERIFY(read(nested(Transfer::kMaxJsonDepth + 1)) >= 0);
        QVERIFY(read(nested(100000)) >= 0);
        QCOMPARE(read("{\"encrypted\":false,\"items\":[{\"type\":1,\"name\":\"" + QByteArray(Transfer::kMaxText + 1, 'a') + "\"}]}"), int(PError::Invalid));
        QCOMPARE(read("name,url,username,password" + QByteArray(",x").repeated(80) + "\n"), int(PError::Invalid));
        QByteArray rows = "name,url,username,password\n" + QByteArray("a,b,c,d\n").repeated(Csv::kMaxRows + 1);
        QCOMPARE(read(rows), int(PError::Invalid));
    }

    // ---------- PV-013 ----------
    void inconsistentCsv_data()
    {
        QTest::addColumn<QByteArray>("csv");
        QTest::addColumn<QString>("line");
        const QByteArray h = "name,url,username,password\n";
        QTest::newRow("coluna a menos") << h + "a,b,c,d\nx,y,z\n" << u"linha 3"_s;
        QTest::newRow("coluna a mais") << h + "a,b,c,segredo,d\n" << u"linha 2"_s;
        QTest::newRow("texto depois das aspas") << h + "\"a\"b,b,c,d\n" << u"linha 2"_s;
        QTest::newRow("aspas soltas") << h + "a,b,c,se\"gredo\n" << u"linha 2"_s;
        QTest::newRow("aspas sem fim") << h + "a,b,c,\"segredo\n" << u"linha 2"_s;
        QTest::newRow("cabecalho repetido") << QByteArray("name,url,username,password,password\na,b,c,d,e\n") << u"linha 1"_s;
    }
    void inconsistentCsv()
    {
        QFETCH(QByteArray, csv);
        QFETCH(QString, line);
        try {
            Transfer::read(Transfer::detect(csv));
            QFAIL("aceitou");
        } catch (const PError &e) {
            QCOMPARE(int(e.code()), int(PError::Invalid));
            QVERIFY2(e.message().contains(line), qPrintable(e.message()));
            QVERIFY(!e.message().contains(u"segredo"_s)); // o conteúdo não vai para a mensagem
        }
    }
    void legitimateCsv()
    {
        const auto t = Csv::read("\xEF\xBB\xBF" "a,b\r\n\r\n\"x\r\ny\",\"diz \"\"oi\"\"\"\r\n,\r\n1,\n");
        QCOMPARE(t.rows.size(), 3);
        QCOMPARE(t.rows.at(0), QStringList({u"x\r\ny"_s, u"diz \"oi\""_s}));
        QCOMPARE(t.rows.at(2), QStringList({u"1"_s, QString()}));
    }

    // ---------- PV-014 ----------
    void formulasAreReportedNotChanged()
    {
        Record r = login(u"=1+1"_s, u"=HYPERLINK(\"http://x\")"_s);
        r.username = u"+55 11"_s;
        r.url = u"https://a.com"_s;
        for (const QString &id : {u"chrome"_s, u"firefox"_s, u"protonpass"_s}) {
            QStringList warnings;
            const QByteArray csv = Transfer::write(id, {r}, {}, &warnings);
            QVERIFY2(warnings.join(u' ').contains(u"planilha"_s), qPrintable(id + warnings.join(u' ')));
            const auto back = Transfer::read(Transfer::detect(csv)).records;
            QCOMPARE(back.first().password, r.password); // exato
            QCOMPARE(back.first().username, r.username);
            warnings.clear();
            Transfer::write(id, {login(u"Banco"_s, u"abc"_s)}, {}, &warnings);
            QVERIFY(!warnings.join(u' ').contains(u"planilha"_s));
        }
    }

    // ---------- PV-015 ----------
    void entropyIsExact()
    {
        PasswordRules r;
        r.upper = r.symbols = false; // letras minúsculas e números, 4 caracteres: dá para contar
        r.length = 4;
        const double all = std::pow(36, 4) - std::pow(26, 4) - std::pow(10, 4);
        QVERIFY(std::abs(r.entropyBits() - std::log2(all)) < 1e-6);
        r.lower = false;
        QVERIFY(std::abs(r.entropyBits() - 4 * std::log2(10)) < 1e-9);
        PasswordRules full;
        QVERIFY(full.entropyBits() < full.length * std::log2(full.alphabetSize()));
        full.length = 128;
        QVERIFY(std::abs(full.entropyBits() - 128 * std::log2(full.alphabetSize())) < 0.01);
    }

    // ---------- PV-016 ----------
    void weakMasterPasswords()
    {
        for (const char *weak : {"Password123!", "Brasil2026!", "senha123", "qwertyuiop123", "Flamengo1981", "aaaaaaaaaaaaaaaa", "abcabcabcabc", "12345678", "mudar123", "Mariana1990", ""})
            QVERIFY2(passwordScore(QString::fromLatin1(weak)) == 0, weak);
        for (const char *strong : {"9x!Lq2Rf@pW7zK", "cavalo grampo bateria correto janela"})
            QVERIFY2(passwordScore(QString::fromLatin1(strong)) >= 3, strong);
        for (int i = 0; i < 50; ++i) QVERIFY(passwordScore(PasswordRules().generate()) >= 3);
        auto a = app();
        QSignalSpy weak(a->passwords(), &Session::weakPassword);
        a->passwords()->create(u"Brasil2026!"_s);
        QCOMPARE(weak.count(), 1);
        QVERIFY(!a->passwords()->busy() && a->passwords()->state() == u"none"_s); // nada foi criado
        a->passwords()->create(u"Brasil2026!"_s, true);
        QTRY_VERIFY_WITH_TIMEOUT(a->passwords()->unlocked(), 30000);
        a->passwords()->changePassword(u"Brasil2026!"_s, u"senha123"_s);
        QCOMPARE(weak.count(), 2);
        QVERIFY(!a->passwords()->busy());
    }

    // ---------- backups depois da troca de senha ----------
    void oldBackupsKeepTheOldPassword()
    {
        auto a = app();
        openBoth(a.get());
        Session *s = a->passwords();
        s->save({{u"title"_s, u"A"_s}});
        QTRY_COMPARE(s->entries().size(), 1);
        const QString good = u"9x!Lq2Rf@pW7zK"_s;
        QSignalSpy saved(s, &Session::saved);
        s->changePassword(kPassword, good);
        QTRY_COMPARE_WITH_TIMEOUT(saved.count(), 1, 30000);
        const auto list = s->backups();
        QVERIFY(list.size() >= 2);
        const QString any = fresh();
        for (const QVariant &b : list) { // continuam abrindo com a antiga, e só com ela
            const QString file = b.toMap().value(u"path"_s).toString();
            QCOMPARE(errorCode([&] { VaultFile::open(file, any, kPassword, {}); }), -1);
            QCOMPARE(errorCode([&] { VaultFile::open(file, any, good, {}); }), int(PError::WrongKey));
        }
        s->changePassword(good, good + u"2"_s, true); // a pessoa pediu para apagar
        QTRY_COMPARE_WITH_TIMEOUT(saved.count(), 2, 30000);
        QVERIFY(s->backups().isEmpty());
        s->save({{u"title"_s, u"B"_s}});
        QTRY_COMPARE(s->entries().size(), 2);
    }

    // ---------- PV-017 a PV-020 ----------
    void hotpCounterNeverWraps()
    {
        Vault v(Vault::createDocument(u"x"_s, fastKdf()));
        Record r = login(u"h"_s);
        r.otp = OtpAccount();
        r.otp->type = OtpAccount::Hotp;
        r.otp->secret = "12345678901234567890";
        r.otp->counter = OtpAccount::kMaxCounter - 1;
        const QString uid = v.add(r);
        v.setHotpCounter(uid, OtpAccount::kMaxCounter);
        QCOMPARE(errorCode([&] { v.setHotpCounter(uid, v.otp(uid)->counter + 1); }), int(PError::Invalid));
        QCOMPARE(errorCode([&] { v.setHotpCounter(uid, ~quint64(0)); }), int(PError::Invalid));
        QCOMPARE(v.otp(uid)->counter, OtpAccount::kMaxCounter);
        QCOMPARE(errorCode([] { OtpAuth::parse(u"otpauth://hotp/x?secret=JBSWY3DP&counter=18446744073709551615"_s); }), int(PError::Invalid));
        // Na interface: falha com aviso, sem código e sem mexer no cofre
        auto a = app();
        openBoth(a.get());
        r.otp->counter = OtpAccount::kMaxCounter;
        a->auth()->change([r](Vault &x) { x.add(r); });
        QTRY_COMPARE(a->auth()->entries().size(), 1);
        OtpModel m;
        m.setSession(a->auth());
        QSignalSpy failed(a.get(), &App::failed);
        const QString id = a->auth()->entries().first().uid;
        m.nextCounter(id);
        QTRY_COMPARE(failed.count(), 1);
        QVERIFY(m.code(id).isEmpty());
        QCOMPARE(a->auth()->vault()->otp(id)->counter, OtpAccount::kMaxCounter);
    }
    void doubleClickUsesOneCode()
    {
        auto a = app();
        openBoth(a.get());
        a->auth()->saveOtp({{u"issuer"_s, u"B"_s}, {u"secret"_s, u"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"_s}, {u"type"_s, 1}});
        QTRY_COMPARE(a->auth()->entries().size(), 1);
        OtpModel m;
        m.setSession(a->auth());
        const QString id = a->auth()->entries().first().uid;
        m.nextCounter(id);
        m.nextCounter(id);
        QTRY_COMPARE(m.code(id), u"755224"_s);
        QTest::qWait(150);
        QCOMPARE(a->auth()->vault()->otp(id)->counter, quint64(1));
    }
    void base32()
    {
        for (const char *ok : {"MZXW6===", "MZXW6", "mzxw 6ytb", "MZXW-6YTB-OI======", "MY======", "MZXQ====", "MZXW6YQ="})
            QVERIFY2(Base32::decode(QString::fromLatin1(ok)), ok);
        for (const char *bad : {"M", "MZX", "MZXW6Y", "MZXW6=", "MZXW6====", "MZXW6YTB=", "MZ=XW6==", "=", "MZXW6YTB========", "MZXW1"})
            QVERIFY2(!Base32::decode(QString::fromLatin1(bad)), bad);
        bool spare = true;
        QVERIFY(Base32::decode(u"MY"_s, &spare) && !spare);
        QVERIFY(Base32::decode(u"MZ"_s, &spare) && spare);
        QCOMPARE(*Base32::decode(u"MZ"_s), *Base32::decode(u"MY"_s)); // os bits que sobram não mudam a chave
        for (int n = 1; n < 40; ++n) { // o que nós escrevemos sempre volta igual, sem bits sobrando
            const QByteArray raw = randomBytes(n);
            const auto back = Base32::decode(Base32::encode(raw), &spare);
            QVERIFY(back && *back == raw && !spare);
        }
        // Digitada, pede confirmação; confirmada, entra
        auto a = app();
        openBoth(a.get());
        QSignalSpy doubt(a->auth(), &Session::otpDoubt);
        QVariantMap form{{u"issuer"_s, u"X"_s}, {u"secret"_s, u"JBSWY3DPEHPK3PXPJ7"_s}};
        QVERIFY(!a->auth()->saveOtp(form));
        QCOMPARE(doubt.count(), 1);
        form.insert(u"confirmed"_s, true);
        QVERIFY(a->auth()->saveOtp(form));
        QTRY_COMPARE(a->auth()->entries().size(), 1);
    }
    void googleMigrationRejectsUnknown()
    {
        const auto field = [](int n, int v) { return QByteArray(1, char(n << 3)) + char(v); };
        const auto blob = [](int n, const QByteArray &v) { return QByteArray(1, char(n << 3 | 2)) + char(v.size()) + v; };
        const auto parse = [&](const QByteArray &extra, const QByteArray &tail = {}) {
            return GoogleMigration::parse(u"otpauth-migration://offline?data="_s + QString::fromLatin1((blob(1, blob(1, "0123456789") + blob(2, "x") + extra) + tail).toBase64().toPercentEncoding()));
        };
        QCOMPARE(parse(field(4, 1) + field(5, 2) + field(6, 2)).accounts.first().digits, 8);
        const auto standard = parse({}); // campos ausentes: o padrão do formato
        QVERIFY(standard.accounts.size() == 1 && standard.accounts.first().digits == 6 && standard.accounts.first().algorithm == OtpAccount::Sha1);
        for (const QByteArray &unknown : {field(4, 4), field(4, 9), field(5, 3), field(5, 9), field(6, 3), field(6, 9)}) {
            const auto p = parse(unknown);
            QCOMPARE(p.accounts.size(), 0);
            QCOMPARE(p.skipped, 1);
        }
        QVERIFY(errorCode([&] { parse(blob(5, "1")); }) >= 0);              // tipo errado num campo conhecido
        QVERIFY(errorCode([&] { parse({}, field(2, 9)); }) >= 0);           // versão desconhecida
        QVERIFY(errorCode([&] { parse({}, field(3, 2) + field(4, 2)); }) >= 0); // parte 3 de 2
        QCOMPARE(parse(blob(8, "id")).accounts.size(), 1);                  // campo novo sem efeito
    }
    void sixDigitsByDefault()
    {
        const QString four = u"otpauth://totp/Banco:ana?secret=JBSWY3DPEHPK3PXP&digits=4"_s;
        QCOMPARE(errorCode([&] { OtpAuth::parse(four); }), int(PError::Invalid));
        QCOMPARE(errorCode([&] { OtpAuth::parse(u"otpauth://totp/x?secret=JBSWY3DP&digits=3"_s, OtpAccount::Digits::Compatible); }), int(PError::Invalid));
        // Importada: mantida, com aviso
        const auto imported = Transfer::read(Transfer::fromQrTexts({four}));
        QCOMPARE(imported.records.first().otp->digits, 4);
        QVERIFY(imported.warnings.join(u' ').contains(u"menos de 6"_s));
        // Já no cofre: continua gerando e pode ser editada
        auto a = app();
        openBoth(a.get());
        a->auth()->change([imported](Vault &v) { v.import(imported.records); });
        QTRY_COMPARE(a->auth()->entries().size(), 1);
        const QString uid = a->auth()->entries().first().uid;
        QCOMPARE(a->auth()->vault()->otp(uid)->codeAt(59).size(), 4);
        QVERIFY(a->auth()->saveOtp({{u"uid"_s, uid}, {u"issuer"_s, u"Banco 2"_s}, {u"digits"_s, 4}}));
        // Nova, digitada: recusada; por endereço, só confirmando
        QSignalSpy failed(a.get(), &App::failed), doubt(a->auth(), &Session::otpDoubt);
        QVERIFY(!a->auth()->saveOtp({{u"issuer"_s, u"N"_s}, {u"secret"_s, u"JBSWY3DPEHPK3PXP"_s}, {u"digits"_s, 4}}));
        QCOMPARE(failed.count(), 1);
        QVERIFY(!a->auth()->saveOtp({{u"secret"_s, four}}));
        QCOMPARE(doubt.count(), 1);
        QVERIFY(a->auth()->saveOtp({{u"secret"_s, four}, {u"confirmed"_s, true}}));
        QTRY_COMPARE(a->auth()->entries().size(), 2);
    }

    // ---------- PV-021 e PV-022 ----------
    void sleepProtectionProblemsAreReported()
    {
        AutoLock none(QDBusConnection(u"nenhum"_s), QDBusConnection(u"nenhum"_s));
        QCOMPARE(none.problems().size(), 2); // sem barramento: suspensão e tela
        none.setOnSuspend(false);
        none.setOnScreenLock(false);
        QVERIFY(none.problems().isEmpty());  // desligadas pela pessoa não são problema

        if (QStandardPaths::findExecutable(u"dbus-daemon"_s).isEmpty()) QSKIP("dbus-daemon não instalado");
        Bus bus;
        QVERIFY(bus.start());
        Login login;
        QVERIFY(bus.server.registerService(u"org.freedesktop.login1"_s) && bus.server.registerService(u"org.freedesktop.ScreenSaver"_s));
        QVERIFY(bus.server.registerObject(u"/org/freedesktop/login1"_s, &login, QDBusConnection::ExportAllSlots | QDBusConnection::ExportAllSignals));
        AutoLock lock(bus.client, bus.client);
        QSignalSpy asked(&lock, &AutoLock::lockRequested), late(&lock, &AutoLock::suspendedUnlocked);
        login.refuse = true;
        lock.setActive(true);
        QTRY_COMPARE(lock.problems().size(), 1);
        QVERIFY(!lock.holdsInhibitor());
        lock.setActive(false);
        login.refuse = false;
        lock.setActive(true);
        QTRY_VERIFY(lock.holdsInhibitor());
        QVERIFY(lock.problems().isEmpty());

        // Há uma gravação em andamento: a suspensão espera por ela
        emit login.PrepareForSleep(true);
        QTRY_COMPARE(asked.count(), 1);
        QTest::qWait(500);
        QVERIFY(lock.holdsInhibitor() && !login.released());
        lock.setActive(false); // terminou de bloquear
        QTRY_VERIFY(login.released());
        emit login.PrepareForSleep(false);
        QTest::qWait(50);
        QCOMPARE(late.count(), 0);
        // Não terminou a tempo: solta e avisa ao acordar
        lock.setActive(true);
        QTRY_VERIFY(lock.holdsInhibitor());
        emit login.PrepareForSleep(true);
        QTRY_VERIFY_WITH_TIMEOUT(!lock.holdsInhibitor(), 6000);
        emit login.PrepareForSleep(false);
        QTRY_COMPARE(late.count(), 1);

        // Bloqueio de tela: só vale vindo do dono do nome
        const auto before = asked.count();
        auto impostor = QDBusMessage::createSignal(u"/ScreenSaver"_s, u"org.freedesktop.ScreenSaver"_s, u"ActiveChanged"_s);
        impostor << true;
        bus.client.send(impostor);
        QTest::qWait(200);
        QCOMPARE(asked.count(), before);
        bus.server.send(impostor);
        QTRY_COMPARE(asked.count(), before + 1);
        // O logind sumiu e voltou: o inibidor é refeito
        bus.server.unregisterService(u"org.freedesktop.login1"_s);
        QTRY_COMPARE(lock.problems().size(), 1);
        bus.server.registerService(u"org.freedesktop.login1"_s);
        QTRY_VERIFY(lock.holdsInhibitor() && lock.problems().isEmpty());
    }

    // ---------- PV-023 ----------
    void clipboardKeepsWhatThePersonCopied()
    {
        QClipboard *c = QGuiApplication::clipboard();
        for (int i = 0; i < 3; ++i) {
            Clipboard clip;
            clip.copySecret(u"segredo"_s, 60);
            if (i == 1) c->setText(u"segredo"_s);          // até o mesmo texto, se foi a pessoa que copiou
            if (i == 2) c->setText(u"texto da pessoa"_s);
            clip.clear();
            QCOMPARE(c->text(), i == 0 ? QString() : i == 1 ? u"segredo"_s : u"texto da pessoa"_s);
        }
        c->clear();
    }

    // ---------- PV-028 e PV-029 ----------
    void localSocket()
    {
        const QByteArray old = qgetenv("XDG_RUNTIME_DIR");
        const QString dir = fresh();
        ::chmod(QFile::encodeName(dir).constData(), 0700);
        qputenv("XDG_RUNTIME_DIR", dir.toUtf8());
        const QString path = SingleInstance::socketPath();
        {   // Sobra de uma falha: o arquivo existe e ninguém atende
            QLocalServer dead;
            QVERIFY(dead.listen(path));
            const QString aside = path + u".x"_s;
            QVERIFY(QFile::rename(path, aside));
            dead.close();
            QVERIFY(QFile::rename(aside, path));
        }
        auto first = std::make_unique<SingleInstance>();
        QVERIFY(first->listen());
        QCOMPARE(mode(path) & 077, 0);
        QSignalSpy asked(first.get(), &SingleInstance::requested);
        SingleInstance second;
        QVERIFY(!second.listen()); // não toma o lugar de quem está vivo
        const auto send = [&](const QByteArray &data) {
            auto *s = new QLocalSocket(this);
            s->connectToServer(path);
            s->write(data);
            s->flush();
            return s;
        };
        send("{\"open\":\"/tmp/a.kdbx\"}\n");
        QTRY_COMPARE(asked.count(), 1); // o primeiro continua atendendo
        QCOMPARE(asked.first().first().toString(), u"/tmp/a.kdbx"_s);

        QList<QLocalSocket *> silent;
        for (int i = 0; i < 60; ++i) {
            silent += send(i % 2 ? "" : "{\"open\":");
            QCoreApplication::processEvents();
        }
        QTest::qWait(300);
        const auto alive = [&] { int n = 0; for (auto *s : silent) n += s->state() == QLocalSocket::ConnectedState; return n; };
        QVERIFY2(alive() <= 8, qPrintable(QString::number(alive())));
        send("{\"open\":\"\"}\n"); // com a fila cheia, um pedido de verdade ainda passa
        QTRY_COMPARE(asked.count(), 2);
        QTRY_COMPARE_WITH_TIMEOUT(alive(), 0, 6000); // e as mudas acabam
        auto *large = send(QByteArray(200 * 1024, 'x'));
        QTRY_COMPARE_WITH_TIMEOUT(large->state(), QLocalSocket::UnconnectedState, 6000);
        send("isto não é um pedido\n");
        QTest::qWait(100);
        QCOMPARE(asked.count(), 2);

        first.reset();
        QVERIFY(second.listen()); // quem estava à espera pode assumir depois que o primeiro sai
        // Pasta aberta a outros: não serve
        ::chmod(QFile::encodeName(dir).constData(), 0755);
        QVERIFY(!SingleInstance::socketPath().startsWith(dir));
        qputenv("XDG_RUNTIME_DIR", old);
    }

    // ---------- PV-030 ----------
    void urlsWithCredentialsDoNotOpen()
    {
        auto a = app();
        Browser browser;
        for (const QString &s : {u"http"_s, u"https"_s}) QDesktopServices::setUrlHandler(s, &browser, "open");
        QSignalSpy asked(a.get(), &App::urlHasCredentials);
        const QStringList bad = {u"https://ana:segredo@site.com/a?x=1#y"_s, u"ana:segredo@site.com/a"_s, u"https://ana@site.com/a"_s, u"https://site.com/a?token=segredo"_s,
                                 u"https://site.com/a?A=1&Access-Token=segredo"_s, u"https://site.com/a#access_token=segredo"_s, u"https://site.com/a#/b?senha=segredo"_s};
        for (qsizetype i = 0; i < bad.size(); ++i) {
            QVERIFY(!a->openUrl(bad.at(i)));
            QCOMPARE(asked.count(), i + 1);
            const QString clean = asked.last().at(1).toString();
            QCOMPARE(clean, u"https://site.com/a"_s);
        }
        QVERIFY(browser.urls.isEmpty());
        QVERIFY(a->openUrl(asked.last().at(1).toString()));
        for (const QString &good : {u"site.com"_s, u"https://site.com/entrar?next=/token&token="_s, u"https://site.com/reset-password?lang=pt"_s})
            QVERIFY2(a->openUrl(good), qPrintable(good));
        QCOMPARE(browser.urls.size(), 4);
        for (const QString &s : {u"http"_s, u"https"_s}) QDesktopServices::unsetUrlHandler(s);
        a->copyText(bad.first(), u"Endereço copiado"_s); // copiado, conta como segredo
        QCOMPARE(QGuiApplication::clipboard()->mimeData()->data(u"x-kde-passwordManagerHint"_s), QByteArray("secret"));
    }
};
QTEST_MAIN(TestSecurity)
#include "tst_security.moc"
