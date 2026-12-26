// SPDX-License-Identifier: MIT
#include "common.h"
#include "core/transfer/transfer.h"
#include "core/safefile.h"
#include <algorithm>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// Só este executável intercepta as chamadas do núcleo estático.
namespace {
enum Fault { None, FileSync, DirSync, Lock, Mode, Exchange, Rollback, Preserve, Stop, NoMemory, AfterFirst };
Fault fault = None;
const void *watched = nullptr;
size_t length = 0;
bool erased = false, observeInvalidKey = false, rejectExport = false;
int exchanges = 0, stopAt = 0;
int fail() { errno = EIO; return -1; }
QByteArray bytes(const QString &path) { return SafeFile::readAll(path, 1 << 20); }
}

extern "C" {
int __real_EVP_EncryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
int __wrap_EVP_EncryptUpdate(EVP_CIPHER_CTX *ctx, unsigned char *out, int *n, const unsigned char *input, int size)
{
    if (rejectExport && input && QByteArrayView(reinterpret_cast<const char *>(input), size).contains("wipe-export-013")) {
        watched = input;
        length = size;
        return 0;
    }
    return __real_EVP_EncryptUpdate(ctx, out, n, input, size);
}
void __real_sodium_memzero(void *, size_t);
void __wrap_sodium_memzero(void *ptr, size_t size)
{
    if (observeInvalidKey && size == 32 && static_cast<unsigned char *>(ptr)[0] == 0xaa) {
        watched = ptr;
        length = size;
    }
    __real_sodium_memzero(ptr, size);
    if (watched == ptr && length == size) {
        const auto *data = static_cast<const unsigned char *>(ptr);
        erased = std::all_of(data, data + size, [](unsigned char c) { return c == 0; });
        watched = nullptr;
    }
}
int __real_fsync(int);
int __real_fchmod(int, mode_t);
int __real_flock(int, int);
int __real_renameat2(int, const char *, int, const char *, unsigned);
int __wrap_fsync(int fd)
{
    if (fault == NoMemory || (fault == AfterFirst && exchanges == 1))
        throw std::bad_alloc();
    struct stat st{};
    if (::fstat(fd, &st) == 0 && fault == (S_ISDIR(st.st_mode) ? DirSync : FileSync))
        return fail();
    return __real_fsync(fd);
}
int __wrap_fchmod(int fd, mode_t mode) { return fault == Mode ? fail() : __real_fchmod(fd, mode); }
int __wrap_flock(int fd, int op) { return fault == Lock ? fail() : __real_flock(fd, op); }
int __wrap_renameat2(int d, const char *a, int e, const char *b, unsigned flags)
{
    if (flags == RENAME_EXCHANGE) {
        ++exchanges;
        if (fault == Exchange || (fault == Rollback && exchanges == 2))
            return fail();
        if (fault == Stop && exchanges == stopAt)
            ::_exit(77);
    } else if (fault == Preserve && QByteArray(b).endsWith(".conflito")) {
        return fail();
    }
    return __real_renameat2(d, a, e, b, flags);
}
}

class Integrity : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { initCrypto(); }
    void cleanup() { fault = None; }
    void profile()
    {
        QSet<QString> roots;
        for (const auto *name : {"HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR"}) {
            const auto dir = qEnvironmentVariable(name);
            QVERIFY(dir.startsWith(u"/tmp/pvault-test-"_s));
            QVERIFY(QFileInfo(dir).isDir() && SafeFile::isPrivate(dir));
            roots.insert(dir);
        }
        QCOMPARE(roots.size(), 4);
        QCOMPARE(QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation), qEnvironmentVariable("XDG_DATA_HOME"));
    }
    void eraseOnException()
    {
        erased = false;
        try {
            Transfer::Source input;
            input.data = QByteArray(96, 's');
            watched = input.data.constData();
            length = input.data.size();
            throw std::bad_alloc();
        } catch (const std::bad_alloc &) {}
        QVERIFY(erased);
        erased = false;
        const QByteArray xml = "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"00000000\">"
            + QByteArray(64, 'a') + "</Data></Key></KeyFile>";
        observeInvalidKey = true;
        QCOMPARE(errorCode([&] { Kdbx::keyFileHash(xml); }), int(PError::Invalid));
        observeInvalidKey = false;
        QVERIFY(erased);
    }
    void exportFailure()
    {
        Record r;
        r.password = u"wipe-export-013"_s;
        QStringList warnings;
        erased = false;
        rejectExport = true;
        const auto code = errorCode([&] { Transfer::write(u"bitwarden-enc"_s, {r}, kPassword, &warnings); });
        rejectExport = false;
        QVERIFY(code >= 0);
        QVERIFY(erased);
    }
    void allocation()
    {
        QTemporaryDir dir;
        const auto a = dir.filePath(u"a"_s), b = dir.filePath(u"b"_s), backup = dir.filePath(u"bak"_s);
        const auto log = qEnvironmentVariable("XDG_DATA_HOME") + u"/pvault-transactions/pair.v1"_s;
        auto left = VaultFile::create(a, backup, u"A"_s, kPassword, {}, fastKdf());
        auto right = VaultFile::create(b, backup, u"B"_s, kPassword, {}, fastKdf());
        const auto before = bytes(a), other = bytes(b);
        auto x = left->build([](Vault &) {}), y = right->build([](Vault &) {});
        bool kept = false;
        auto write = [&] { VaultFile::writeBoth(*left, x, *right, y, &kept); };
        fault = NoMemory;
        QCOMPARE(errorCode(write), int(PError::Generic));
        QVERIFY(!QFileInfo::exists(log));
        QCOMPARE(bytes(a), before);
        QCOMPARE(bytes(b), other);
        fault = AfterFirst;
        exchanges = 0;
        QCOMPARE(errorCode(write), int(PError::Uncertain));
        const auto saved = bytes(log);
        QCOMPARE(bytes(a), x.data);
        QCOMPARE(bytes(b), other);
        fault = NoMemory;
        QCOMPARE(errorCode([&] { VaultFile::open(b, backup, kPassword, {}); }), int(PError::Uncertain));
        QCOMPARE(bytes(log), saved);
        fault = None;
        VaultFile::open(b, backup, kPassword, {});
        QCOMPARE(bytes(a), x.data);
        QCOMPARE(bytes(b), y.data);
        QVERIFY(!QFileInfo::exists(log));
    }
    void secrets()
    {
        QByteArray value(64, 'a'), alias = value;
        wipe(value);
        QVERIFY(value.isEmpty());
        QCOMPARE(alias, QByteArray(64, 'a'));
        watched = alias.constData();
        length = alias.size();
        auto key = SecureKey::take(alias);
        QVERIFY(erased);
        QVERIFY(alias.isEmpty());
        QCOMPARE(key.view(), QByteArray(64, 'a'));
        SecureKey moved(std::move(key));
        QVERIFY(key.isEmpty());
        moved.clear();
        QVERIFY(moved.isEmpty());
        QString text(12, u'x'), copy = text;
        wipe(text);
        QCOMPARE(copy.size(), 12);
        erased = false;
        watched = copy.constData();
        length = copy.size() * sizeof(QChar);
        wipe(copy);
        QVERIFY(erased);
        QVERIFY(copy.isEmpty());
    }
    void io()
    {
        QTemporaryDir dir;
        auto p = dir.filePath(u"file"_s);
        SafeFile::write(p, "old");
        const auto expected = SafeFile::Expected::content(SafeFile::hash("old"));
        for (auto f : {FileSync, Lock, Mode, Exchange, DirSync}) {
            fault = f;
            if (fault == Lock)
                QCOMPARE(errorCode([&] { SafeFile::DirectoryLock lock(p); }), int(PError::Io));
            QCOMPARE(errorCode([&] { SafeFile::write(p, "new", expected); }),
                     int(f == DirSync ? PError::Uncertain : PError::Io));
            QCOMPARE(bytes(p), QByteArray(f == DirSync ? "new" : "old"));
        }
        QVERIFY(SafeFile::isPrivate(p));
    }
    void conflicts()
    {
        for (auto f : {Rollback, Preserve, None}) {
            QTemporaryDir dir;
            const auto p = dir.filePath(u"file"_s);
            SafeFile::write(p, "external");
            fault = f;
            exchanges = 0;
            QCOMPARE(errorCode([&] { SafeFile::write(p, "local", SafeFile::Expected::content(SafeFile::hash("old"))); }),
                     int(f == None ? PError::Conflict : PError::Uncertain));
            fault = None;
            SafeFile::write(p, bytes(p));
            QSet<QByteArray> contents;
            for (const auto &file : QDir(dir.path()).entryList(QDir::Files | QDir::Hidden))
                contents.insert(bytes(dir.filePath(file)));
            QVERIFY(contents.contains("local") && contents.contains("external"));
        }
    }
    void oppositeOrder()
    {
        QTemporaryDir dir;

        const auto a = dir.filePath(u"a"_s), b = dir.filePath(u"b"_s), backup = dir.filePath(u"bak"_s);
        auto left = VaultFile::create(a, backup, u"A"_s, kPassword, {}, fastKdf());
        auto right = VaultFile::create(b, backup, u"B"_s, kPassword, {}, fastKdf());
        auto change = [](Vault &v) { Record r; r.title = u"new"_s; v.add(r); };
        auto x = left->build(change), y = right->build(change);
        auto u = left->build(change), v = right->build(change);
        const pid_t pid = ::fork();
        QVERIFY(pid >= 0);
        bool kept = false;
        if (!pid) {
            const auto code = errorCode([&] { VaultFile::writeBoth(*right, v, *left, u, &kept); });
            ::_exit(code == -1 ? 0 : code == PError::Conflict ? 1 : 2);
        }
        const auto code = errorCode([&] { VaultFile::writeBoth(*left, x, *right, y, &kept); });
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, 0), pid);
        QVERIFY(WIFEXITED(status));
        QVERIFY((code == -1 && WEXITSTATUS(status) == 1) || (code == PError::Conflict && WEXITSTATUS(status) == 0));
        QCOMPARE(bytes(a), code == -1 ? x.data : u.data);
        QCOMPARE(bytes(b), code == -1 ? y.data : v.data);
    }
    void recovery_data()
    {
        QTest::addColumn<int>("stage");
        QTest::newRow("before-first") << 1;
        QTest::newRow("between") << 2;
        QTest::newRow("foreign") << 3;
        QTest::newRow("damaged") << 4;
    }
    void recovery()
    {
        QFETCH(int, stage);
        QTemporaryDir dir;

        const auto a = dir.filePath(u"a"_s), b = dir.filePath(u"other/b"_s);
        const auto backup = dir.filePath(u"bak"_s), log = qEnvironmentVariable("XDG_DATA_HOME") + u"/pvault-transactions/pair.v1"_s;
        auto left = VaultFile::create(a, backup, u"A"_s, kPassword, {}, fastKdf());
        auto right = VaultFile::create(b, backup, u"B"_s, kPassword, {}, fastKdf());
        const auto change = [](Vault &v) { Record r; r.title = u"secret-sentinel-123"_s; v.add(r); };
        auto x = left->build(change), y = right->build(change);
        const auto oldA = bytes(a), oldB = bytes(b);
        const pid_t pid = ::fork();
        QVERIFY(pid >= 0);
        if (!pid) {
            fault = Stop;
            exchanges = 0;
            stopAt = qMin(stage, 2);
            bool kept = false;
            VaultFile::writeBoth(*left, x, *right, y, &kept);
            ::_exit(1);
        }
        int status = 0;
        QCOMPARE(::waitpid(pid, &status, 0), pid);
        QVERIFY(WIFEXITED(status) && WEXITSTATUS(status) == 77);
        QCOMPARE(bytes(a), stage == 1 ? oldA : x.data);
        QCOMPARE(bytes(b), oldB);
        const auto journal = bytes(log);
        QVERIFY(!journal.contains("secret-sentinel-123") && !journal.contains(kPassword.toUtf8()));
        if (stage >= 3) {
            if (stage == 3)
                SafeFile::write(b, "external");
            else
                SafeFile::write(log, journal.chopped(1));
            QCOMPARE(errorCode([&] { VaultFile::open(a, backup, kPassword, {}); }), int(PError::Uncertain));
            QVERIFY(QFileInfo::exists(log));
            QCOMPARE(bytes(b), stage == 3 ? QByteArray("external") : oldB);
            SafeFile::write(b, oldB);
            SafeFile::write(log, journal);
        }
        // Reinicia sem herdar objetos, descritores de trava ou estado do escritor.
        QCOMPARE(QProcess::execute(QCoreApplication::applicationFilePath(), {u"--recover"_s, b, backup, qEnvironmentVariable("XDG_DATA_HOME")}), 0);
        QCOMPARE(bytes(a), x.data);
        QCOMPARE(bytes(b), y.data);
        QVERIFY(!QFileInfo::exists(log));
        SafeFile::write(log, journal); // queda antes da persistência da remoção
        VaultFile::open(a, backup, kPassword, {});
        QVERIFY(!QFileInfo::exists(log));
        QCOMPARE(bytes(a), x.data);
        QCOMPARE(bytes(b), y.data);
    }
};
int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() == 5 && args.at(1) == u"--recover"_s) {
        const auto data = QFileInfo(args.at(4)).canonicalFilePath();
        if (!data.startsWith(u"/tmp/pvault-test-"_s) || !data.endsWith(u"/XDG_DATA_HOME"_s)
            || !SafeFile::isPrivate(data) || !qputenv("XDG_DATA_HOME", data.toUtf8()))
            return 2;
        initCrypto();
        return errorCode([&] { VaultFile::open(args.at(2), args.at(3), kPassword, {}); }) == -1 ? 0 : 1;
    }
    Integrity suite;
    return QTest::qExec(&suite, argc, argv);
}
#include "tst_integrity.moc"
