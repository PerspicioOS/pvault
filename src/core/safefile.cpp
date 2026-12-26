// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "safefile.h"
#include "crypto/crypto.h"
#include "error.h"

#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <cerrno>
#include <cstdio>
#include <QScopeGuard>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

using namespace Qt::StringLiterals;

namespace {

struct Fd {
    int fd = -1;
    explicit Fd(int f = -1) : fd(f) {}
    ~Fd() { if (fd >= 0) ::close(fd); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    void reset(int f) { if (fd >= 0) ::close(fd); fd = f; }
};

QByteArray enc(const QString &s) { return QFile::encodeName(s); }

[[noreturn]] void cannotWrite(const QString &dir)
{
    throw PError(PError::Io, u"Não foi possível gravar em %1. Confira se a pasta permite gravação."_s.arg(dir));
}
[[noreturn]] void writeFailed()
{
    throw PError(PError::Io, u"Não foi possível gravar o arquivo. Pode ser falta de espaço em disco; nada foi alterado."_s);
}
[[noreturn]] void changed()
{
    throw PError(PError::Conflict, u"O arquivo do cofre foi alterado por outro programa."_s);
}

int openRegular(const char *path, int dir, int extra, struct stat *st)
{
    // O_NONBLOCK: um FIFO no lugar do arquivo não pode travar o programa
    const int fd = ::openat(dir, path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY | extra);
    if (fd >= 0 && (::fstat(fd, st) != 0 || !S_ISREG(st->st_mode))) {
        ::close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

QByteArray readFd(int fd, qint64 size, qint64 limit)
{
    QByteArray out;
    auto partial = qScopeGuard([&] { wipe(out); });
    out.reserve(qMin(size, limit) + 1);
    QByteArray chunk(256 * 1024, Qt::Uninitialized);
    const auto clean = qScopeGuard([&] { wipe(chunk); });
    for (;;) {
        const ssize_t n = ::read(fd, chunk.data(), std::size_t(qMin<qint64>(chunk.size(), limit + 1 - out.size())));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            throw PError(PError::Io, u"Não foi possível ler o arquivo."_s);
        if (n == 0 || out.size() > limit)
            break;
        out.append(chunk.constData(), n);
    }
    partial.dismiss();
    return out;
}

QByteArray hashAt(int dir, const QByteArray &name)
{
    struct stat st{};
    Fd f(openRegular(name.constData(), dir, O_NOFOLLOW, &st));
    if (f.fd < 0)
        return {};
    return SafeFile::hash(readFd(f.fd, st.st_size, 1ll << 30));
}

[[noreturn]] void uncertain()
{
    throw PError(PError::Uncertain, u"Persistência incerta após a troca. Preserve os arquivos .pvault-* e confira o destino antes de repetir."_s);
}

void syncFd(int fd)
{
    if (::fsync(fd) != 0)
        uncertain();
}

}

namespace SafeFile {

QByteArray hash(const QByteArray &data) { return Crypto::digest(Crypto::Hash::Sha256, data); }

static QByteArray readUpTo(const QString &path, qint64 limit, bool whole)
{
    struct stat st{};
    Fd f(openRegular(enc(path).constData(), AT_FDCWD, 0, &st));
    if (f.fd < 0) {
        if (errno == ENOENT)
            throw PError(PError::Io, u"O arquivo não foi encontrado."_s);
        if (errno == EINVAL)
            throw PError(PError::Invalid, u"Isto não é um arquivo comum."_s);
        throw PError(PError::Io, u"Sem permissão para ler o arquivo."_s);
    }
    QByteArray data = readFd(f.fd, st.st_size, limit);
    if (data.size() > limit) {
        if (whole) {
            wipe(data);
            throw PError(PError::Invalid, u"O arquivo é grande demais."_s);
        }
        data.truncate(limit);
    }
    return data;
}

QByteArray readAll(const QString &path, qint64 limit) { return readUpTo(path, limit, true); }
QByteArray readStart(const QString &path, qint64 size) { return readUpTo(path, size, false); }

void write(const QString &path, const QByteArray &data, const Expected &expected, Links links)
{
    bool published = false;
    try {
        const QFileInfo info(path);
        QString target = info.absoluteFilePath();
        if (links == Links::Follow && info.isSymLink()) {
            target = info.canonicalFilePath();
            if (target.isEmpty())
                throw PError(PError::Io, u"O atalho do cofre aponta para um arquivo que não existe."_s);
        }
        const QString folder = QFileInfo(target).absolutePath();
        const QByteArray name = enc(QFileInfo(target).fileName());
        Fd dir(::open(enc(folder).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dir.fd < 0 || name.isEmpty())
            cannotWrite(folder);

        struct stat st{};
        const bool exists = ::fstatat(dir.fd, name.constData(), &st, AT_SYMLINK_NOFOLLOW) == 0;
        if (!exists && errno != ENOENT)
            cannotWrite(folder);
        if (exists && !S_ISREG(st.st_mode) && !(links == Links::Replace && S_ISLNK(st.st_mode)))
            throw PError(PError::Io, u"Já existe algo com esse nome que não é um arquivo comum."_s);
        if (expected.kind == Expected::Nothing && exists)
            changed();
        if (expected.kind == Expected::Content && !exists)
            changed();

        if (expected.kind == Expected::Content && expected.sha256.size() != 32)
            changed();
        const QByteArray prefix = ".pvault-" + hash(name).first(4).toHex() + '-';
        // Um temporário abandonado pode ser a única cópia de uma versão externa.
        const QByteArray temporary = prefix + randomBytes(8).toHex() + ".tmp";

        // 1. Conteúdo, com permissão 0600 desde a criação
        bool named = false;
        Fd out(::openat(dir.fd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600));
        if (out.fd < 0) {
            out.reset(::openat(dir.fd, temporary.constData(), O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600));
            if (out.fd < 0)
                cannotWrite(folder);
            named = true;
        }
        const auto discard = [&] { if (named) ::unlinkat(dir.fd, temporary.constData(), 0); };
        struct stat mode{};
        if (::flock(out.fd, LOCK_EX | LOCK_NB) != 0 || ::fchmod(out.fd, 0600) != 0
            || ::fstat(out.fd, &mode) != 0 || mode.st_uid != ::geteuid() || (mode.st_mode & 07777) != 0600) {
            discard();
            writeFailed();
        }
        for (qsizetype pos = 0; pos < data.size();) {
            const ssize_t n = ::write(out.fd, data.constData() + pos, std::size_t(data.size() - pos));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                discard();
                writeFailed();
            }
            pos += n;
        }
        struct stat ours{};
        if (::fsync(out.fd) != 0 || ::fstat(out.fd, &ours) != 0 || ours.st_size != data.size()) {
            discard();
            writeFailed();
        }

        // 2. Nome
        const QByteArray self = "/proc/self/fd/" + QByteArray::number(out.fd);
        if (!exists) {
            // Nunca por cima de um arquivo que tenha aparecido neste meio-tempo
            const int rc = named ? ::linkat(dir.fd, temporary.constData(), dir.fd, name.constData(), 0)
                                 : ::linkat(AT_FDCWD, self.constData(), dir.fd, name.constData(), AT_SYMLINK_FOLLOW);
            int error = rc == 0 ? 0 : errno;
            if (error && error != EEXIST && named) // disco sem ligações (FAT)
                error = ::renameat2(dir.fd, temporary.constData(), dir.fd, name.constData(), RENAME_NOREPLACE) == 0 ? 0 : errno;
            discard();
            if (error == EEXIST)
                changed();
            if (error)
                writeFailed();
            published = true;
            syncFd(dir.fd);
            return;
        }
        if (!named) {
            if (::linkat(AT_FDCWD, self.constData(), dir.fd, temporary.constData(), AT_SYMLINK_FOLLOW) != 0)
                writeFailed();
            named = true;
        }
        if (expected.kind == Expected::Content) {
            if (::renameat2(dir.fd, temporary.constData(), dir.fd, name.constData(), RENAME_EXCHANGE) != 0) {
                discard();
                throw PError(PError::Io, u"Falhou a troca atômica necessária para salvar."_s);
            }
            published = true;
            QByteArray previous;
            try {
                previous = hashAt(dir.fd, temporary);
            } catch (...) {
                syncFd(dir.fd);
                uncertain();
            }
            if (previous == expected.sha256) {
                syncFd(dir.fd);
                discard();
                syncFd(dir.fd);
                return;
            }
            // Devolve a versão externa. A segunda troca também pode deslocar outra versão.
            if (::renameat2(dir.fd, temporary.constData(), dir.fd, name.constData(), RENAME_EXCHANGE) != 0) {
                syncFd(dir.fd);
                uncertain();
            }
            const QByteArray kept = temporary + ".conflito";
            if (::renameat2(dir.fd, temporary.constData(), dir.fd, kept.constData(), RENAME_NOREPLACE) != 0) {
                syncFd(dir.fd);
                uncertain();
            }
            syncFd(dir.fd);
            changed();
        }
        if (::renameat(dir.fd, temporary.constData(), dir.fd, name.constData()) != 0) {
            discard();
            writeFailed();
        }
        published = true;
        syncFd(dir.fd);
    } catch (const std::bad_alloc &) {
        throw PError::allocation(published);
    }
}

void syncDirectory(const QString &folder)
{
    Fd dir(::open(enc(folder).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (dir.fd < 0)
        uncertain();
    syncFd(dir.fd);
}

bool isPrivate(const QString &path)
{
    struct stat st{};
    return ::stat(enc(path).constData(), &st) == 0 && st.st_uid == ::geteuid() && (st.st_mode & 077) == 0;
}

bool makePrivate(const QString &path)
{
    Fd f(::open(enc(path).constData(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    if (f.fd < 0 || ::fstat(f.fd, &st) != 0 || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)))
        return false;
    if (st.st_uid != ::geteuid() || ((st.st_mode & 077)
        && ::fchmod(f.fd, S_ISDIR(st.st_mode) ? 0700 : st.st_mode & 0600) != 0))
        return false;
    struct stat check{};
    return ::fstat(f.fd, &st) == 0 && (st.st_mode & 077) == 0
        && ::stat(enc(path).constData(), &check) == 0 && st.st_dev == check.st_dev
        && st.st_ino == check.st_ino && check.st_uid == ::geteuid() && (check.st_mode & 077) == 0;
}

bool sameFile(const QString &a, const QString &b)
{
    struct stat x{}, y{};
    if (::stat(enc(a).constData(), &x) == 0 && ::stat(enc(b).constData(), &y) == 0)
        return x.st_dev == y.st_dev && x.st_ino == y.st_ino;
    return QFileInfo(a).absoluteFilePath() == QFileInfo(b).absoluteFilePath();
}

DirectoryLock::DirectoryLock(const QString &filePath)
{
    const QFileInfo info(filePath);
    const QString real = info.canonicalFilePath();
    const QString folder = QFileInfo(real.isEmpty() ? info.absoluteFilePath() : real).absolutePath();
    m_fd = ::open(enc(folder).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (m_fd < 0)
        cannotWrite(folder);
    QElapsedTimer t;
    t.start();
    for (;;) {
        if (::flock(m_fd, LOCK_EX | LOCK_NB) == 0) {
            m_held = true;
            return;
        }
        if (errno != EWOULDBLOCK && errno != EINTR) {
            ::close(m_fd);
            cannotWrite(folder);
        }
        if (t.elapsed() > 5000) {
            ::close(m_fd);
            m_fd = -1;
            throw PError(PError::Io, u"Outro PVault está gravando nesta pasta. Tente de novo em instantes."_s);
        }
        ::usleep(15000);
    }
}

void DirectoryLock::sync() const { syncFd(m_fd); }

DirectoryLock::~DirectoryLock()
{
    if (m_fd >= 0)
        ::close(m_fd); // solta a trava
}

}
