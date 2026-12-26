// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "vaultfile.h"
#include "error.h"
#include "safefile.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QtEndian>
#include <QStandardPaths>
#include <sys/stat.h>
#include "bytes.h"

using namespace Qt::StringLiterals;

namespace {
constexpr int kKeepBackups = 10;
QString stem(const QString &vaultPath)
{
    // O começo do hash do caminho separa cofres de mesmo nome em pastas diferentes
    return QFileInfo(vaultPath).completeBaseName() + u'-'
        + QString::fromLatin1(SafeFile::hash(QFileInfo(vaultPath).absoluteFilePath().toUtf8()).first(4).toHex());
}
// O registro é local ao usuário. Nunca interpretar um arquivo ao lado de um
// KDBX recebido como autorização para escrever em outro caminho.
QString targetPath(const QString &path)
{
    QFileInfo info(path);
    const QString real = info.canonicalFilePath();
    if (!real.isEmpty())
        return real;
    const QString parent = info.dir().canonicalPath();
    if (parent.isEmpty() || info.isSymLink())
        throw PError(PError::Io, u"Destino indisponível."_s);
    return QDir(parent).filePath(info.fileName());
}

[[noreturn]] void pending()
{
    try {
        throw PError(PError::Uncertain, u"Transação pendente. Preserve o registro e os dois cofres. Confira os caminhos e reabra antes de repetir."_s);
    } catch (const std::bad_alloc &) {
        throw PError::allocation(true);
    }
}

struct PairLocks {
    std::unique_ptr<SafeFile::DirectoryLock> first, second;
    PairLocks(QString a, QString b)
    {
        if (SafeFile::sameFile(a, b))
            throw PError(PError::Invalid, u"Escolha dois cofres distintos."_s);
        QString x = QFileInfo(a).absolutePath(), y = QFileInfo(b).absolutePath();
        if (y < x)
            a.swap(b);
        first = std::make_unique<SafeFile::DirectoryLock>(a);
        if (!SafeFile::sameFile(x, y))
            second = std::make_unique<SafeFile::DirectoryLock>(b);
    }
};

struct Update {
    QString path;
    QByteArray oldHash, data;

    QByteArray encode() const
    {
        const QByteArray name = path.toUtf8();
        return littleEndian<quint32>(name.size()) + name + oldHash + littleEndian<quint32>(data.size()) + data;
    }

    static Update decode(ByteReader &reader)
    {
        const auto name = reader.take(reader.number<quint32>());
        const QString path = QString::fromUtf8(name);
        if (name.contains('\0') || name.size() > 4096 || !path.startsWith(u'/') || path.toUtf8() != name)
            pending();
        const auto old = reader.take(32);
        const auto size = reader.number<quint32>();
        if (size > Kdbx::kMaxFileSize)
            pending();
        auto data = reader.take(size);
        if (!Kdbx::isKdbx(data))
            pending();
        return {path, old, std::move(data)};
    }

    bool needsWrite() const
    {
        if (targetPath(path) != path)
            pending();
        const auto current = SafeFile::hash(SafeFile::readAll(path, Kdbx::kMaxFileSize));
        if (current == SafeFile::hash(data))
            return false;
        if (current != oldHash)
            pending();
        return true;
    }

    void apply(bool needed) const
    {
        if (needed)
            SafeFile::write(path, data, SafeFile::Expected::content(oldHash));
        else
            SafeFile::syncDirectory(QFileInfo(path).absolutePath());
    }
};

QString stateDirectory()
{
    const QString base = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    const QString dir = base + u"/pvault-transactions"_s;
    if (base.isEmpty() || !QDir().mkpath(base)
        || (::mkdir(QFile::encodeName(dir).constData(), 0700) != 0 && errno != EEXIST)
        || QFileInfo(dir).isSymLink() || !SafeFile::isPrivate(dir))
        throw PError(PError::Io, u"Pasta privada de recuperação indisponível."_s);
    return dir;
}

class Journal
{
    const QString dir = stateDirectory();
    const QString file = dir + u"/pair.v1"_s;
    SafeFile::DirectoryLock guard{dir + u"/lock"_s};

    void complete(const Update &a, const Update &b)
    {
        const bool first = a.needsWrite(), second = b.needsWrite();
        a.apply(first);
        b.apply(second);
        if (a.needsWrite() || b.needsWrite() || !QFile::remove(file))
            pending();
        guard.sync(); // sem construir outro caminho após remover o registro
    }

public:
    Journal() try
    {
        struct stat st{};
        if (::lstat(QFile::encodeName(file).constData(), &st) != 0) {
            if (errno != ENOENT)
                pending();
            return;
        }
        if (!S_ISREG(st.st_mode) || !SafeFile::isPrivate(file))
            pending();
        try {
            const auto raw = SafeFile::readAll(file, 2 * Kdbx::kMaxFileSize + 16384);
            if (raw.size() < 32 || SafeFile::hash(raw.sliced(32)) != raw.first(32))
                pending();
            ByteReader reader(raw, 32);
            const auto a = Update::decode(reader), b = Update::decode(reader);
            if (!reader.atEnd())
                pending();
            const PairLocks locks(a.path, b.path);
            SafeFile::syncDirectory(dir);
            complete(a, b);
        } catch (const PError &) {
            pending();
        }
    } catch (const std::bad_alloc &) {
        // Sem terminar a consulta não é possível descartar uma transação interrompida.
        throw PError::allocation(true);
    }

    void commit(const Update &a, const Update &b)
    {
        // O diretório de dados XDG também pode ter sido criado nesta execução.
        const auto parent = QFileInfo(dir).absolutePath();
        SafeFile::syncDirectory(QFileInfo(parent).absolutePath());
        SafeFile::syncDirectory(parent);
        const QByteArray body = a.encode() + b.encode();
        SafeFile::write(file, SafeFile::hash(body) + body, SafeFile::Expected::nothing());
        try {
            complete(a, b);
        } catch (const std::bad_alloc &) {
            throw PError::allocation(true);
        } catch (const PError &) {
            pending();
        }
    }
};

}

QByteArray VaultFile::readAll(const QString &path, qint64 limit) { return SafeFile::readAll(path, limit); }
void VaultFile::writeAtomically(const QString &path, const QByteArray &data) { SafeFile::write(path, data); }

std::shared_ptr<Kdbx::Document> VaultFile::unlock(const QByteArray &data, const Passphrase &password, const QByteArray &keyFile, SecureKey *key)
{
    const Kdbx::Header header = Kdbx::readHeader(data);
    const auto attempt = [&](bool hasPassword) {
        *key = Kdbx::transformKey(Kdbx::compositeKey(password, keyFile, hasPassword), header.kdf);
        return Kdbx::read(data, *key);
    };
    try {
        return attempt(!password.isEmpty() || keyFile.isEmpty());
    } catch (const PError &e) {
        // Só arquivo-chave: alguns programas também misturam a senha vazia
        if (e.code() != PError::WrongKey || !password.isEmpty() || keyFile.isEmpty())
            throw;
        return attempt(true);
    }
}

std::unique_ptr<VaultFile> VaultFile::create(const QString &path, const QString &backupDir, const QString &name,
                                             const Passphrase &password, const QByteArray &keyFile, const Kdbx::Kdf &kdf)
{
    if (QFileInfo::exists(path) || QFileInfo(path).isSymLink())
        throw PError(PError::Io, u"Já existe um arquivo com esse nome."_s);
    if (password.isEmpty() && keyFile.isEmpty())
        throw PError(PError::Invalid, u"Escolha uma senha para o cofre."_s);
    QDir().mkpath(QFileInfo(path).absolutePath());
    std::unique_ptr<VaultFile> out(new VaultFile);
    out->m_path = path;
    out->m_backupDir = backupDir;
    Candidate c = out->seal(std::make_shared<Vault>(Vault::createDocument(name, kdf)),
                            Kdbx::transformKey(Kdbx::compositeKey(password, keyFile, !password.isEmpty()), kdf));
    const Journal journal;
    const SafeFile::DirectoryLock lock(path);
    c.hash = SafeFile::hash(c.data);
    out->adopt(c);
    SafeFile::write(path, c.data, SafeFile::Expected::nothing());
    try {
        out->m_exposed = !SafeFile::isPrivate(path);
    } catch (const std::bad_alloc &) {
        throw PError::allocation(true);
    }
    return out;
}

std::unique_ptr<VaultFile> VaultFile::open(const QString &path, const QString &backupDir, const Passphrase &password, const QByteArray &keyFile)
{
    std::unique_ptr<VaultFile> out(new VaultFile);
    out->m_path = path;
    out->m_backupDir = backupDir;
    QByteArray data;
    {
        const Journal journal;
        const SafeFile::DirectoryLock lock(path);
        data = readAll(path, Kdbx::kMaxFileSize);
    }
    out->m_vault = std::make_shared<Vault>(unlock(data, password, keyFile, &out->m_key));
    out->m_diskHash = SafeFile::hash(data);
    out->m_exposed = !SafeFile::makePrivate(path);
    return out;
}

bool VaultFile::changedOnDisk() const
{
    try {
        return SafeFile::hash(readAll(m_path, Kdbx::kMaxFileSize)) != m_diskHash;
    } catch (const PError &) {
        return QFileInfo::exists(m_path); // sumiu: gravar de novo é o certo
    }
}

VaultFile::Candidate VaultFile::seal(std::shared_ptr<Vault> vault, SecureKey key) const
{
    Candidate c;
    c.data = Kdbx::write(*vault->document(), key);
    // Confere o que vai para o disco abrindo de novo com a mesma chave, antes de tocar no arquivo
    const auto check = Kdbx::read(c.data, key);
    if (!check->root->equals(*vault->document()->root) || check->binaries != vault->document()->binaries)
        throw PError(PError::Generic, u"A conferência antes de salvar falhou. O arquivo não foi alterado."_s);
    c.vault = std::move(vault);
    c.key = std::move(key);
    return c;
}

VaultFile::Candidate VaultFile::build(const Change &change) const
{
    auto vault = std::make_shared<Vault>(m_vault->document()->clone());
    change(*vault);
    return seal(std::move(vault), m_key);
}

void VaultFile::write(Candidate &c, bool backupFirst) const
{
    const Journal journal;
    const SafeFile::DirectoryLock lock(m_path);
    c.hash = SafeFile::hash(c.data);
    if (!QFileInfo::exists(m_path) && !QFileInfo(m_path).isSymLink()) { // apagado por fora: grava de novo
        SafeFile::write(m_path, c.data, SafeFile::Expected::nothing());
        return;
    }
    c.before = readAll(m_path, Kdbx::kMaxFileSize);
    if (SafeFile::hash(c.before) != m_diskHash)
        throw PError(PError::Conflict, u"O arquivo do cofre foi alterado por outro programa."_s);
    if (backupFirst || !m_backedUp)
        backupData(c.before, m_path, m_backupDir);
    SafeFile::write(m_path, c.data, SafeFile::Expected::content(m_diskHash));
}

void VaultFile::writeKeepingMine(Candidate &c) const
{
    const Journal journal;
    const SafeFile::DirectoryLock lock(m_path);
    c.before = readAll(m_path, Kdbx::kMaxFileSize);
    c.hash = SafeFile::hash(c.data);
    backupData(c.before, m_path, m_backupDir, u"externo"_s);
    SafeFile::write(m_path, c.data, SafeFile::Expected::content(SafeFile::hash(c.before)));
}

void VaultFile::undo(const Candidate &w) const
{
    const Journal journal;
    const SafeFile::DirectoryLock lock(m_path);
    SafeFile::write(m_path, w.before, SafeFile::Expected::content(w.hash));
}

void VaultFile::adopt(Candidate &c)
{
    m_vault = c.vault;
    m_key = std::move(c.key);
    m_diskHash = c.hash;
    m_backedUp = true;
}

void VaultFile::apply(const Change &change, bool backupFirst)
{
    Candidate c = build(change);
    write(c, backupFirst);
    adopt(c);
}

void VaultFile::writeBoth(const VaultFile &a, Candidate &first, const VaultFile &b, Candidate &second, bool *kept)
{
    *kept = false;
    try {
        Journal journal;
        const QString x = targetPath(a.m_path), y = targetPath(b.m_path);
        const PairLocks locks(x, y);
        const auto prepare = [](const VaultFile &v, Candidate &c, const QString &path) {
            c.before = readAll(path, Kdbx::kMaxFileSize);
            if (SafeFile::hash(c.before) != v.m_diskHash)
                throw PError(PError::Conflict, u"O cofre mudou no disco."_s);
            if (!Kdbx::isKdbx(c.data) || c.data.size() > Kdbx::kMaxFileSize)
                throw PError(PError::Invalid, u"Candidato inválido."_s);
            c.hash = SafeFile::hash(c.data);
            backupData(c.before, v.m_path, v.m_backupDir);
            return Update{path, v.m_diskHash, c.data};
        };
        const Update left = prepare(a, first, x);
        const Update right = prepare(b, second, y);
        journal.commit(left, right);
    } catch (const std::bad_alloc &) {
        throw PError::allocation(false);
    }
}

void VaultFile::resolveKeepingMine(const Change &change)
{
    Candidate c = build(change);
    writeKeepingMine(c);
    adopt(c);
}

bool VaultFile::checkPassword(const Passphrase &password, const QByteArray &keyFile) const
{
    // O cofre já foi aberto com estes parâmetros: não é preciso confirmar de novo
    const Crypto::DemandingScope any(true);
    const Kdbx::Kdf &kdf = header().kdf;
    if (Kdbx::transformKey(Kdbx::compositeKey(password, keyFile, !password.isEmpty() || keyFile.isEmpty()), kdf).equals(m_key))
        return true;
    return password.isEmpty() && !keyFile.isEmpty() && Kdbx::transformKey(Kdbx::compositeKey(password, keyFile, true), kdf).equals(m_key);
}

VaultFile::Candidate VaultFile::buildPassword(const Passphrase &current, const QByteArray &keyFile, const Passphrase &next) const
{
    const Crypto::DemandingScope any(true);
    if (!checkPassword(current, keyFile))
        throw PError(PError::WrongKey, u"A senha atual está incorreta."_s);
    if (next.isEmpty())
        throw PError(PError::Invalid, u"Escolha uma senha para o cofre."_s);
    auto doc = m_vault->document()->clone();
    doc->header.kdf.renewSalt();
    if (XmlNode *meta = doc->root->child(u"Meta")) {
        const qint64 v = qToLittleEndian<qint64>(QDateTime::currentSecsSinceEpoch() + 62135596800);
        meta->setChildText(u"MasterKeyChanged"_s, QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(&v), 8).toBase64()));
    }
    SecureKey key = Kdbx::transformKey(Kdbx::compositeKey(next, keyFile, true), doc->header.kdf);
    return seal(std::make_shared<Vault>(doc), std::move(key));
}

void VaultFile::changePassword(const Passphrase &current, const QByteArray &keyFile, const Passphrase &next)
{
    Candidate c = buildPassword(current, keyFile, next);
    write(c, true);
    adopt(c);
}

QList<VaultFile::Backup> VaultFile::backups(const QString &backupDir, const QString &vaultPath)
{
    QList<Backup> out;
    const auto files = QDir(backupDir).entryInfoList({stem(vaultPath) + u"-*.kdbx"_s}, QDir::Files | QDir::NoSymLinks, QDir::Name | QDir::Reversed);
    const qsizetype at = stem(vaultPath).size() + 1;
    for (const QFileInfo &f : files) {
        const QDateTime when = QDateTime::fromString(f.fileName().mid(at, 19), u"yyyyMMdd-HHmmss-zzz"_s);
        if (when.isValid())
            out += {f.absoluteFilePath(), when, f.size()};
    }
    return out;
}

QString VaultFile::backupCopy(const QString &file, const QString &backupDir, const QString &suffix)
{
    return backupData(readAll(file, Kdbx::kMaxFileSize), file, backupDir, suffix);
}

QString VaultFile::backupData(const QByteArray &data, const QString &file, const QString &backupDir, const QString &suffix)
{
    QDir().mkpath(backupDir);
    if (!SafeFile::makePrivate(backupDir))
        throw PError(PError::Io, u"Não foi possível proteger a pasta de backups."_s);
    QString name;
    for (int i = 0;; ++i) {
        name = backupDir + u'/' + stem(file) + u'-' + QDateTime::currentDateTime().addMSecs(i).toString(u"yyyyMMdd-HHmmss-zzz"_s)
            + (suffix.isEmpty() ? QString() : u'-' + suffix) + u".kdbx"_s;
        try {
            SafeFile::write(name, data, SafeFile::Expected::nothing(), SafeFile::Links::Replace); // já está cifrado
            break;
        } catch (const PError &e) { // dois no mesmo milissegundo
            if (e.code() != PError::Conflict || i > 1000)
                throw;
        }
    }
    const auto all = backups(backupDir, file);
    for (qsizetype i = kKeepBackups; i < all.size(); ++i)
        QFile::remove(all.at(i).path);
    return name;
}

int VaultFile::removeBackups(const QString &backupDir, const QString &vaultPath, const QString &except)
{
    int left = 0;
    for (const Backup &b : backups(backupDir, vaultPath))
        if (b.path != except && !QFile::remove(b.path))
            ++left;
    return left;
}

void VaultFile::restore(const QString &backup, const QString &path, const QString &backupDir, const Passphrase &password, const QByteArray &keyFile)
{
    // Os mesmos bytes que foram autenticados são os gravados: o arquivo não é lido de novo
    const QByteArray data = readAll(backup, Kdbx::kMaxFileSize);
    SecureKey key;
    try {
        unlock(data, password, keyFile, &key);
    } catch (const PError &e) {
        // O backup pode ser de antes de o arquivo-chave ser usado
        if (e.code() != PError::WrongKey || keyFile.isEmpty() || password.isEmpty())
            throw;
        unlock(data, password, {}, &key);
    }
    const Journal journal;
    const SafeFile::DirectoryLock lock(path);
    if (!QFileInfo::exists(path)) {
        SafeFile::write(path, data, SafeFile::Expected::nothing());
        return;
    }
    const QByteArray current = readAll(path, Kdbx::kMaxFileSize);
    backupData(current, path, backupDir);
    SafeFile::write(path, data, SafeFile::Expected::content(SafeFile::hash(current)));
}
