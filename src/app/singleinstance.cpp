// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "singleinstance.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>

#include <QTimer>

#include <fcntl.h>
#include <memory>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr int kMaxMessage = 64 * 1024;
constexpr int kMaxClients = 8;
constexpr int kDeadline = 3000;         // o pedido inteiro chega em milissegundos

bool ownAndPrivate(const QString &dir)
{
    struct stat st{};
    return ::lstat(QFile::encodeName(dir).constData(), &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == ::getuid() && (st.st_mode & 077) == 0;
}

bool sameUser(const QLocalSocket *socket)
{
    ucred peer{};
    socklen_t size = sizeof peer;
    return ::getsockopt(int(socket->socketDescriptor()), SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == ::getuid();
}
}

SingleInstance::SingleInstance(QObject *parent)
    : QObject(parent)
{
}

SingleInstance::~SingleInstance()
{
    if (m_server)
        m_server->close();
    if (m_lock >= 0)
        ::close(m_lock);
}

QString SingleInstance::socketPath()
{
    QString dir = qEnvironmentVariable("XDG_RUNTIME_DIR");
    if (dir.isEmpty() || !ownAndPrivate(dir)) {
        // /tmp é de todos: só numa pasta nossa e fechada
        dir = QDir::tempPath() + QStringLiteral("/pvault-%1").arg(::getuid());
        ::mkdir(QFile::encodeName(dir).constData(), 0700);
        if (!ownAndPrivate(dir))
            return {};
    }
    return dir + QStringLiteral("/pvault-%1.socket").arg(::getuid());
}

bool SingleInstance::sendToRunning(const QString &path)
{
    const QString name = socketPath();
    if (name.isEmpty())
        return false;
    QLocalSocket socket;
    socket.connectToServer(name);
    if (!socket.waitForConnected(1000) || !sameUser(&socket))
        return false;
    QJsonObject msg;
    msg.insert(QStringLiteral("open"), path);
    socket.write(QJsonDocument(msg).toJson(QJsonDocument::Compact) + '\n');
    if (!socket.waitForBytesWritten(2000))
        return false;
    // Confirmação de recebimento
    QByteArray reply;
    while (!reply.contains('\n') && reply.size() < 64) {
        if (!socket.waitForReadyRead(5000))
            return false;
        reply += socket.read(64);
    }
    return reply.startsWith("ok");
}

bool SingleInstance::listen()
{
    const QString path = socketPath();
    if (path.isEmpty())
        return false;
    if (m_lock < 0)
        m_lock = ::open(QFile::encodeName(path + QStringLiteral(".lock")).constData(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    struct stat lockInfo{};
    if (m_lock < 0 || ::fstat(m_lock, &lockInfo) != 0 || !S_ISREG(lockInfo.st_mode)
        || lockInfo.st_uid != ::geteuid() || lockInfo.st_nlink != 1
        || (lockInfo.st_mode & 07777) != 0600 || ::flock(m_lock, LOCK_EX | LOCK_NB) != 0)
        return false;
    if (!m_server)
        m_server = new QLocalServer(this);
    m_server->setSocketOptions(QLocalServer::UserAccessOption);
    m_server->setMaxPendingConnections(kMaxClients);
    if (!m_server->listen(path)) {
        // Um PVault anterior à 0.1.1 não tem a trava: se alguém responde, o soquete não sobrou
        QLocalSocket probe;
        probe.connectToServer(path);
        if (probe.waitForConnected(500))
            return false;
        QLocalServer::removeServer(path);
        if (!m_server->listen(path))
            return false;
    }
    connect(m_server, &QLocalServer::newConnection, this, &SingleInstance::onConnection);
    return true;
}

void SingleInstance::onConnection()
{
    while (QLocalSocket *socket = m_server->nextPendingConnection()) {
        connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        connect(socket, &QObject::destroyed, this, [this, socket] { m_clients.removeOne(socket); });
        if (!sameUser(socket)) {
            socket->abort();
            continue;
        }
        // Conexões mudas não se acumulam: cada uma tem prazo, e a mais antiga dá lugar à nova
        while (m_clients.size() >= kMaxClients)
            m_clients.takeFirst()->abort();
        m_clients += socket;
        socket->setReadBufferSize(kMaxMessage + 1);
        QTimer::singleShot(kDeadline, socket, [socket] { socket->abort(); });
        auto buffer = std::make_shared<QByteArray>();
        connect(socket, &QLocalSocket::readyRead, this, [this, socket, buffer] {
            *buffer += socket->readAll();
            const auto nl = buffer->indexOf('\n');
            if (buffer->size() > kMaxMessage || (nl >= 0 && nl > kMaxMessage)) {
                socket->abort();
                return;
            }
            if (nl < 0)
                return;
            const QJsonObject msg = QJsonDocument::fromJson(buffer->left(nl)).object();
            buffer->clear();
            disconnect(socket, &QLocalSocket::readyRead, this, nullptr); // um pedido por conexão
            if (!msg.contains(QStringLiteral("open"))) {
                socket->abort();
                return;
            }
            QString path = msg.value(QStringLiteral("open")).toString();
            if (!QDir::isAbsolutePath(path))
                path.clear();
            socket->write("ok\n");
            socket->flush();
            emit requested(path);
            socket->disconnectFromServer();
        });
    }
}
