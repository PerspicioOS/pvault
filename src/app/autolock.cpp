// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "autolock.h"

#include <QCoreApplication>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusServiceWatcher>
#include <QEvent>
#include <time.h>
#include <utility>

using namespace Qt::StringLiterals;

namespace {
const QString kLogin = u"org.freedesktop.login1"_s;
const QString kSaver = u"org.freedesktop.ScreenSaver"_s;
// O logind espera 5 s por padrão (InhibitDelayMaxSec); depois suspende de qualquer jeito
constexpr int kPatience = 3500;
qint64 bootSeconds() // conta também o tempo em que o computador ficou suspenso
{
    timespec t{};
    clock_gettime(CLOCK_BOOTTIME, &t);
    return t.tv_sec;
}
}

AutoLock::AutoLock(QDBusConnection system, QDBusConnection session, QObject *parent)
    : QObject(parent), clock(bootSeconds), m_system(system), m_session(session)
{
    m_timer.setSingleShot(true);
    m_timer.setTimerType(Qt::CoarseTimer);
    connect(&m_timer, &QTimer::timeout, this, &AutoLock::check);
    m_patience.setSingleShot(true);
    connect(&m_patience, &QTimer::timeout, this, [this] {
        m_late = m_active; // vai dormir sem o bloqueio ter terminado; ele termina ao acordar
        release();
    });
    m_noSleepSignal = !m_system.isConnected()
        || !m_system.connect(kLogin, u"/org/freedesktop/login1"_s, u"org.freedesktop.login1.Manager"_s, u"PrepareForSleep"_s, this, SLOT(onPrepareForSleep(bool)));
    m_noLockSignal = !m_system.isConnected()
        || !m_system.connect(kLogin, QString(), u"org.freedesktop.login1.Session"_s, u"Lock"_s, this, SLOT(onSessionLock()));
    // Só do dono do nome no barramento: outro programa não pode se passar pelo bloqueio de tela
    m_noScreenSaver = !m_session.isConnected()
        || !m_session.connect(kSaver, QString(), kSaver, u"ActiveChanged"_s, this, SLOT(onScreenSaver(bool)));
    if (m_system.isConnected()) {
        m_system.connect(QString(), u"/org/freedesktop/DBus/Local"_s, u"org.freedesktop.DBus.Local"_s, u"Disconnected"_s, this, SLOT(onBusLost()));
        // O logind reiniciou: o inibidor antigo não vale mais
        auto *watcher = new QDBusServiceWatcher(kLogin, m_system, QDBusServiceWatcher::WatchForOwnerChange, this);
        connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this, [this](const QString &, const QString &, const QString &owner) {
            m_inhibitor = QDBusUnixFileDescriptor();
            if (owner.isEmpty()) setFlag(m_noInhibitor, true);
            else takeInhibitor();
        });
    }
    if (!m_noScreenSaver)
        watchOwner(m_session, kSaver, &m_noScreenSaver);
    if (QCoreApplication::instance())
        QCoreApplication::instance()->installEventFilter(this);
}

void AutoLock::setFlag(bool &flag, bool on)
{
    if (flag == on)
        return;
    flag = on;
    emit problemsChanged();
}

void AutoLock::watchOwner(QDBusConnection bus, const QString &service, bool *missing)
{
    auto *watcher = new QDBusServiceWatcher(service, bus, QDBusServiceWatcher::WatchForOwnerChange, this);
    connect(watcher, &QDBusServiceWatcher::serviceOwnerChanged, this,
            [this, missing](const QString &, const QString &, const QString &owner) { setFlag(*missing, owner.isEmpty()); });
    QDBusMessage call = QDBusMessage::createMethodCall(u"org.freedesktop.DBus"_s, u"/org/freedesktop/DBus"_s, u"org.freedesktop.DBus"_s, u"NameHasOwner"_s);
    call << service;
    auto *reply = new QDBusPendingCallWatcher(bus.asyncCall(call, 3000), this);
    connect(reply, &QDBusPendingCallWatcher::finished, this, [this, reply, missing] {
        const QDBusPendingReply<bool> r = *reply;
        setFlag(*missing, r.isError() || !r.value());
        reply->deleteLater();
    });
}

void AutoLock::onBusLost()
{
    m_inhibitor = QDBusUnixFileDescriptor();
    m_noSleepSignal = m_noLockSignal = m_noInhibitor = true;
    emit problemsChanged();
}

QStringList AutoLock::problems() const
{
    QStringList out;
    if (m_onSuspend && (m_noSleepSignal || m_noInhibitor))
        out += tr("O sistema não confirmou a proteção ao suspender. O cofre pode continuar aberto enquanto o computador dorme: bloqueie antes de suspender.");
    if (m_onScreenLock && m_noScreenSaver && m_noLockSignal)
        out += tr("Não foi possível acompanhar o bloqueio de tela. O cofre não será bloqueado junto com ela.");
    else if (m_onScreenLock && m_noScreenSaver)
        out += tr("O serviço de bloqueio de tela não foi encontrado. O cofre pode não ser bloqueado junto com ela.");
    return out;
}

void AutoLock::setOnScreenLock(bool on)
{
    if (m_onScreenLock == on)
        return;
    m_onScreenLock = on;
    emit problemsChanged();
}

void AutoLock::release()
{
    m_patience.stop();
    m_inhibitor = QDBusUnixFileDescriptor();
}

void AutoLock::setActive(bool active)
{
    if (m_active == active)
        return;
    m_active = active;
    if (active) {
        activity();
        takeInhibitor();
        schedule();
    } else {
        m_timer.stop();
        release(); // tudo bloqueado: a suspensão não espera mais
    }
}

void AutoLock::setIdleSeconds(int seconds)
{
    m_idle = seconds;
    schedule();
}

void AutoLock::setOnSuspend(bool on)
{
    if (m_onSuspend != on) {
        m_onSuspend = on;
        emit problemsChanged();
    }
    if (on)
        takeInhibitor();
    else
        m_inhibitor = QDBusUnixFileDescriptor();
}

void AutoLock::activity() { m_last = clock(); }

bool AutoLock::eventFilter(QObject *object, QEvent *event)
{
    switch (event->type()) {
    case QEvent::KeyPress:
    case QEvent::MouseButtonPress:
    case QEvent::MouseMove:
    case QEvent::Wheel:
    case QEvent::TouchBegin:
        if (m_active) {
            // Acordou depois do prazo: bloqueia antes que o primeiro toque conte como atividade
            if (m_idle > 0 && clock() - m_last >= m_idle)
                check();
            activity();
        }
        break;
    default:
        break;
    }
    return QObject::eventFilter(object, event);
}

void AutoLock::schedule()
{
    if (!m_active || m_idle <= 0) {
        m_timer.stop();
        return;
    }
    m_timer.start(int(qBound<qint64>(qint64(1), m_idle - (clock() - m_last), qint64(m_idle))) * 1000);
}

void AutoLock::check()
{
    if (!m_active)
        return;
    if (m_idle > 0 && clock() - m_last >= m_idle)
        emit lockRequested();
    schedule();
}

void AutoLock::takeInhibitor()
{
    if (!m_active || !m_onSuspend || m_inhibitor.isValid())
        return;
    if (!m_system.isConnected()) {
        setFlag(m_noInhibitor, true);
        return;
    }
    QDBusMessage call = QDBusMessage::createMethodCall(kLogin, u"/org/freedesktop/login1"_s, u"org.freedesktop.login1.Manager"_s, u"Inhibit"_s);
    call << u"sleep"_s << u"PVault"_s << u"Bloquear os cofres antes de suspender"_s << u"delay"_s;
    auto *watcher = new QDBusPendingCallWatcher(m_system.asyncCall(call, 3000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher] {
        const QDBusPendingReply<QDBusUnixFileDescriptor> reply = *watcher;
        const bool ok = !reply.isError() && reply.value().isValid();
        if (ok && m_active && m_onSuspend)
            m_inhibitor = reply.value();
        setFlag(m_noInhibitor, !ok);
        watcher->deleteLater();
    });
}

void AutoLock::onPrepareForSleep(bool sleeping)
{
    if (sleeping) {
        if (m_active && m_onSuspend)
            emit lockRequested(); // normalmente termina aqui mesmo e chama setActive(false)
        // Ainda ativo: há uma gravação ou derivação no fim. Segura a suspensão mais um pouco
        if (m_active && m_inhibitor.isValid()) m_patience.start(kPatience);
        else release();
    } else {
        m_patience.stop();
        if (std::exchange(m_late, false))
            emit suspendedUnlocked();
        check();
        takeInhibitor();
    }
}

void AutoLock::onScreenSaver(bool active)
{
    if (active)
        onSessionLock();
}

void AutoLock::onSessionLock()
{
    if (m_active && m_onScreenLock)
        emit lockRequested();
}
