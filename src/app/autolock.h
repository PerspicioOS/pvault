// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QDBusConnection>
#include <QDBusUnixFileDescriptor>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <functional>

// Decide quando bloquear: inatividade, suspensão e bloqueio de tela. Só fica ativo enquanto houver
// cofre aberto; com tudo bloqueado não há temporizador nem inibidor.
//
// Suspensão: um inibidor do tipo "delay" do systemd-logind segura a suspensão pelo instante
// necessário para bloquear antes de o computador dormir. Sem o logind, o tempo suspenso conta como
// inatividade (CLOCK_BOOTTIME) e o bloqueio acontece ao acordar.
class AutoLock : public QObject
{
    Q_OBJECT
public:
    explicit AutoLock(QDBusConnection system = QDBusConnection::systemBus(),
                      QDBusConnection session = QDBusConnection::sessionBus(), QObject *parent = nullptr);

    void setActive(bool active);
    void setIdleSeconds(int seconds);       // 0: nunca por inatividade
    void setOnSuspend(bool on);
    void setOnScreenLock(bool on);
    bool holdsInhibitor() const { return m_inhibitor.isValid(); }
    void activity();
    // O que não está funcionando, em frases para a pessoa. Vazio: tudo certo
    QStringList problems() const;

    std::function<qint64()> clock;          // segundos; trocado nos testes

signals:
    void lockRequested();
    void problemsChanged();
    void suspendedUnlocked();               // o computador dormiu antes de o bloqueio terminar

protected:
    bool eventFilter(QObject *object, QEvent *event) override;

private slots:
    void onPrepareForSleep(bool sleeping);
    void onScreenSaver(bool active);
    void onSessionLock();
    void onBusLost();

private:
    void check();
    void schedule();
    void takeInhibitor();
    void release();                         // solta a suspensão
    void setFlag(bool &flag, bool on);
    void watchOwner(QDBusConnection bus, const QString &service, bool *missing);

    QDBusConnection m_system, m_session;
    QDBusUnixFileDescriptor m_inhibitor;
    QTimer m_patience;                      // prazo para o bloqueio terminar antes de suspender
    QTimer m_timer;
    qint64 m_last = 0;
    int m_idle = 300;
    bool m_active = false, m_onSuspend = true, m_onScreenLock = true;
    bool m_noSleepSignal = false, m_noInhibitor = false, m_noLockSignal = false, m_noScreenSaver = false;
    bool m_late = false;
};
