// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "core/transfer/transfer.h"

#include <QObject>
#include <QQmlEngine>
#include <functional>

class Session;

// Importação em etapas: escolher → (senha do arquivo) → conferir o resumo → gravar.
// Nada entra nos cofres antes de a pessoa confirmar o resumo.
class Importer : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Criado pelo App")
    Q_PROPERTY(QString stage READ stage NOTIFY changed)       // idle, reading (só se demorar), password, ready
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString label READ label NOTIFY changed)       // "Bitwarden", "Aegis (cifrado)"…
    Q_PROPERTY(QString fileName READ fileName NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(bool acceptsKeyFile READ acceptsKeyFile NOTIFY changed)
    Q_PROPERTY(int logins READ logins NOTIFY changed)
    Q_PROPERTY(int notes READ notes NOTIFY changed)
    Q_PROPERTY(int codes READ codes NOTIFY changed)           // contas 2FA avulsas
    Q_PROPERTY(int loginsWithOtp READ loginsWithOtp NOTIFY changed)
    Q_PROPERTY(QStringList warnings READ warnings NOTIFY changed)
    Q_PROPERTY(bool openFile READ openFile NOTIFY changed)    // o original está sem cifra no disco

public:
    Importer(Session *passwords, Session *auth, QObject *parent = nullptr);

    QString stage() const { return m_stage; }
    bool busy() const { return m_busy; }
    QString label() const { return m_source.label; }
    QString fileName() const { return m_fileName; }
    QString error() const { return m_error; }
    bool acceptsKeyFile() const { return m_source.format == Transfer::Format::Kdbx; }
    int logins() const { return m_logins; }
    int notes() const { return m_notes; }
    int codes() const { return m_codes; }
    int loginsWithOtp() const { return m_loginsWithOtp; }
    QStringList warnings() const { return m_result.warnings; }
    bool openFile() const { return !m_source.needsPassword && !m_fileName.isEmpty(); }

    Q_INVOKABLE void loadFiles(const QStringList &paths);     // um arquivo, ou várias imagens com QR Code
    Q_INVOKABLE void loadClipboard();                         // imagem com QR Code ou texto otpauth
    Q_INVOKABLE void decrypt(const QString &password, const QString &keyFile = {}, bool confirmed = false);
    Q_INVOKABLE void commit(bool moveOtpToAuth);
    Q_INVOKABLE void reset();

signals:
    void changed();
    void failed(const QString &title, const QString &message);
    void finished(const QString &message, bool toAuth);
    void demanding(const QString &message);                   // repetir decrypt() com confirmed

private:
    struct Loaded {                                            // produzido fora da linha da interface
        Transfer::Source source{};
        Transfer::Result result;
        QString fileName, error;
        int code = -1;
    };
    void load(const QString &failure, std::function<void(Loaded &)> work);
    static void readIfOpen(Loaded &out);
    void setStage(const QString &stage);
    void ready(const Transfer::Result &result);

    Session *m_passwords, *m_auth;
    Transfer::Source m_source{};
    Transfer::Result m_result;
    QString m_stage = QStringLiteral("idle"), m_fileName, m_error;
    int m_logins = 0, m_notes = 0, m_codes = 0, m_loginsWithOtp = 0;
    int m_generation = 0;                                     // descarta respostas de uma importação cancelada
    bool m_busy = false;
};
