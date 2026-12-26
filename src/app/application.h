// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "autolock.h"
#include "clipboard.h"
#include "importer.h"
#include "session.h"

#include <QObject>
#include <QQmlEngine>

class QQuickWindow;
class QrProvider;

// O aplicativo visto pelo QML: os dois cofres, importação, exportação, cópia de segredos,
// gerador e bloqueio.
class App : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON
    Q_PROPERTY(Session *passwords READ passwords CONSTANT)
    Q_PROPERTY(Session *auth READ auth CONSTANT)
    Q_PROPERTY(Importer *importer READ importer CONSTANT)
    Q_PROPERTY(QString version READ version CONSTANT)
    Q_PROPERTY(bool exporting READ exporting NOTIFY exportingChanged)
    Q_PROPERTY(QString downloads READ downloads CONSTANT)
    Q_PROPERTY(QStringList warnings READ warnings NOTIFY warningsChanged) // proteções que não estão ativas

public:
    // Sem argumentos padrão de propósito: assim o QML usa create() e a mesma instância do C++
    App(const QString &dataDir, QrProvider *qr, QObject *parent);
    ~App() override;
    static App *create(QQmlEngine *, QJSEngine *);

    Session *passwords() const { return m_passwords; }
    Session *auth() const { return m_auth; }
    Importer *importer() const { return m_importer; }
    QString version() const;
    bool exporting() const { return m_exporting; }
    QString downloads() const;
    void setEngine(QQmlEngine *engine) { m_engine = engine; }
    void setMainWindow(QQuickWindow *window);
    void setHardened(bool ok);
    QStringList warnings() const;
    // Ao sair: termina as gravações pendentes e bloqueia. false: sobrou uma derivação que não dá
    // para interromper (o arquivo do cofre está inteiro de qualquer jeito)
    bool finish();
    void raise();

    Q_INVOKABLE void lockAll();
    Q_INVOKABLE void copySecret(const QString &text, const QString &what);
    Q_INVOKABLE void copyText(const QString &text, const QString &what);
    // Só http e https. Endereço que leva usuário, senha ou token junto: não abre, sai urlHasCredentials()
    Q_INVOKABLE bool openUrl(const QString &url);

    Q_INVOKABLE QString generate(int length, bool upper, bool lower, bool digits, bool symbols, bool avoidAmbiguous) const;
    Q_INVOKABLE int entropy(int length, bool upper, bool lower, bool digits, bool symbols, bool avoidAmbiguous) const;
    Q_INVOKABLE int passwordScore(const QString &password) const;

    Q_INVOKABLE void moveOtpToAuth(const QString &uid);                 // de um item do cofre de senhas
    // QR Codes para mostrar na tela; valem até clearQr(). Endereços "image://qr/N"
    Q_INVOKABLE QString accountQr(const QString &uid);
    Q_INVOKABLE void clearQr();

    Q_INVOKABLE QVariantList exportFormats(const QString &kind) const;  // [{id, label, suffix, fileName, encrypted}]
    // As senhas esperam a escolha do arquivo aqui, em memória protegida, e não no QML
    Q_INVOKABLE void prepareExport(const QString &kind, const QString &format, const QString &masterPassword, const QString &filePassword);
    Q_INVOKABLE void exportPrepared(const QString &path);
    Q_INVOKABLE void discardExport() { m_prepared = {}; }
    void exportTo(const QString &kind, const QString &format, const QString &path, const Passphrase &masterPassword, const Passphrase &filePassword);
    Q_INVOKABLE void googleQr(const QString &masterPassword);           // emite googleQrReady

signals:
    void notify(const QString &message);
    void failed(const QString &title, const QString &message);
    void exportingChanged();
    void exported(const QString &message, const QStringList &warnings);
    void exportRefused(const QString &message);                          // senha mestra incorreta
    void googleQrReady(const QStringList &images, int skipped);
    void openRequested(const QString &path);
    void urlHasCredentials(const QString &host, const QString &cleanUrl);
    void warningsChanged();

private:
    void warn();
    void startExport(const QString &kind, const QString &format, const QString &path, std::shared_ptr<const Passphrase> master, std::shared_ptr<const Passphrase> file);
    void updateLock();
    void setExporting(bool on);
    Session *session(const QString &kind) const { return kind == QLatin1String("auth") ? m_auth : m_passwords; }

    Session *m_passwords, *m_auth;
    Importer *m_importer;
    Clipboard m_clipboard;
    AutoLock m_autoLock;
    QrProvider *m_qr;
    QPointer<QQmlEngine> m_engine;
    QPointer<QQuickWindow> m_window;
    struct { QString kind, format; std::shared_ptr<const Passphrase> master, file; } m_prepared;
    bool m_exporting = false, m_hardened = true, m_privateData = true, m_warned = false;
};
