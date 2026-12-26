// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "core/vaultfile.h"

#include <QObject>
#include <QPointer>
#include <QQmlEngine>
#include <QVariantMap>
#include <functional>
#include <memory>

// Um dos dois cofres do aplicativo (senhas ou autenticação) visto pela interface.
//
// Tudo o que deriva chave, cifra ou toca no disco roda fora da linha da interface, uma operação de
// cada vez e na ordem pedida. O cofre visível só muda depois de a gravação dar certo. Bloquear
// espera a gravação em andamento terminar (milissegundos). A senha mestra nunca é guardada: só a
// chave derivada, dentro do VaultFile.
class Session : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Criado pelo App")

    Q_PROPERTY(QString kind READ kind CONSTANT)                 // passwords, auth
    Q_PROPERTY(QString state READ state NOTIFY stateChanged)    // none, locked, unlocked
    Q_PROPERTY(bool unlocked READ unlocked NOTIFY stateChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(bool saving READ saving NOTIFY savingChanged)    // há mudanças a caminho do disco
    Q_PROPERTY(QString displayPath READ displayPath NOTIFY stateChanged)
    Q_PROPERTY(bool usesDefault READ usesDefault NOTIFY stateChanged) // arquivo padrão em ~/.local/share/pvault
    Q_PROPERTY(QString keyFile READ keyFileName NOTIFY stateChanged)
    Q_PROPERTY(QString error READ error NOTIFY errorChanged)    // da última tentativa de abrir
    Q_PROPERTY(bool damaged READ damaged NOTIFY errorChanged)   // oferecer os backups
    Q_PROPERTY(int revision READ revision NOTIFY changed)
    Q_PROPERTY(QVariantList groups READ groups NOTIFY changed)   // [{uid, name, path, depth, count}]
    Q_PROPERTY(QVariantList removed READ removed NOTIFY changed) // itens na lixeira: [{id, text, detail}]
    Q_PROPERTY(QString protection READ protection NOTIFY changed)

public:
    Session(const QString &kind, const QString &defaultPath, const QString &backupDir, QObject *parent = nullptr);
    ~Session() override;

    QString kind() const { return m_kind; }
    QString state() const;
    bool unlocked() const { return bool(m_file); }
    bool busy() const { return m_busy; }
    bool saving() const { return m_changes > 0; }
    bool asking() const { return bool(m_pending); }             // parado, à espera de resolveConflict()
    bool working() const { return m_running || !m_ops.isEmpty(); }
    bool exposed() const { return m_file && m_file->exposed(); }
    QString path() const { return m_path; }
    QString displayPath() const;
    bool usesDefault() const { return m_path == m_defaultPath; }
    QString keyFileName() const;
    QString error() const { return m_error; }
    bool damaged() const { return m_damaged; }
    int revision() const { return m_revision; }
    QString protection() const;
    QVariantList groups() const;
    QVariantList removed() const;
    const Vault *vault() const { return m_file ? &m_file->vault() : nullptr; }
    std::shared_ptr<const Vault> snapshot() const { return m_file ? m_file->snapshot() : nullptr; }
    const QList<Vault::Entry> &entries() const { return m_entries; }

    // Outro cofre que não pode usar o mesmo arquivo
    void setOther(Session *other) { m_other = other; }

    // Senha muito fraca: nada é feito e sai weakPassword(), até vir com confirmed
    Q_INVOKABLE void create(const QString &password, bool confirmed = false);
    // Cofre que exige recursos fora do comum: sai demanding(), até vir com confirmed
    Q_INVOKABLE void unlock(const QString &password, bool confirmed = false);
    void unlockQuietly(std::shared_ptr<const Passphrase> password); // senha errada não vira mensagem
    Q_INVOKABLE void lock();
    Q_INVOKABLE bool useFile(const QString &path);              // cofre KDBX existente; true: vai conferir e trocar
    Q_INVOKABLE void useDefault();                              // volta ao arquivo padrão
    Q_INVOKABLE void setKeyFile(const QString &path);           // vazio: sem arquivo-chave
    Q_INVOKABLE void changePassword(const QString &current, const QString &next, bool removeBackups = false, bool confirmed = false);
    // false: nem começou (a mensagem já saiu)
    bool checkPassword(std::shared_ptr<const Passphrase> password, std::function<void(bool)> done);

    Q_INVOKABLE QVariantMap entry(const QString &uid) const;    // sem a senha nem valores protegidos
    Q_INVOKABLE QString password(const QString &uid) const;
    Q_INVOKABLE QString fieldValue(const QString &uid, int index) const;
    // uid vazio: novo. true: os dados são válidos e vão ser gravados; depois sai saved() ou failed()
    Q_INVOKABLE bool save(const QVariantMap &values);
    Q_INVOKABLE bool saveOtp(const QVariantMap &values);        // na dúvida sai otpDoubt(), até vir com "confirmed"
    Q_INVOKABLE void setFavorite(const QString &uid, bool on);
    Q_INVOKABLE void moveToTrash(const QString &uid);
    Q_INVOKABLE void restore(const QString &uid);
    Q_INVOKABLE void removeForever(const QString &uid);
    Q_INVOKABLE void emptyTrash();
    Q_INVOKABLE void addGroup(const QString &name);             // emite groupAdded()
    Q_INVOKABLE void renameGroup(const QString &uid, const QString &name);
    Q_INVOKABLE void removeGroup(const QString &uid);

    Q_INVOKABLE QVariantList backups() const;                   // [{path, when, size}]
    // Só troca o cofre depois de abrir o backup com a senha dele; termina bloqueado e emite restored()
    Q_INVOKABLE void restoreBackup(const QString &path, const QString &password, bool confirmed = false);
    Q_INVOKABLE void resolveConflict(bool keepMine);

    // Põe uma mudança na fila; done(false) quando não deu (a mensagem já foi emitida). "what" roda em
    // outra linha de execução. Devolve false se o cofre estiver bloqueado.
    using Change = VaultFile::Change;
    bool change(Change what, bool backupFirst = false, std::function<void(bool)> done = {});
    // Uma falha após a publicação do registro exige reabertura dos dois cofres
    static void changeBoth(Session *first, Change a, Session *second, Change b, const QString &title, std::function<void(bool)> done);

signals:
    void stateChanged();
    void busyChanged();
    void savingChanged();
    void idle();                                                // nada rodando nem na fila
    void errorChanged();
    void changed();
    void saved(const QString &uid);
    void failed(const QString &title, const QString &message);
    void conflict();
    void notify(const QString &message);
    void groupAdded(const QString &uid);
    void weakPassword();
    void demanding(const QString &message);
    void otpDoubt(const QString &message);
    void restored();
    void passwordAccepted(std::shared_ptr<const Passphrase> password); // só com "desbloquear juntos" ligado

private:
    using Secret = std::shared_ptr<const Passphrase>;
    struct Outcome;
    struct Op {
        std::function<void(Outcome &)> work;                    // em outra linha de execução
        std::function<void(Outcome &)> done;                    // de volta na interface
        bool heavy = false;
    };
    static void execute(const std::function<void(Outcome &)> &work, Outcome &out);
    bool run(std::function<void(Outcome &)> work, std::function<void(Outcome &)> done); // uma por vez
    void next();
    void settle();
    void setBusy(bool on);
    void countChange(int n);
    void reserve(bool on);
    void open(Secret password, bool quiet, bool confirmed);
    void adopt(Outcome &out);
    void lockNow();
    void setError(const QString &text, bool damaged = false);
    void refresh();
    SecureKey keyFileContent() const;                          // PError se não der para ler

    QString m_kind, m_defaultPath, m_backupDir, m_path, m_keyFile, m_error;
    std::shared_ptr<VaultFile> m_file;
    QList<Vault::Entry> m_entries;
    QList<Op> m_ops;
    Change m_pending;                                           // mudança que esbarrou num conflito
    std::function<void(bool)> m_pendingDone;
    QPointer<Session> m_other;
    quint64 m_lockEpoch = 0;
    int m_revision = 0, m_changes = 0;
    bool m_running = false, m_busy = false, m_damaged = false, m_lockWhenDone = false;
};
