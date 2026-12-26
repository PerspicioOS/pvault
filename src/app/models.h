// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "session.h"

#include <QAbstractListModel>
#include <QSet>
#include <QTimer>

// Itens do cofre de senhas, filtrados e em ordem alfabética. Não contém senhas.
class EntryModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(Session *session READ session WRITE setSession NOTIFY filterChanged)
    Q_PROPERTY(QString section READ section WRITE setSection NOTIFY filterChanged) // all, favorites, notes, trash ou o UUID da categoria
    Q_PROPERTY(QString search READ search WRITE setSearch NOTIFY filterChanged)
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    enum Role { Uid = Qt::UserRole + 1, Title, Subtitle, Note, Favorite, HasOtp };
    using QAbstractListModel::QAbstractListModel;
    Session *session() const { return m_session; }
    void setSession(Session *s);
    QString section() const { return m_section; }
    void setSection(const QString &s);
    QString search() const { return m_search; }
    void setSearch(const QString &s);
    int count() const { return int(m_items.size()); }

    int rowCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : count(); }
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    Q_INVOKABLE int indexOf(const QString &uid) const;
    Q_INVOKABLE QString uidAt(int row) const { return m_items.value(row).uid; }

signals:
    void filterChanged();
    void countChanged();

private:
    void rebuild();
    QPointer<Session> m_session;
    QString m_section = QStringLiteral("all"), m_search;
    QList<Vault::Entry> m_items;
};

// Contas do cofre de autenticação com o código do momento. Só trabalha (uma vez por segundo)
// enquanto a página está visível.
class OtpModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(Session *session READ session WRITE setSession NOTIFY filterChanged)
    Q_PROPERTY(QString search READ search WRITE setSearch NOTIFY filterChanged)
    Q_PROPERTY(bool active READ active WRITE setActive NOTIFY filterChanged)
    Q_PROPERTY(QString only READ only WRITE setOnly NOTIFY filterChanged) // um único item (2FA junto da senha)
    Q_PROPERTY(int count READ count NOTIFY countChanged)

public:
    enum Role { Uid = Qt::UserRole + 1, Issuer, Account, Code, SecondsLeft, Period, IsCounter, Favorite, Group };
    explicit OtpModel(QObject *parent = nullptr);
    Session *session() const { return m_session; }
    void setSession(Session *s);
    QString search() const { return m_search; }
    void setSearch(const QString &s);
    QString only() const { return m_only; }
    void setOnly(const QString &uid);
    bool active() const { return m_active; }
    void setActive(bool on);
    int count() const { return int(m_items.size()); }

    int rowCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : count(); }
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override;
    // Código sem espaços, para copiar. HOTP sem código gerado: vazio.
    Q_INVOKABLE QString code(const QString &uid) const;
    Q_INVOKABLE void nextCounter(const QString &uid);   // HOTP: gera o próximo e grava o contador

signals:
    void filterChanged();
    void countChanged();

private:
    struct Item { QString uid, group; OtpAccount account; bool favorite; };
    void rebuild();
    void tick();
    QString codeOf(const Item &item) const;
    QPointer<Session> m_session;
    QString m_search, m_only;
    QList<Item> m_items;
    QSet<QString> m_generating;                         // HOTP esperando a gravação do contador
    QHash<QString, QString> m_generated;                // HOTP já gerados nesta sessão
    QTimer m_timer;
    bool m_active = false;
};
