// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "kdbx/kdbx.h"
#include "record.h"

#include <QHash>
#include <memory>

// Um cofre aberto: entradas, categorias (grupos do KDBX), favoritos, notas e 2FA sobre a árvore
// do documento. Não lê nem grava arquivos (veja VaultFile).
//
// Convenções no arquivo, para outros programas entenderem:
//   TOTP       atributo "otp" com otpauth:// (KeePassXC); lê também TimeOtp-* (KeePass 2) e
//              "TOTP Seed" (KeeTrayTOTP)
//   HOTP       HmacOtp-Secret-Base32 e HmacOtp-Counter (KeePass 2)
//   Favorito   etiqueta "Favorite"
//   Nota       CustomData "PVault.Type" = "note"
class Vault
{
public:
    enum class Kind { Login, Note };
    struct Entry {
        QString uid;                    // UUID em Base64, como no arquivo
        QString title, username, url;
        QString groupUid;
        Kind kind = Kind::Login;
        bool favorite = false, trashed = false, hasOtp = false;
        QDateTime modified;
    };
    struct Group {
        QString uid, name, path;        // path: "Trabalho / Servidores"
        int depth = 0, count = 0;
    };

    explicit Vault(std::shared_ptr<Kdbx::Document> document);
    static std::shared_ptr<Kdbx::Document> createDocument(const QString &name, const Kdbx::Kdf &kdf, Kdbx::Cipher cipher = Kdbx::Cipher::Aes256);
    const std::shared_ptr<Kdbx::Document> &document() const { return m_doc; }

    QString name() const;
    QList<Entry> entries() const;
    QList<Group> groups() const;                 // sem a raiz e sem a lixeira
    bool contains(const QString &uid) const { return m_index.contains(uid); }

    QString password(const QString &uid) const;
    QString notes(const QString &uid) const;
    std::optional<OtpAccount> otp(const QString &uid) const;
    Record record(const QString &uid) const;     // tudo, para mostrar, editar ou exportar
    QStringList attachments(const QString &uid) const;
    QList<Record> records() const;               // tudo menos a lixeira

    QString add(const Record &record, const QString &groupUid = {});
    // Troca título, usuário, senha, endereço, notas, favorito, 2FA e categoria; a versão anterior
    // vai para o histórico e os campos extras e anexos ficam como estão
    void update(const QString &uid, const Record &record, const QString &groupUid);
    void setFavorite(const QString &uid, bool favorite);
    void setHotpCounter(const QString &uid, quint64 counter);   // sem criar histórico
    void clearOtp(const QString &uid);
    void moveToTrash(const QString &uid);
    void restore(const QString &uid);
    void removeForever(const QString &uid);
    void emptyTrash();

    QString addGroup(const QString &name, const QString &parentUid = {});
    void renameGroup(const QString &uid, const QString &name);
    void removeGroup(const QString &uid);        // os itens passam para a raiz

    // Acrescenta os itens que ainda não existem; devolve quantos entraram
    int import(const QList<Record> &records, int *duplicates = nullptr);

private:
    struct Slot { XmlNode *entry; XmlNode *group; bool trashed; };
    void reindex();
    QString insert(const Record &record, const QString &groupUid);
    void erase(const QString &uid);
    void indexGroup(XmlNode *group, bool trashed, const QStringList &path);
    const Slot &slot(const QString &uid) const;
    XmlNode *groupNode(const QString &uid) const; // vazio: raiz
    XmlNode *meta() const { return m_doc->root->child(u"Meta"); }
    XmlNode *trash(bool create);
    void touch(XmlNode *entry);
    void pushHistory(XmlNode *entry);
    void applyRecord(XmlNode *entry, const Record &record);
    void writeOtp(XmlNode *entry, const std::optional<OtpAccount> &otp);
    XmlNode *root() const { return m_doc->root->child(u"Root")->child(u"Group"); }

    std::shared_ptr<Kdbx::Document> m_doc;
    QHash<QString, Slot> m_index;
    QHash<QString, XmlNode *> m_groups;
    QHash<const XmlNode *, QStringList> m_paths; // caminho de cada categoria
    QStringList m_order;                         // ordem do arquivo
    QString m_trashUid;
};
