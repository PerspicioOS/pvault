// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "vault.h"

#include <QDateTime>
#include <functional>
#include <memory>

// Cofre em disco: abre, grava de forma atômica e mantém cópias de segurança cifradas.
//
// Toda mudança passa por três passos, para que a interface nunca espere pelo disco:
//   build()  faz a mudança numa cópia do documento, cifra e confere (não toca no disco)
//   write()  grava, com trava entre processos e detecção de alteração externa
//   adopt()  passa a valer no cofre aberto
// build() e write() são const e podem rodar em outra linha de execução. Após erro de persistência, o cofre
// aberto pode divergir do arquivo. Reabra para reconciliar. apply() junta os três.
class VaultFile
{
public:
    using Change = std::function<void(Vault &)>;
    struct Backup { QString path; QDateTime when; qint64 size = 0; };
    struct Candidate {
        std::shared_ptr<Vault> vault;
        SecureKey key;
        QByteArray data;            // arquivo cifrado, já conferido
        QByteArray before, hash;    // depois de write(): conteúdo anterior e hash do novo
    };

    // Demorados (derivação de chave): chamar fora da linha da interface
    static std::unique_ptr<VaultFile> create(const QString &path, const QString &backupDir, const QString &name,
                                             const Passphrase &password, const QByteArray &keyFile, const Kdbx::Kdf &kdf);
    static std::unique_ptr<VaultFile> open(const QString &path, const QString &backupDir,
                                           const Passphrase &password, const QByteArray &keyFile);

    const QString &path() const { return m_path; }
    const Vault &vault() const { return *m_vault; }
    std::shared_ptr<const Vault> snapshot() const { return m_vault; }
    const Kdbx::Header &header() const { return m_vault->document()->header; }
    // Outros usuários do computador conseguem ler o arquivo e não foi possível impedir
    bool exposed() const { return m_exposed; }

    Candidate build(const Change &change) const;
    Candidate buildPassword(const Passphrase &current, const QByteArray &keyFile, const Passphrase &next) const; // demorado
    void write(Candidate &candidate, bool backupFirst) const;
    void adopt(Candidate &candidate);
    void undo(const Candidate &written) const;      // devolve o conteúdo anterior, se ninguém mexeu depois

    void apply(const Change &change, bool backupFirst = false);
    // Registro persistente para completar os dois destinos na reabertura. kept fica falso.
    static void writeBoth(const VaultFile &a, Candidate &first, const VaultFile &b, Candidate &second, bool *kept);

    // Só a verificação da senha (para liberar exportações). Demorado.
    bool checkPassword(const Passphrase &password, const QByteArray &keyFile) const;
    void changePassword(const Passphrase &current, const QByteArray &keyFile, const Passphrase &next); // demorado
    // Guarda a versão de fora nos backups e grava a que está aberta por cima
    void writeKeepingMine(Candidate &candidate) const;
    void resolveKeepingMine(const Change &change);
    bool changedOnDisk() const;

    static QList<Backup> backups(const QString &backupDir, const QString &vaultPath);
    static QString backupCopy(const QString &file, const QString &backupDir, const QString &suffix = {});
    static QString backupData(const QByteArray &data, const QString &file, const QString &backupDir, const QString &suffix = {});
    static int removeBackups(const QString &backupDir, const QString &vaultPath, const QString &except = {});
    // Troca o cofre pelo backup, só depois de abri-lo por inteiro com a senha que ele tinha: um
    // backup danificado, adulterado ou de senha desconhecida nunca substitui o cofre atual. O
    // arquivo atual (mesmo danificado) vira backup antes. Demorado.
    static void restore(const QString &backup, const QString &path, const QString &backupDir,
                        const Passphrase &password, const QByteArray &keyFile);

    static QByteArray readAll(const QString &path, qint64 limit);
    static void writeAtomically(const QString &path, const QByteArray &data);

private:
    VaultFile() = default;
    Candidate seal(std::shared_ptr<Vault> vault, SecureKey key) const;
    static std::shared_ptr<Kdbx::Document> unlock(const QByteArray &data, const Passphrase &password, const QByteArray &keyFile, SecureKey *key);

    QString m_path, m_backupDir;
    std::shared_ptr<Vault> m_vault;
    SecureKey m_key;            // chave já derivada; a senha nunca é guardada
    QByteArray m_diskHash;      // SHA-256 do arquivo como foi lido ou gravado por último
    bool m_backedUp = false;    // já houve backup desde que o cofre foi aberto
    bool m_exposed = false;
};
