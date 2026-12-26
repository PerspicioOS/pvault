// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QByteArray>
#include <QString>

// Leitura e gravação de arquivos sensíveis.
//
// Toda gravação cria um arquivo novo só do usuário (0600) desde o primeiro byte, sincroniza e só
// então troca o nome. Onde o sistema de arquivos permite, o conteúdo é escrito num arquivo sem
// nome (O_TMPFILE): uma queda no meio não deixa sobra.
namespace SafeFile {

QByteArray readAll(const QString &path, qint64 limit);       // só arquivos comuns
QByteArray readStart(const QString &path, qint64 size);      // o começo, para examinar o tipo
QByteArray hash(const QByteArray &data);                     // SHA-256

struct Expected {
    enum Kind { Anything, Nothing, Content } kind = Anything;
    QByteArray sha256;
    static Expected any() { return {}; }
    static Expected nothing() { return {Nothing, {}}; }      // o arquivo não pode existir
    static Expected content(const QByteArray &h) { return {Content, h}; }
};
enum class Links {
    Follow,    // cofre alcançado por atalho: grava no destino e mantém o atalho
    Replace    // exportação: nunca escreve através de um atalho
};
// Content exige RENAME_EXCHANGE. Uncertain requer reconciliação após publicação.
void syncDirectory(const QString &folder);
void write(const QString &path, const QByteArray &data, const Expected &expected = Expected::any(), Links links = Links::Follow);

// Tira o acesso de grupo e outros. false: continuam podendo ler (outro dono, ou disco sem permissões)
bool makePrivate(const QString &path);
bool isPrivate(const QString &path);
bool sameFile(const QString &a, const QString &b);

// Exclusão mútua entre processos do PVault que gravam na mesma pasta (flock na própria pasta, sem
// deixar arquivos). Outros programas não a respeitam. Espera até 5 s; depois, PError(Io).
class DirectoryLock
{
public:
    explicit DirectoryLock(const QString &filePath);
    ~DirectoryLock();
    DirectoryLock(const DirectoryLock &) = delete;
    DirectoryLock &operator=(const DirectoryLock &) = delete;
    void sync() const;
    bool held() const { return m_held; }

private:
    int m_fd = -1;
    bool m_held = false;
};

}
