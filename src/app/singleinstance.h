// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QList>
#include <QObject>
#include <QString>

class QLocalServer;
class QLocalSocket;

// Uma só janela do PVault por usuário: abrir de novo traz a janela existente para a frente e
// entrega o pedido a ela (mesmo padrão do PText e do PMedia).
//
// A conversa é por um soquete local em $XDG_RUNTIME_DIR, só do próprio usuário. Passa por ele
// apenas o caminho de um arquivo a abrir, nunca o conteúdo ou uma senha.
class SingleInstance : public QObject
{
    Q_OBJECT

public:
    explicit SingleInstance(QObject *parent = nullptr);
    ~SingleInstance() override;

    static QString socketPath();
    // Entrega o pedido a um PVault aberto. Devolve false se não houver nenhum.
    static bool sendToRunning(const QString &path);
    // false: outro PVault já atende. Só quem tem a trava (que some sozinha com o processo) pode apagar
    // um soquete que sobrou de uma falha; assim um PVault nunca toma o lugar de outro que está vivo.
    bool listen();

signals:
    void requested(const QString &path);

private:
    void onConnection();
    QLocalServer *m_server = nullptr;
    QList<QLocalSocket *> m_clients;
    int m_lock = -1;
};
