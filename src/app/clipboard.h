// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QMimeData>
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <memory>

// Cópia de segredos com prazo. O conteúdo é entregue sob demanda por um QMimeData próprio: quando o
// prazo acaba, a área de transferência é limpa se ainda for nossa e o texto guardado é zerado, de
// modo que, mesmo se o compositor ignorar a limpeza (janela sem foco no Wayland), não há mais o que
// colar. Também leva a marca do KDE para o histórico (Klipper) não guardar a senha.
class Clipboard : public QObject
{
    Q_OBJECT
public:
    explicit Clipboard(QObject *parent = nullptr);
    ~Clipboard() override { clear(); }
    void copySecret(const QString &text, int seconds);
    void copyText(const QString &text);     // sem prazo (usuário, endereço)
    bool holdsSecret() const { return bool(m_secret); }
    void clear();                            // só mexe no que o PVault copiou

    struct Secret;

private:
    std::shared_ptr<Secret> m_secret;
    QPointer<QMimeData> m_mime;             // o que entregamos à área de transferência
    QTimer m_timer;
};
