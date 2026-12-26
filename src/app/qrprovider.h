// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QMutex>
#include <QHash>
#include <QQuickImageProvider>

// QR Codes gerados só na memória. O endereço da imagem é um número sem significado, para que o
// segredo não apareça em propriedades do QML, no cache de imagens por URL nem em mensagens de erro.
class QrProvider : public QQuickImageProvider
{
public:
    QrProvider() : QQuickImageProvider(QQuickImageProvider::Image) {}
    QString add(const QString &text);
    void clear();
    QImage requestImage(const QString &id, QSize *size, const QSize &requestedSize) override;

private:
    QMutex m_mutex;
    QHash<QString, QString> m_texts;
    int m_next = 0;
};
