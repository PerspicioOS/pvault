// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "qrprovider.h"
#include "core/crypto/secret.h"
#include "core/otp/qrcode.h"

QString QrProvider::add(const QString &text)
{
    const QMutexLocker lock(&m_mutex);
    const QString id = QString::number(++m_next);
    m_texts.insert(id, text);
    return QStringLiteral("image://qr/") + id;
}

void QrProvider::clear()
{
    const QMutexLocker lock(&m_mutex);
    for (QString &t : m_texts)
        wipe(t);
    m_texts.clear();
}

QImage QrProvider::requestImage(const QString &id, QSize *size, const QSize &)
{
    QString text;
    {
        const QMutexLocker lock(&m_mutex);
        text = m_texts.value(id);
    }
    const QImage image = text.isEmpty() ? QImage(1, 1, QImage::Format_ARGB32_Premultiplied) : QrCode::create(text, 720);
    if (size)
        *size = image.size();
    return image;
}
