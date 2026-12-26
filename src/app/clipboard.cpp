// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "clipboard.h"
#include "core/crypto/secret.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>

using namespace Qt::StringLiterals;

struct Clipboard::Secret {
    QString text;
    bool expired = false;
    ~Secret() { wipe(text); }
};

namespace {
class SecretMimeData : public QMimeData
{
public:
    explicit SecretMimeData(std::shared_ptr<Clipboard::Secret> secret) : m_secret(std::move(secret)) {}
    QStringList formats() const override { return {u"text/plain;charset=utf-8"_s, u"text/plain"_s, u"x-kde-passwordManagerHint"_s}; }
    bool hasFormat(const QString &mime) const override { return formats().contains(mime); }

protected:
    QVariant retrieveData(const QString &mime, QMetaType type) const override
    {
        if (mime == "x-kde-passwordManagerHint"_L1)
            return QByteArray("secret");
        if (!mime.startsWith("text/plain"_L1))
            return {};
        const QString text = m_secret->expired ? QString() : m_secret->text;
        return type.id() == QMetaType::QString ? QVariant(text) : QVariant(text.toUtf8());
    }

private:
    std::shared_ptr<Clipboard::Secret> m_secret;
};
}

Clipboard::Clipboard(QObject *parent) : QObject(parent)
{
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &Clipboard::clear);
}

void Clipboard::copySecret(const QString &text, int seconds)
{
    clear();
    m_secret = std::make_shared<Secret>();
    m_secret->text = QString(text.constData(), text.size()); // cópia própria, para poder zerar
    m_mime = new SecretMimeData(m_secret);
    QGuiApplication::clipboard()->setMimeData(m_mime);
    m_timer.start(seconds * 1000);
}

void Clipboard::copyText(const QString &text)
{
    clear();
    QGuiApplication::clipboard()->setText(text);
}

void Clipboard::clear()
{
    m_timer.stop();
    if (!m_secret)
        return;
    m_secret->expired = true;
    wipe(m_secret->text);
    m_secret.reset();
    // Só se ainda for exatamente o que pusemos lá. Ser "nossa" não basta: um texto copiado depois
    // num campo do próprio PVault também é, e pertence à pessoa.
    QClipboard *c = qGuiApp ? QGuiApplication::clipboard() : nullptr;
    if (c && m_mime && c->mimeData() == m_mime)
        c->clear();
    m_mime = nullptr;
}
