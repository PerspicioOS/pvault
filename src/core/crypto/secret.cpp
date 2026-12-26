// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "secret.h"

#include <cstdlib>
#include <cstring>
#include <new>
#include <sodium.h>
#include <utility>

void initCrypto()
{
    if (sodium_init() < 0)
        std::abort(); // sem gerador aleatório confiável não há como continuar
}

void wipe(QByteArray &data)
{
    if (!data.isEmpty() && data.isDetached())
        sodium_memzero(data.data(), std::size_t(data.size()));
    data.clear();
}

void wipe(QString &text)
{
    if (!text.isEmpty() && text.isDetached())
        sodium_memzero(text.data(), std::size_t(text.size()) * sizeof(QChar));
    text.clear();
}

QByteArray randomBytes(int size)
{
    QByteArray out(size, Qt::Uninitialized);
    randombytes_buf(out.data(), std::size_t(size));
    return out;
}

SecureKey::SecureKey(std::size_t size)
{
    if (size == 0)
        return;
    m_data = static_cast<unsigned char *>(sodium_malloc(size));
    if (!m_data)
        throw std::bad_alloc();
    m_size = size;
    sodium_memzero(m_data, m_size);
}

SecureKey::SecureKey(const void *data, std::size_t size) : SecureKey(size)
{
    if (size)
        std::memcpy(m_data, data, size);
}

SecureKey SecureKey::take(QByteArray &data)
{
    const auto cleandata = qScopeGuard([&] { wipe(data); });
    return SecureKey(data.constData(), std::size_t(data.size()));
}

SecureKey::~SecureKey() { clear(); }

SecureKey::SecureKey(SecureKey &&other) noexcept
    : m_data(std::exchange(other.m_data, nullptr)), m_size(std::exchange(other.m_size, 0))
{
}

SecureKey &SecureKey::operator=(SecureKey &&other) noexcept
{
    if (this != &other) {
        clear();
        m_data = std::exchange(other.m_data, nullptr);
        m_size = std::exchange(other.m_size, 0);
    }
    return *this;
}

SecureKey::SecureKey(const SecureKey &other) : SecureKey(other.m_data, other.m_size) {}

SecureKey &SecureKey::operator=(const SecureKey &other)
{
    if (this != &other)
        *this = SecureKey(other);
    return *this;
}

bool SecureKey::equals(const SecureKey &other) const
{
    return m_size == other.m_size && (m_size == 0 || sodium_memcmp(m_data, other.m_data, m_size) == 0);
}

void SecureKey::clear()
{
    if (m_data)
        sodium_free(m_data); // zera antes de liberar
    m_data = nullptr;
    m_size = 0;
}

Passphrase::Passphrase(const QString &text)
{
    QByteArray utf8 = text.toUtf8();
    m_utf8 = SecureKey::take(utf8);
}
