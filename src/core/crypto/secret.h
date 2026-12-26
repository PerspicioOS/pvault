// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include <QByteArray>
#include <QString>
#include <cstddef>

// Memória para segredos.
//
// SecureKey guarda chaves em memória da libsodium: fora do swap quando o sistema permite (mlock),
// com páginas de guarda e zerada ao liberar. wipe() zera QByteArray e QString que não estejam
// compartilhados. O Qt e o motor QML podem fazer cópias internas que o PVault não alcança; veja
// docs/SEGURANCA.md.

void initCrypto();                 // chamada uma vez; encerra o programa se a libsodium falhar
void wipe(QByteArray &data);
void wipe(QString &text);
QByteArray randomBytes(int size);

class SecureKey
{
public:
    SecureKey() = default;
    explicit SecureKey(std::size_t size);
    SecureKey(const void *data, std::size_t size);
    static SecureKey take(QByteArray &data);   // copia e zera a origem
    ~SecureKey();
    SecureKey(SecureKey &&other) noexcept;
    SecureKey &operator=(SecureKey &&other) noexcept;
    SecureKey(const SecureKey &other);
    SecureKey &operator=(const SecureKey &other);

    bool isEmpty() const { return m_size == 0; }
    std::size_t size() const { return m_size; }
    const unsigned char *data() const { return m_data; }
    unsigned char *data() { return m_data; }
    // Visão sem cópia: só vale enquanto a chave existir
    QByteArray view() const { return QByteArray::fromRawData(reinterpret_cast<const char *>(m_data), qsizetype(m_size)); }
    bool equals(const SecureKey &other) const; // tempo constante
    void clear();

private:
    unsigned char *m_data = nullptr;
    std::size_t m_size = 0;
};

// Senha em UTF-8 na memória protegida. Recebe QString (que é o que o QML entrega) e zera a
// conversão intermediária. O texto de origem pertence ao chamador.
class Passphrase
{
public:
    Passphrase() = default;
    Passphrase(const QString &text); // implícito de propósito
    bool isEmpty() const { return m_utf8.isEmpty(); }
    QByteArray view() const { return m_utf8.view(); }

private:
    SecureKey m_utf8;
};
