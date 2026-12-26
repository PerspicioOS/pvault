// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "error.h"

#include <QByteArray>
#include <QtEndian>

// Leitor de bytes com limites conferidos: passar do fim é sempre erro, nunca leitura inválida
class ByteReader
{
public:
    explicit ByteReader(const QByteArray &data, qsizetype pos = 0) : m_data(data), m_pos(pos) {}
    qsizetype pos() const { return m_pos; }
    qsizetype left() const { return m_data.size() - m_pos; }
    bool atEnd() const { return left() <= 0; }
    QByteArray take(quint64 n)
    {
        if (n > quint64(left()))
            throw PError(PError::Corrupted, QStringLiteral("O arquivo está incompleto ou danificado."));
        const QByteArray out = m_data.mid(m_pos, qsizetype(n));
        m_pos += qsizetype(n);
        return out;
    }
    template<typename T> T number() { return qFromLittleEndian<T>(take(sizeof(T)).constData()); }

private:
    QByteArray m_data;
    qsizetype m_pos;
};

template<typename T> inline QByteArray littleEndian(T value)
{
    QByteArray out(sizeof(T), Qt::Uninitialized);
    qToLittleEndian(value, out.data());
    return out;
}
