// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "gzip.h"
#include "crypto/secret.h"
#include "error.h"

#include <QtEndian>
#include <utility>
#include <zlib.h>

namespace Gzip {

QByteArray compress(const QByteArray &data)
{
    z_stream s{};
    if (deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        throw PError(PError::Generic, QStringLiteral("Falha ao compactar os dados."));
    QByteArray out(qsizetype(deflateBound(&s, uLong(data.size()))) + 32, Qt::Uninitialized);
    s.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data.constData()));
    s.avail_in = uInt(data.size());
    s.next_out = reinterpret_cast<Bytef *>(out.data());
    s.avail_out = uInt(out.size());
    const int rc = deflate(&s, Z_FINISH);
    out.resize(qsizetype(s.total_out));
    deflateEnd(&s);
    if (rc != Z_STREAM_END)
        throw PError(PError::Generic, QStringLiteral("Falha ao compactar os dados."));
    return out;
}

QByteArray decompress(const QByteArray &data, qint64 maxSize)
{
    z_stream s{};
    if (inflateInit2(&s, 15 + 16) != Z_OK)
        throw PError(PError::Generic, QStringLiteral("Falha ao descompactar os dados."));
    s.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(data.constData()));
    s.avail_in = uInt(data.size());
    // Reserva pelo tamanho que o próprio gzip informa: crescer aos poucos deixaria cópias do
    // conteúdo decifrado em memória já liberada
    QByteArray out;
    if (data.size() >= 18)
        out.reserve(qMin<qint64>(qFromLittleEndian<quint32>(data.constData() + data.size() - 4), maxSize));
    QByteArray chunk(256 * 1024, Qt::Uninitialized);
    int rc = Z_OK;
    while (rc == Z_OK) {
        s.next_out = reinterpret_cast<Bytef *>(chunk.data());
        s.avail_out = uInt(chunk.size());
        rc = inflate(&s, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END)
            break;
        const qsizetype n = chunk.size() - qsizetype(s.avail_out);
        if (out.size() + n > maxSize) {
            rc = Z_MEM_ERROR;
            break;
        }
        if (out.size() + n > out.capacity()) {
            QByteArray larger;
            larger.reserve(qMin<qint64>(maxSize, (out.size() + n) * 2));
            larger.append(out);
            wipe(out);
            out = std::move(larger);
        }
        out.append(chunk.constData(), n);
        if (rc == Z_OK && n == 0 && s.avail_in == 0)
            break; // terminou antes do fim do fluxo
    }
    const bool trailing = rc == Z_STREAM_END && s.avail_in != 0;
    inflateEnd(&s);
    wipe(chunk);
    if (rc != Z_STREAM_END || trailing) {
        wipe(out);
        throw PError(PError::Corrupted, QStringLiteral("O conteúdo compactado está danificado ou é grande demais."));
    }
    return out;
}

}
