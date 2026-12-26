// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once
#include <QByteArray>
namespace Gzip {
QByteArray compress(const QByteArray &data);
QByteArray decompress(const QByteArray &data, qint64 maxSize); // passa do limite: PError
}
