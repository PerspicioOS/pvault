// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once
#include <QImage>
#include <QStringList>

// QR Codes pela biblioteca zxing-cpp
namespace QrCode {
QStringList read(const QImage &image);            // textos de todos os QR Codes encontrados
// Limites conferidos antes de decodificar: 32 MiB, 8192 pixels de lado e 36 megapixels (uma captura
// de tela 8K cabe)
constexpr qint64 kMaxFile = 32ll << 20;
constexpr int kMaxSide = 8192;
constexpr qint64 kMaxPixels = 36'000'000;
constexpr int kMaxCodes = 16;                     // por imagem
QImage loadImage(const QString &path);            // PError se não abrir
QImage loadImage(const QByteArray &data);         // o mesmo, para a área de transferência
void checkSize(const QSize &size);
QImage create(const QString &text, int size = 480);
}
