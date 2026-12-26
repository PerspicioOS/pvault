// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "qrcode.h"
#include "../error.h"
#include "../safefile.h"

#include <QBuffer>
#include <QImageReader>
#include <QPainter>
#include <ZXing/BarcodeFormat.h>
#include <ZXing/BitMatrix.h>
#include <ZXing/MultiFormatWriter.h>
#include <ZXing/ReadBarcode.h>

using namespace Qt::StringLiterals;

namespace QrCode {

QStringList read(const QImage &source)
{
    QStringList out;
    if (source.isNull())
        return out;
    checkSize(source.size());
    // Fundo branco: capturas com transparência sairiam pretas
    QImage flat(source.size(), QImage::Format_RGB32);
    flat.fill(Qt::white);
    {
        QPainter p(&flat);
        p.drawImage(0, 0, source);
    }
    const QImage gray = flat.convertToFormat(QImage::Format_Grayscale8);
    const auto options = ZXing::ReaderOptions().setFormats(ZXing::BarcodeFormat::QRCode).setTryHarder(true).setTryRotate(true).setTryInvert(true).setMaxNumberOfSymbols(kMaxCodes);
    const ZXing::ImageView view(gray.constBits(), gray.width(), gray.height(), ZXing::ImageFormat::Lum, int(gray.bytesPerLine()));
    for (const auto &code : ZXing::ReadBarcodes(view, options))
        if (code.isValid())
            out += QString::fromStdString(code.text());
    return out;
}

void checkSize(const QSize &size)
{
    if (size.isEmpty() || size.width() > kMaxSide || size.height() > kMaxSide || qint64(size.width()) * size.height() > kMaxPixels)
        throw PError(PError::Invalid, u"A imagem é grande demais para procurar um QR Code. Recorte só a parte do código."_s);
}

QImage loadImage(const QByteArray &data)
{
    if (data.size() > kMaxFile)
        throw PError(PError::Invalid, u"A imagem é grande demais para procurar um QR Code. Recorte só a parte do código."_s);
    QBuffer buffer;
    buffer.setData(data);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer);
    reader.setDecideFormatFromContent(true);
    // Só formatos de pixels: SVG e outros vetoriais podem ser pequenos e custar muito
    static const QList<QByteArray> allowed = {"png", "jpeg", "jpg", "webp", "bmp", "gif", "ppm", "pbm", "pgm"};
    if (!allowed.contains(reader.format()))
        throw PError(PError::Invalid, u"Não foi possível abrir a imagem."_s);
    checkSize(reader.size()); // sem o tamanho no cabeçalho, também é recusada
    const QImage image = reader.read();
    if (image.isNull())
        throw PError(PError::Invalid, u"Não foi possível abrir a imagem."_s);
    checkSize(image.size());
    return image;
}

QImage loadImage(const QString &path) { return loadImage(SafeFile::readAll(path, kMaxFile)); }

QImage create(const QString &text, int size)
{
    const std::string utf8 = text.toStdString();
    const ZXing::BitMatrix m = ZXing::MultiFormatWriter(ZXing::BarcodeFormat::QRCode)
        .setEncoding(ZXing::CharacterSet::UTF8).setMargin(3).encode(utf8, 0, 0);
    // Módulos com número inteiro de pixels: nítido em qualquer leitor
    const int scale = qMax(1, size / m.width());
    QImage image(m.width() * scale, m.height() * scale, QImage::Format_RGB32);
    image.fill(Qt::white);
    QPainter p(&image);
    for (int y = 0; y < m.height(); ++y)
        for (int x = 0; x < m.width(); ++x)
            if (m.get(x, y))
                p.fillRect(x * scale, y * scale, scale, scale, Qt::black);
    return image;
}

}
