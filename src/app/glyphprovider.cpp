// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "glyphprovider.h"

#include <QBuffer>
#include <QHash>
#include <QImageReader>

using namespace Qt::StringLiterals;

namespace {
struct Glyph { const char *stroke; const char *fill = ""; };

const QHash<QString, Glyph> &glyphs()
{
    static const QHash<QString, Glyph> table = {
        {u"back"_s, {"M15 5l-7 7 7 7"}},
        {u"up"_s, {"M12 19V5.5 M6 11.5l6-6 6 6"}},
        {u"download"_s, {"M12 4v11 M7.5 10.5L12 15l4.5-4.5 M5 19.5h14"}},
        {u"more"_s, {"", "M5 10.2a1.8 1.8 0 1 0 0 3.6a1.8 1.8 0 1 0 0-3.6z M12 10.2a1.8 1.8 0 1 0 0 3.6a1.8 1.8 0 1 0 0-3.6z M19 10.2a1.8 1.8 0 1 0 0 3.6a1.8 1.8 0 1 0 0-3.6z"}},
        {u"close"_s, {"M6 6l12 12 M18 6L6 18"}},
        {u"check"_s, {"M5 12.5l4.5 4.5L19 7.5"}},
        {u"trash"_s, {"M5 7h14 M9.5 7V4.5h5V7 M7 7l1 13h8l1-13"}},
        {u"folder"_s, {"M3.5 7a1.5 1.5 0 0 1 1.5-1.5h4.5l2 2H19a1.5 1.5 0 0 1 1.5 1.5v8A1.5 1.5 0 0 1 19 18.5H5A1.5 1.5 0 0 1 3.5 17z"}},
        {u"info"_s, {"M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17z M12 11v5.5 M12 7.8v.4"}},
        {u"adjust"_s, {"M4 7h9 M17 7h3 M4 17h3 M11 17h9 M15 4.5v5 M9 14.5v5"}},
        {u"theme"_s, {"M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17z", "M12 3.5a8.5 8.5 0 0 1 0 17z"}},
        {u"globe"_s, {"M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 1 0 0-17z M3.8 12h16.4 M12 3.5c2.6 2.4 3.8 5.2 3.8 8.5s-1.2 6.1-3.8 8.5c-2.6-2.4-3.8-5.2-3.8-8.5s1.2-6.1 3.8-8.5z"}},
        {u"document"_s, {"M6.5 3.5h7.5l4 4v13h-11.5z M14 3.5v4h4 M9.5 12h5.5 M9.5 15.5h5.5"}},
        {u"key"_s, {"M8 10.2a4.3 4.3 0 1 0 0 8.6a4.3 4.3 0 1 0 0-8.6z M11.2 11.4L19.5 4 M16 7.2l2.6 2.8 M13.4 9.5l2 2.2"}},
        {u"star"_s, {"M12 4l2.5 5.1 5.6.8-4 3.9.9 5.6-5-2.7-5 2.7.9-5.6-4-3.9 5.6-.8z"}},
        {u"star-on"_s, {"M12 4l2.5 5.1 5.6.8-4 3.9.9 5.6-5-2.7-5 2.7.9-5.6-4-3.9 5.6-.8z", "M12 4l2.5 5.1 5.6.8-4 3.9.9 5.6-5-2.7-5 2.7.9-5.6-4-3.9 5.6-.8z"}},
        {u"note"_s, {"M5.5 4.5h13v10l-5 5h-8z M18.500 14.500h-5v5 M9 9h6 M9 12.500h3"}},
        {u"code"_s, {"M12 4.5a8 8 0 1 0 0 16a8 8 0 1 0 0-16z M12 8.500v4l2.600 1.800 M9.500 2.800h5"}},
        {u"lock"_s, {"M6 10.500h12v9H6z M8.500 10.500V8a3.500 3.500 0 0 1 7 0v2.500 M12 14.200v1.800"}},
        {u"unlock"_s, {"M6 10.500h12v9H6z M8.500 10.500V8a3.500 3.500 0 0 1 6.800-1.200 M12 14.200v1.800"}},
        {u"add"_s, {"M12 5v14 M5 12h14"}},
        {u"copy"_s, {"M9 9h10.500v10.500H9z M15 9V4.500H4.500V15H9"}},
        {u"eye"_s, {"M3 12c2.200-4 5.200-6 9-6s6.800 2 9 6c-2.200 4-5.200 6-9 6s-6.800-2-9-6z M12 9.300a2.700 2.700 0 1 0 0 5.400a2.700 2.700 0 1 0 0-5.400z"}},
        {u"eye-off"_s, {"M3 12c2.200-4 5.200-6 9-6s6.800 2 9 6c-2.200 4-5.200 6-9 6s-6.800-2-9-6z M4.500 19.500l15-15"}},
        {u"dice"_s, {"M5 5h14v14H5z M9 9h.4 M14.800 9h.4 M12 12h.1 M9 15h.4 M14.800 15h.4"}},
        {u"edit"_s, {"M5 19l1-4L16.500 4.500l3 3L9 18z M14 7l3 3"}},
        {u"refresh"_s, {"M19.500 12a7.500 7.500 0 1 1-2.200-5.300 M19.500 4v4h-4"}},
        {u"qr"_s, {"M4.500 4.500h5.500v5.500H4.500z M14 4.500h5.500v5.500H14z M4.500 14h5.500v5.500H4.500z M14 14h2 M19.500 14v2 M14 19.500h2 M19.500 19.500h-.4 M16.800 16.800h.4"}},
        {u"shield"_s, {"M12 3.500l7 2.500v5.500c0 4.300-2.800 7.300-7 9-4.200-1.700-7-4.700-7-9V6z M9 12l2.200 2.200L15.200 10"}},
    };
    return table;
}
}

QImage GlyphProvider::requestImage(const QString &id, QSize *size, const QSize &requestedSize)
{
    const Glyph g = glyphs().value(id.section(u'/', 0, 0), {"M6 6h12v12H6z"});
    const QByteArray color = '#' + id.section(u'/', 1, 1).toLatin1().left(6);
    QByteArray svg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'>";
    if (*g.fill)
        svg += "<path d='" + QByteArray(g.fill) + "' fill='" + color + "'/>";
    if (*g.stroke)
        svg += "<path d='" + QByteArray(g.stroke) + "' fill='none' stroke='" + color
             + "' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'/>";
    svg += "</svg>";
    QBuffer buffer;
    buffer.setData(svg);
    buffer.open(QIODevice::ReadOnly);
    QImageReader reader(&buffer, "svg");
    const int side = requestedSize.width() > 0 ? requestedSize.width() : 24;
    reader.setScaledSize({side, side});
    const QImage image = reader.read();
    if (size)
        *size = image.size();
    return image;
}
