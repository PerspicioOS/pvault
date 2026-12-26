// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "csv.h"
#include "../crypto/secret.h"
#include <QScopeGuard>
#include "../error.h"

#include <QStringDecoder>

using namespace Qt::StringLiterals;

namespace Csv {

QString Table::value(const QStringList &row, QLatin1StringView column) const
{
    const qsizetype i = header.indexOf(column);
    return i >= 0 && i < row.size() ? row.at(i) : QString();
}

Table read(const QByteArray &data)
{
    QStringDecoder utf8(QStringDecoder::Utf8);
    QString text = utf8(data);
    const auto clearText = qScopeGuard([&] { wipe(text); });
    if (utf8.hasError() || text.contains(QChar(0)))
        throw PError(PError::Invalid, u"O arquivo CSV não está em UTF-8."_s);
    Table out;
    QStringList row;
    QString field;
    const auto clearPartial = qScopeGuard([&] {
        wipe(field);
        if (row.isDetached())
            for (auto &cell : row)
                wipe(cell);
    });
    int line = 1, rowLine = 1;
    bool any = false;                                // a linha tem algum caractere
    enum { Start, Plain, Quoted, Closed } state = Start;
    const auto broken = [&](const QString &why) { throw PError(PError::Invalid, u"O arquivo CSV está inconsistente na linha %1: %2. Nada foi importado."_s.arg(rowLine).arg(why)); };
    const auto endField = [&] {
        if (row.size() >= kMaxColumns)
            broken(u"colunas demais"_s);
        row += field;
        field.clear();
        state = Start;
    };
    const auto endRow = [&] {
        endField();
        if (any) {
            if (out.header.isEmpty()) {
                for (QString &h : row)
                    h = h.trimmed().toLower();
                QStringList named = row;
                named.removeAll(QString());
                if (named.removeDuplicates() > 0)
                    broken(u"há colunas com o mesmo nome"_s);
                out.header = row;
            } else {
                if (row.size() != out.header.size())
                    broken(u"são %1 colunas, e o cabeçalho tem %2"_s.arg(row.size()).arg(out.header.size()));
                if (out.rows.size() >= kMaxRows)
                    throw PError(PError::Invalid, u"O arquivo tem itens demais para importar (o limite é %1)."_s.arg(kMaxRows));
                out.rows += row;
            }
        }
        row.clear();
        any = false;
        rowLine = line;
    };
    for (qsizetype i = 0; i < text.size(); ++i) {
        const QChar c = text.at(i);
        if (c == u'\n')
            ++line;
        if (state == Quoted) {
            if (c != u'"') field += c;
            else if (i + 1 < text.size() && text.at(i + 1) == u'"') { field += c; ++i; }
            else state = Closed;
        } else if (c == u',') {
            endField();
            any = true;
        } else if (c == u'\n') {
            endRow();
        } else if (c == u'\r') {
            if (i + 1 >= text.size() || text.at(i + 1) != u'\n')
                endRow();
        } else if (state == Closed) {
            broken(u"há texto depois das aspas"_s);
        } else if (c == u'"') {
            if (state != Start)
                broken(u"há aspas soltas no meio de um campo"_s);
            state = Quoted;
            any = true;
        } else {
            field += c;
            state = Plain;
            any = true;
        }
        if (field.size() > kMaxCell)
            broken(u"um campo é grande demais"_s);
    }
    if (state == Quoted)
        broken(u"faltam aspas para fechar um campo"_s);
    if (any)
        endRow();
    if (out.header.isEmpty())
        throw PError(PError::Invalid, u"O arquivo CSV está vazio."_s);
    return out;
}

int formulaCells(const QByteArray &csv)
{
    int n = 0;
    for (const QStringList &row : read(csv).rows)
        for (const QString &cell : row)
            n += !cell.isEmpty() && u"=+-@\t\r"_s.contains(cell.at(0));
    return n;
}

QByteArray write(const QStringList &header, const QList<QStringList> &rows, bool quoteAll, const char *eol)
{
    QByteArray out;
    auto partial = qScopeGuard([&] { wipe(out); });
    const auto line = [&](const QStringList &cells) {
        for (qsizetype i = 0; i < cells.size(); ++i) {
            QString c = cells.at(i);
            if (quoteAll || c.contains(u'"') || c.contains(u',') || c.contains(u'\n') || c.contains(u'\r') || c != c.trimmed())
                c = u'"' + c.replace(u'"', "\"\""_L1) + u'"';
            auto bytes = c.toUtf8();
            const auto clearBytes = qScopeGuard([&] { wipe(bytes); });
            if (i)
                out += ',';
            out += bytes;
        }
        out += eol;
    };
    line(header);
    for (const QStringList &r : rows)
        line(r);
    partial.dismiss();
    return out;
}

}
