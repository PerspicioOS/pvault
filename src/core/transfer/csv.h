// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once
#include <QByteArray>
#include <QHash>
#include <QList>
#include <QStringList>

// CSV da RFC 4180, com cabeçalho
namespace Csv {
struct Table {
    QStringList header;              // minúsculas, sem espaços nas pontas
    QList<QStringList> rows;
    QString value(const QStringList &row, QLatin1StringView column) const;
    bool has(QLatin1StringView column) const { return header.contains(column); }
};
constexpr int kMaxColumns = 64;
constexpr int kMaxRows = 50'000;
constexpr int kMaxCell = 1 << 20;
// PError, com o número da linha e nunca o conteúdo, se não for UTF-8, se alguma linha tiver uma
// quantidade de colunas diferente do cabeçalho, se as aspas forem inconsistentes, se houver colunas
// repetidas ou se passar dos limites. Uma linha torta colocaria a senha no campo errado.
Table read(const QByteArray &data);
// Células que um editor de planilhas trataria como fórmula (começam com = + - @ ou tabulação)
int formulaCells(const QByteArray &csv);
QByteArray write(const QStringList &header, const QList<QStringList> &rows, bool quoteAll = false, const char *eol = "\n");
}
