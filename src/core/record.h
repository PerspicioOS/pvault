// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "crypto/secret.h"
#include "otp/otp.h"

#include <QDateTime>
#include <QList>
#include <QStringList>
#include <optional>

// Item fora do cofre: o que os formatos de importação produzem e os de exportação recebem
struct Record
{
    enum Kind { Login, Note, Otp };
    struct Field { QString name, value; bool secret = false; ~Field() { wipe(value); } };

    Kind kind = Login;
    QString title, username, password, url, notes;
    QStringList group;                 // caminho da categoria
    bool favorite = false;
    std::optional<OtpAccount> otp;
    QList<Field> fields;               // campos extras (cartões, identidades, campos próprios)
    QDateTime created, modified;

    // A última cópia zera; enquanto outra existir, os textos são compartilhados
    ~Record() { wipe(password); wipe(notes); }
};
