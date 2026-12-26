// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "../crypto/secret.h"
#include "../record.h"

#include <QByteArray>
#include <QList>
#include <QStringList>

// Importação e exportação. O formato é reconhecido pelo conteúdo, nunca só pela extensão.
// Lista completa, versões e o que foi testado: docs/FORMATOS.md
namespace Transfer {

// Limites da importação. São bem maiores do que qualquer cofre pessoal; servem para que um arquivo
// malfeito ou malicioso seja recusado em vez de travar o programa.
constexpr qint64 kMaxFile = 64ll << 20;
constexpr int kMaxRecords = 50'000;
constexpr int kMaxFields = 500;            // campos extras por item
constexpr int kMaxText = 1 << 20;          // caracteres por texto
constexpr int kMaxJsonDepth = 40;
constexpr int kMaxGroupDepth = 8;

enum class Format {
    Kdbx, KeePassXcCsv,
    BitwardenJson, BitwardenEncrypted, BitwardenCsv,
    ProtonPassJson, ProtonPassCsv,
    FirefoxCsv, ChromeCsv,
    ProtonAuthenticator, ProtonAuthenticatorEncrypted,
    Aegis, AegisEncrypted,
    TwoFas, TwoFasEncrypted,
    EnteEncrypted, OtpAuthList,          // o texto simples do Ente é uma lista de otpauth://
    GoogleMigration
};

struct Source {
    ~Source() { wipe(data); }
    Format format = Format::Kdbx;
    QString label;                       // nome para a pessoa
    bool needsPassword = false;
    QByteArray data;                     // já fora do ZIP, quando era um
};

struct Result {
    QList<Record> records;
    QStringList warnings;                // o que ficou de fora e por quê
};

Source detect(const QByteArray &data);   // PError(Unsupported) explica o que fazer
Source fromQrTexts(const QStringList &texts);
Result read(const Source &source, const Passphrase &password = {}, const QByteArray &keyFile = {}); // com senha é demorado

struct ExportFormat {
    QString id, label, suffix, fileName;
    bool encrypted = false;
    bool forPasswords = true;            // cofre de senhas ou de autenticação
};
QList<ExportFormat> exportFormats(bool passwords);
QByteArray write(const QString &id, const QList<Record> &records, const Passphrase &password, QStringList *warnings);

}
