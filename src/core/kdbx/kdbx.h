// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "xmlnode.h"

#include <QByteArray>
#include <QList>
#include <memory>

// Leitura e gravação do formato KDBX 4.x (KeePass 2, KeePassXC).
// Formato: https://keepass.info/help/kb/kdbx.html
namespace Kdbx {

constexpr qint64 kMaxFileSize = 256ll << 20;
constexpr qint64 kMaxPlainSize = 512ll << 20;

enum class Cipher { Aes256, ChaCha20 };
enum class KdfType { AesKdf, Argon2d, Argon2id };

struct Kdf {
    KdfType type = KdfType::Argon2id;
    QByteArray uuid;                 // o do arquivo (há dois para o AES-KDF)
    QByteArray salt;
    quint64 iterations = 3;          // no AES-KDF, as rodadas
    quint64 memoryBytes = 64ull << 20;
    quint32 parallelism = 2;
    quint32 version = 0x13;
    QByteArray secret, associatedData;

    static Kdf standard();           // Argon2id, 64 MiB, calibrado neste computador
    void renewSalt();
    QString description() const;
};

struct Header {
    quint16 minorVersion = 0;
    Cipher cipher = Cipher::Aes256;
    bool compressed = true;
    Kdf kdf;
    QByteArray publicCustomData;
};

struct Binary {
    quint8 flags = 0;
    QByteArray data;
    bool operator==(const Binary &o) const { return flags == o.flags && data == o.data; }
};

struct Document {
    Header header;
    QList<Binary> binaries;          // anexos; as entradas os citam pelo índice
    std::unique_ptr<XmlNode> root;   // <KeePassFile>

    Document() = default;
    ~Document();
    Document(const Document &) = delete;
    Document &operator=(const Document &) = delete;

    std::shared_ptr<Document> clone() const;
};

// Senha e/ou arquivo-chave → chave composta de 32 bytes
SecureKey compositeKey(const Passphrase &password, const QByteArray &keyFile, bool hasPassword = true);
QByteArray keyFileHash(const QByteArray &fileContent); // XML 1.0 e 2.0, 32 bytes, 64 hexadecimais ou qualquer arquivo
SecureKey transformKey(const SecureKey &composite, const Kdf &kdf); // demorado: fora da linha da interface

bool isKdbx(const QByteArray &file);
Header readHeader(const QByteArray &file);
std::shared_ptr<Document> read(const QByteArray &file, const SecureKey &transformedKey);
// Sementes, vetores e chave do fluxo interno são novos a cada gravação
QByteArray write(const Document &doc, const SecureKey &transformedKey);

}
