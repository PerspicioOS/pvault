// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

#include "../crypto/crypto.h"

#include <QList>
#include <QPair>
#include <QString>
#include <memory>
#include <vector>

// Árvore do XML interno do KDBX. O cofre é editado diretamente nela, de modo que tudo o que outros
// programas gravaram (ícones, anexos, digitação automática, dados de complementos, elementos que
// o PVault nem conhece) continua no arquivo ao salvar.
struct XmlNode
{
    QString name;
    QList<QPair<QString, QString>> attributes;
    QString text;
    bool isProtected = false;   // valor cifrado com o fluxo interno do KDBX
    std::vector<std::unique_ptr<XmlNode>> children;

    explicit XmlNode(const QString &elementName = {}, const QString &value = {}) : name(elementName), text(value) {}
    ~XmlNode() { wipe(text); }
    XmlNode(const XmlNode &) = delete;
    XmlNode &operator=(const XmlNode &) = delete;

    XmlNode *child(QStringView childName) const;
    QString childText(QStringView childName) const;
    std::vector<XmlNode *> all(QStringView childName) const;
    XmlNode *add(const QString &childName, const QString &value = {});
    XmlNode *insertAfterLast(QStringView sibling, std::unique_ptr<XmlNode> node); // sem irmão: no fim
    XmlNode *ensure(const QString &childName);                                   // acha ou cria
    void setChildText(const QString &childName, const QString &value);
    std::unique_ptr<XmlNode> take(XmlNode *node);
    std::unique_ptr<XmlNode> clone() const;
    bool equals(const XmlNode &other) const;
};

namespace KdbxXml {
std::unique_ptr<XmlNode> read(const QByteArray &xml, Crypto::StreamCipher &inner);
QByteArray write(const XmlNode &root, Crypto::StreamCipher &inner);
// Tira o que o XML não aceita (caracteres de controle) e normaliza as quebras de linha
QString sanitized(const QString &text);
}
