// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "xmlnode.h"
#include "../error.h"

#include <QXmlStreamReader>
#include <QXmlStreamWriter>
#include <algorithm>

using namespace Qt::StringLiterals;

namespace {
constexpr int kMaxDepth = 256;
constexpr qsizetype kMaxNodes = 20'000'000;

[[noreturn]] void malformed()
{
    throw PError(PError::Corrupted, u"O conteúdo do cofre está malformado."_s);
}
}

XmlNode *XmlNode::child(QStringView childName) const
{
    for (const auto &c : children)
        if (c->name == childName)
            return c.get();
    return nullptr;
}

QString XmlNode::childText(QStringView childName) const
{
    const XmlNode *c = child(childName);
    return c ? c->text : QString();
}

std::vector<XmlNode *> XmlNode::all(QStringView childName) const
{
    std::vector<XmlNode *> out;
    for (const auto &c : children)
        if (c->name == childName)
            out.push_back(c.get());
    return out;
}

XmlNode *XmlNode::add(const QString &childName, const QString &value)
{
    children.push_back(std::make_unique<XmlNode>(childName, value));
    return children.back().get();
}

XmlNode *XmlNode::insertAfterLast(QStringView sibling, std::unique_ptr<XmlNode> node)
{
    XmlNode *raw = node.get();
    const auto last = std::find_if(children.rbegin(), children.rend(), [&](const auto &c) { return c->name == sibling; });
    if (last == children.rend())
        children.push_back(std::move(node));
    else
        children.insert(last.base(), std::move(node));
    return raw;
}

XmlNode *XmlNode::ensure(const QString &childName)
{
    if (XmlNode *c = child(childName))
        return c;
    return add(childName);
}

void XmlNode::setChildText(const QString &childName, const QString &value)
{
    XmlNode *c = ensure(childName);
    wipe(c->text);
    c->text = KdbxXml::sanitized(value);
}

std::unique_ptr<XmlNode> XmlNode::take(XmlNode *node)
{
    const auto it = std::find_if(children.begin(), children.end(), [&](const auto &c) { return c.get() == node; });
    if (it == children.end())
        return nullptr;
    auto out = std::move(*it);
    children.erase(it);
    return out;
}

std::unique_ptr<XmlNode> XmlNode::clone() const
{
    auto out = std::make_unique<XmlNode>(name);
    out->attributes = attributes;
    out->text = QString(text.constData(), text.size()); // cópia própria, para poder ser zerada
    out->isProtected = isProtected;
    out->children.reserve(children.size());
    for (const auto &c : children)
        out->children.push_back(c->clone());
    return out;
}

bool XmlNode::equals(const XmlNode &o) const
{
    if (name != o.name || text != o.text || isProtected != o.isProtected || attributes != o.attributes || children.size() != o.children.size())
        return false;
    for (std::size_t i = 0; i < children.size(); ++i)
        if (!children[i]->equals(*o.children[i]))
            return false;
    return true;
}

namespace KdbxXml {

QString sanitized(const QString &text)
{
    const auto bad = [&](qsizetype i) {
        const QChar c = text.at(i);
        if (c.isHighSurrogate())
            return i + 1 >= text.size() || !text.at(i + 1).isLowSurrogate();
        if (c.isLowSurrogate())
            return i == 0 || !text.at(i - 1).isHighSurrogate();
        const ushort u = c.unicode();
        return (u < 0x20 && u != '\t' && u != '\n') || u == 0xFFFE || u == 0xFFFF;
    };
    qsizetype i = 0;
    while (i < text.size() && !bad(i))
        ++i;
    if (i == text.size())
        return text;
    QString out;
    out.reserve(text.size());
    for (i = 0; i < text.size(); ++i) {
        if (text.at(i) == u'\r')
            out += u'\n';
        else if (!bad(i))
            out += text.at(i);
        if (text.at(i) == u'\r' && i + 1 < text.size() && text.at(i + 1) == u'\n')
            ++i;
    }
    return out;
}

std::unique_ptr<XmlNode> read(const QByteArray &xml, Crypto::StreamCipher &inner)
{
    QXmlStreamReader reader(xml);
    std::unique_ptr<XmlNode> root;
    std::vector<XmlNode *> stack;
    qsizetype count = 0;
    while (!reader.atEnd()) {
        switch (reader.readNext()) {
        case QXmlStreamReader::DTD:
        case QXmlStreamReader::EntityReference:
            malformed(); // o KDBX não usa DTD; recusar evita expansão de entidades
        case QXmlStreamReader::StartElement: {
            if (int(stack.size()) >= kMaxDepth || ++count > kMaxNodes)
                malformed();
            auto node = std::make_unique<XmlNode>(reader.name().toString());
            for (const QXmlStreamAttribute &a : reader.attributes()) {
                if (a.name() == "Protected"_L1)
                    node->isProtected = a.value().compare("true"_L1, Qt::CaseInsensitive) == 0;
                else
                    node->attributes.append({a.name().toString(), a.value().toString()});
            }
            XmlNode *raw = node.get();
            if (stack.empty())
                root = std::move(node);
            else
                stack.back()->children.push_back(std::move(node));
            stack.push_back(raw);
            break;
        }
        case QXmlStreamReader::Characters:
            if (!stack.empty())
                stack.back()->text += reader.text();
            break;
        case QXmlStreamReader::EndElement: {
            XmlNode *node = stack.back();
            stack.pop_back();
            if (!node->children.empty()) {
                node->text.clear(); // só espaço de formatação
            } else if (node->isProtected) {
                QByteArray plain = inner.process(QByteArray::fromBase64(node->text.toLatin1()));
                node->text = sanitized(QString::fromUtf8(plain));
                wipe(plain);
            } else {
                node->text = sanitized(node->text);
            }
            break;
        }
        default:
            break;
        }
    }
    if (reader.hasError() || !root || !stack.empty())
        malformed();
    return root;
}

static void writeNode(QXmlStreamWriter &w, const XmlNode &n, Crypto::StreamCipher &inner)
{
    w.writeStartElement(n.name);
    for (const auto &a : n.attributes)
        w.writeAttribute(a.first, a.second);
    if (n.isProtected)
        w.writeAttribute(u"Protected"_s, u"True"_s);
    if (!n.children.empty()) {
        for (const auto &c : n.children)
            writeNode(w, *c, inner);
    } else if (n.isProtected) {
        QByteArray plain = sanitized(n.text).toUtf8();
        w.writeCharacters(QString::fromLatin1(inner.process(plain).toBase64()));
        wipe(plain);
    } else if (!n.text.isEmpty()) {
        w.writeCharacters(sanitized(n.text));
    }
    w.writeEndElement();
}

static qsizetype weight(const XmlNode &n)
{
    qsizetype w = 2 * n.name.size() + 64 + n.text.size() * 6;
    for (const auto &c : n.children)
        w += weight(*c);
    return w;
}

QByteArray write(const XmlNode &root, Crypto::StreamCipher &inner)
{
    QByteArray out;
    out.reserve(weight(root)); // de uma vez: realocações deixariam cópias não zeradas
    QXmlStreamWriter w(&out);
    w.writeStartDocument(u"1.0"_s, true);
    writeNode(w, root, inner);
    w.writeEndDocument();
    if (w.hasError())
        throw PError(PError::Generic, u"Não foi possível montar o conteúdo do cofre."_s);
    return out;
}

}
