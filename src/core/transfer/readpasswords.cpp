// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include <QScopeGuard>
#include "common.h"
#include "csv.h"
#include "../kdbx/kdbx.h"
#include "../vault.h"

#include <QUrl>

using namespace Qt::StringLiterals;

namespace Transfer {
namespace {

QString hostOf(const QString &url)
{
    const QString host = QUrl(url).host();
    return host.startsWith("www."_L1) ? host.mid(4) : host;
}

struct Counters {
    int trashed = 0, passkeys = 0, attachments = 0, converted = 0, aliases = 0;
    void report(QStringList &w) const
    {
        if (converted) w += counted(converted, u"1 cartão, identidade ou item especial entrou como nota segura, com os dados em campos."_s, u"%1 cartões, identidades ou itens especiais entraram como notas seguras, com os dados em campos."_s);
        if (aliases) w += counted(aliases, u"1 apelido de e-mail entrou como item com o endereço no campo de usuário."_s, u"%1 apelidos de e-mail entraram como itens com o endereço no campo de usuário."_s);
        if (trashed) w += counted(trashed, u"1 item que estava na lixeira não foi importado."_s, u"%1 itens que estavam na lixeira não foram importados."_s);
        if (passkeys) w += counted(passkeys, u"1 chave de acesso (passkey) não pode ser importada. Continue usando o aplicativo de origem para ela."_s, u"%1 chaves de acesso (passkeys) não podem ser importadas. Continue usando o aplicativo de origem para elas."_s);
        if (attachments) w += counted(attachments, u"1 anexo não foi importado."_s, u"%1 anexos não foram importados."_s);
    }
};

// Nomes legíveis para os campos de cartões e identidades do Bitwarden e do Proton Pass
QString fieldName(const QString &key)
{
    static const QHash<QString, QString> names = {
        {u"cardholderName"_s, u"Nome no cartão"_s}, {u"brand"_s, u"Bandeira"_s}, {u"number"_s, u"Número"_s},
        {u"expMonth"_s, u"Mês de validade"_s}, {u"expYear"_s, u"Ano de validade"_s}, {u"code"_s, u"Código de segurança"_s},
        {u"verificationNumber"_s, u"Código de segurança"_s}, {u"expirationDate"_s, u"Validade"_s}, {u"pin"_s, u"PIN"_s},
        {u"fullName"_s, u"Nome completo"_s}, {u"firstName"_s, u"Nome"_s}, {u"middleName"_s, u"Nome do meio"_s}, {u"lastName"_s, u"Sobrenome"_s},
        {u"email"_s, u"E-mail"_s}, {u"phone"_s, u"Telefone"_s}, {u"phoneNumber"_s, u"Telefone"_s}, {u"birthdate"_s, u"Nascimento"_s},
        {u"city"_s, u"Cidade"_s}, {u"state"_s, u"Estado"_s}, {u"stateOrProvince"_s, u"Estado"_s}, {u"country"_s, u"País"_s}, {u"countryOrRegion"_s, u"País"_s},
        {u"postalCode"_s, u"CEP"_s}, {u"zipOrPostalCode"_s, u"CEP"_s}, {u"address1"_s, u"Endereço"_s}, {u"streetAddress"_s, u"Endereço"_s},
        {u"company"_s, u"Empresa"_s}, {u"username"_s, u"Usuário"_s}, {u"password"_s, u"Senha"_s}, {u"passportNumber"_s, u"Passaporte"_s},
        {u"licenseNumber"_s, u"Habilitação"_s}, {u"privateKey"_s, u"Chave privada"_s}, {u"publicKey"_s, u"Chave pública"_s},
        {u"keyFingerprint"_s, u"Impressão digital da chave"_s}, {u"ssid"_s, u"Rede"_s}};
    return names.value(key, key);
}
bool isSecretKey(const QString &key)
{
    static const QStringList keys = {u"number"_s, u"code"_s, u"verificationNumber"_s, u"pin"_s, u"password"_s, u"privateKey"_s,
                                     u"ssn"_s, u"socialSecurityNumber"_s, u"accountNumber"_s};
    return keys.contains(key);
}

// ---------- Bitwarden ----------

Result bitwarden(const QByteArray &data)
{
    const QJsonObject root = parseObject(data);
    if (!root.value("items"_L1).isArray())
        malformed();
    QHash<QString, QString> folders;
    for (const auto &list : {root.value("folders"_L1).toArray(), root.value("collections"_L1).toArray()})
        for (const QJsonValue &f : list)
            folders.insert(f["id"_L1].toString(), f["name"_L1].toString());
    Result out;
    Counters n;
    for (const QJsonValue &item : root.value("items"_L1).toArray()) {
        const QJsonObject o = item.toObject();
        if (!o.value("deletedDate"_L1).toString().isEmpty()) {
            ++n.trashed;
            continue;
        }
        Record r;
        r.title = text(o.value("name"_L1));
        r.notes = text(o.value("notes"_L1));
        r.favorite = o.value("favorite"_L1).toBool();
        r.created = QDateTime::fromString(o.value("creationDate"_L1).toString(), Qt::ISODate);
        r.modified = QDateTime::fromString(o.value("revisionDate"_L1).toString(), Qt::ISODate);
        QString folder = folders.value(o.value("folderId"_L1).toString());
        if (folder.isEmpty())
            folder = folders.value(o.value("collectionIds"_L1).toArray().first().toString());
        r.group = folder.split(u'/', Qt::SkipEmptyParts);
        const int type = o.value("type"_L1).toInt();
        if (type == 1) {
            const QJsonObject login = o.value("login"_L1).toObject();
            r.username = text(login.value("username"_L1));
            r.password = text(login.value("password"_L1));
            int i = 0;
            for (const QJsonValue &u : login.value("uris"_L1).toArray()) {
                const QString uri = text(u["uri"_L1]);
                if (r.url.isEmpty()) r.url = uri;
                else addField(r, u"Endereço %1"_s.arg(++i + 1), uri);
            }
            attachOtp(r, text(login.value("totp"_L1)), out.warnings);
            n.passkeys += int(login.value("fido2Credentials"_L1).toArray().size());
        } else {
            r.kind = Record::Note;
            if (type != 2) {
                ++n.converted;
                for (const char *key : {"card", "identity", "sshKey", "bankAccount", "driversLicense", "passport"}) {
                    const QJsonObject details = o.value(QLatin1StringView(key)).toObject();
                    for (auto it = details.begin(); it != details.end(); ++it)
                        addField(r, fieldName(it.key()), text(it.value()), isSecretKey(it.key()));
                }
            }
        }
        for (const QJsonValue &f : o.value("fields"_L1).toArray())
            if (f["type"_L1].toInt() != 3) // 3: ligado a outro campo, sem valor próprio
                addField(r, text(f["name"_L1]), text(f["value"_L1]), f["type"_L1].toInt() == 1);
        n.attachments += int(o.value("attachments"_L1).toArray().size());
        out.records += r;
    }
    n.report(out.warnings);
    return out;
}

Result bitwardenCsv(const Csv::Table &t)
{
    Result out;
    for (const QStringList &row : t.rows) {
        Record r;
        r.title = t.value(row, "name"_L1);
        r.notes = t.value(row, "notes"_L1);
        r.group = t.value(row, "folder"_L1).split(u'/', Qt::SkipEmptyParts);
        r.favorite = !t.value(row, "favorite"_L1).isEmpty() && t.value(row, "favorite"_L1) != "0"_L1;
        if (t.value(row, "type"_L1) == "note"_L1) {
            r.kind = Record::Note;
        } else {
            r.username = t.value(row, "login_username"_L1);
            r.password = t.value(row, "login_password"_L1);
            const QStringList uris = t.value(row, "login_uri"_L1).split(u',', Qt::SkipEmptyParts);
            r.url = uris.value(0);
            for (int i = 1; i < uris.size(); ++i)
                addField(r, u"Endereço %1"_s.arg(i + 1), uris.at(i));
            attachOtp(r, t.value(row, "login_totp"_L1), out.warnings);
        }
        for (const QString &line : t.value(row, "fields"_L1).split(u'\n', Qt::SkipEmptyParts)) {
            const qsizetype at = line.lastIndexOf(": "_L1);
            if (at > 0)
                addField(r, line.left(at), line.mid(at + 2));
        }
        out.records += r;
    }
    return out;
}

// ---------- Proton Pass ----------

void protonFields(Record &r, const QJsonArray &fields, QStringList &warnings)
{
    for (const QJsonValue &f : fields) {
        const QString name = text(f["fieldName"_L1]), type = f["type"_L1].toString();
        const QJsonObject d = f["data"_L1].toObject();
        if (type == "totp"_L1) {
            const QString uri = text(d.value("totpUri"_L1));
            if (!r.otp && r.kind == Record::Login)
                attachOtp(r, uri, warnings);
            else
                addField(r, name, uri, true);
        } else {
            addField(r, name, text(d.contains("content"_L1) ? d.value("content"_L1) : d.value("timestamp"_L1)), type == "hidden"_L1);
        }
    }
}

// Cartões, identidades, Wi-Fi…: cada valor vira um campo
void protonContent(Record &r, const QJsonObject &content, QStringList &warnings)
{
    for (auto it = content.begin(); it != content.end(); ++it) {
        if (it->isArray()) {
            for (const QJsonValue &v : it->toArray()) {
                if (v["sectionFields"_L1].isArray())
                    protonFields(r, v["sectionFields"_L1].toArray(), warnings);
                else if (v.isObject())
                    protonFields(r, {v}, warnings);
            }
        } else if (it.key() != "cardType"_L1 && it.key() != "note"_L1) {
            addField(r, fieldName(it.key()), text(it.value()), isSecretKey(it.key()));
        }
    }
}

void protonLogin(Record &r, const QString &email, const QString &user)
{
    r.username = user.isEmpty() ? email : user;
    if (!user.isEmpty() && user != email)
        addField(r, u"E-mail"_s, email);
}

Result protonPass(const QByteArray &data)
{
    const QJsonObject root = parseObject(data);
    if (root.value("encrypted"_L1).toBool() || !root.value("vaults"_L1).isObject())
        malformed();
    Result out;
    Counters n;
    for (const QJsonValue &vault : root.value("vaults"_L1).toObject()) {
        QHash<QString, QPair<QString, QString>> folders; // id → (nome, pai)
        for (const QJsonValue &f : vault["folders"_L1].toArray())
            folders.insert(f["folderId"_L1].toString(), {f["name"_L1].toString(), f["parentFolderId"_L1].toString()});
        for (const QJsonValue &item : vault["items"_L1].toArray()) {
            if (item["state"_L1].toInt(1) != 1) {
                ++n.trashed;
                continue;
            }
            const QJsonObject d = item["data"_L1].toObject(), content = d.value("content"_L1).toObject();
            const QString type = d.value("type"_L1).toString();
            Record r;
            r.title = text(d.value("metadata"_L1)["name"_L1]);
            r.notes = text(d.value("metadata"_L1)["note"_L1]);
            r.favorite = item["pinned"_L1].toBool();
            r.created = QDateTime::fromSecsSinceEpoch(item["createTime"_L1].toInteger());
            r.modified = QDateTime::fromSecsSinceEpoch(item["modifyTime"_L1].toInteger());
            QString folder = item["folderId"_L1].toString();
            for (int depth = 0; depth < 8 && folders.contains(folder); ++depth) {
                r.group.prepend(folders.value(folder).first);
                folder = folders.value(folder).second;
            }
            r.group.prepend(vault["name"_L1].toString());
            if (type == "login"_L1) {
                // Até a versão 1.17 havia só "username", que guardava o e-mail
                const QString old = text(content.value("username"_L1));
                protonLogin(r, old.isEmpty() ? text(content.value("itemEmail"_L1)) : old, text(content.value("itemUsername"_L1)));
                r.password = text(content.value("password"_L1));
                QStringList urls;
                for (const QJsonValue &u : content.value("autofillUrls"_L1).toArray())
                    urls += text(u["url"_L1]);
                if (urls.isEmpty())
                    for (const QJsonValue &u : content.value("urls"_L1).toArray())
                        urls += text(u);
                r.url = urls.value(0);
                for (int i = 1; i < urls.size(); ++i)
                    addField(r, u"Endereço %1"_s.arg(i + 1), urls.at(i));
                attachOtp(r, text(content.value("totpUri"_L1)), out.warnings);
                n.passkeys += int(content.value("passkeys"_L1).toArray().size());
            } else if (type == "alias"_L1) {
                r.username = item["aliasEmail"_L1].toString();
                ++n.aliases;
            } else {
                r.kind = Record::Note;
                if (type != "note"_L1) {
                    ++n.converted;
                    protonContent(r, content, out.warnings);
                }
            }
            protonFields(r, d.value("extraFields"_L1).toArray(), out.warnings);
            n.attachments += int(item["files"_L1].toArray().size());
            out.records += r;
        }
    }
    n.report(out.warnings);
    return out;
}

Result protonPassCsv(const Csv::Table &t)
{
    Result out;
    Counters n;
    for (const QStringList &row : t.rows) {
        const QString type = t.value(row, "type"_L1);
        Record r;
        r.title = t.value(row, "name"_L1);
        r.notes = t.value(row, "note"_L1);
        if (const QString vault = t.value(row, "vault"_L1); !vault.isEmpty())
            r.group = {vault};
        r.created = QDateTime::fromSecsSinceEpoch(t.value(row, "createtime"_L1).toLongLong());
        r.modified = QDateTime::fromSecsSinceEpoch(t.value(row, "modifytime"_L1).toLongLong());
        if (type == "login"_L1 || type.isEmpty()) {
            protonLogin(r, t.value(row, "email"_L1), t.value(row, "username"_L1));
            r.password = t.value(row, "password"_L1);
            const QStringList urls = t.value(row, "url"_L1).split(", "_L1, Qt::SkipEmptyParts);
            r.url = urls.value(0);
            for (int i = 1; i < urls.size(); ++i)
                addField(r, u"Endereço %1"_s.arg(i + 1), urls.at(i));
            attachOtp(r, t.value(row, "totp"_L1), out.warnings);
        } else if (type == "alias"_L1) {
            r.username = t.value(row, "email"_L1);
            ++n.aliases;
        } else {
            r.kind = Record::Note;
            if (type != "note"_L1) { // o conteúdo vem como JSON na coluna da nota
                ++n.converted;
                QJsonObject content;
                try {
                    content = parseObject(r.notes.toUtf8());
                } catch (const PError &) {
                    // não era JSON: o texto fica como nota
                }
                if (!content.isEmpty()) {
                    r.notes = text(content.value("note"_L1));
                    protonContent(r, content, out.warnings);
                }
            }
        }
        out.records += r;
    }
    n.report(out.warnings);
    return out;
}

// ---------- Navegadores e KeePass ----------

Result browser(const Csv::Table &t, bool firefox)
{
    Result out;
    for (const QStringList &row : t.rows) {
        Record r;
        r.url = t.value(row, "url"_L1);
        if (firefox && r.url.startsWith("chrome://"_L1))
            continue; // registro interno da conta do Firefox
        r.username = t.value(row, "username"_L1);
        r.password = t.value(row, "password"_L1);
        r.title = t.value(row, "name"_L1);
        r.notes = t.value(row, "note"_L1);
        if (r.title.isEmpty())
            r.title = hostOf(r.url);
        if (firefox) {
            if (const qint64 ms = t.value(row, "timecreated"_L1).toLongLong()) r.created = QDateTime::fromMSecsSinceEpoch(ms);
            if (const qint64 ms = t.value(row, "timepasswordchanged"_L1).toLongLong()) r.modified = QDateTime::fromMSecsSinceEpoch(ms);
        }
        out.records += r;
    }
    return out;
}

Result keepassxcCsv(const Csv::Table &t)
{
    Result out;
    for (const QStringList &row : t.rows) {
        Record r;
        r.title = t.value(row, "title"_L1);
        r.username = t.value(row, "username"_L1);
        r.password = t.value(row, "password"_L1);
        r.url = t.value(row, "url"_L1);
        r.notes = t.value(row, "notes"_L1);
        r.group = t.value(row, "group"_L1).split(u'/', Qt::SkipEmptyParts).mid(1); // o primeiro é a raiz
        r.created = QDateTime::fromString(t.value(row, "created"_L1), Qt::ISODate);
        r.modified = QDateTime::fromString(t.value(row, "last modified"_L1), Qt::ISODate);
        attachOtp(r, t.value(row, "totp"_L1), out.warnings);
        out.records += r;
    }
    return out;
}

Result kdbx(const QByteArray &data, const Passphrase &password, const QByteArray &keyFile)
{
    const Kdbx::Header header = Kdbx::readHeader(data);
    const SecureKey key = Kdbx::transformKey(Kdbx::compositeKey(password, keyFile, !password.isEmpty() || keyFile.isEmpty()), header.kdf);
    const Vault vault(Kdbx::read(data, key));
    Result out;
    out.records = vault.records();
    int files = 0;
    for (const Vault::Entry &e : vault.entries())
        if (!e.trashed)
            files += int(vault.attachments(e.uid).size());
    if (files)
        out.warnings += counted(files, u"1 anexo não foi importado."_s, u"%1 anexos não foram importados."_s) + u" Para manter os anexos, abra este arquivo como cofre em vez de importar."_s;
    return out;
}

}

Result readPasswords(const Source &s, const Passphrase &password, const QByteArray &keyFile)
{
    switch (s.format) {
    case Format::Kdbx: return kdbx(s.data, password, keyFile);
    case Format::BitwardenJson: return bitwarden(s.data);
    case Format::BitwardenEncrypted: {
        const QJsonObject o = parseObject(s.data);
        const BitwardenKeys keys = bitwardenKeys(o, password);
        bitwardenDecrypt(o.value("encKeyValidation_DO_NOT_EDIT"_L1).toString(), keys);
        QByteArray plain = bitwardenDecrypt(o.value("data"_L1).toString(), keys);
        const auto clearPlain = qScopeGuard([&] { wipe(plain); });
        Result r = bitwarden(plain);
        wipe(plain);
        return r;
    }
    case Format::ProtonPassJson: return protonPass(s.data);
    case Format::BitwardenCsv: return bitwardenCsv(Csv::read(s.data));
    case Format::ProtonPassCsv: return protonPassCsv(Csv::read(s.data));
    case Format::FirefoxCsv: return browser(Csv::read(s.data), true);
    case Format::ChromeCsv: return browser(Csv::read(s.data), false);
    case Format::KeePassXcCsv: return keepassxcCsv(Csv::read(s.data));
    default: malformed();
    }
}

}
