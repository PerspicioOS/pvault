// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "vault.h"
#include "error.h"

#include <QRegularExpression>
#include <QSet>
#include <QUrlQuery>
#include <QtEndian>

using namespace Qt::StringLiterals;

namespace {

const QString kFavorite = u"Favorite"_s;
const QString kTypeKey = u"PVault.Type"_s;
const QString kPreviousGroup = u"PVault.PreviousGroup"_s;
const QString kHotpFormat = u"PVault.HOTP"_s;    // "dígitos;algoritmo", quando não é 6;SHA1
const QString kNullUuid = u"AAAAAAAAAAAAAAAAAAAAAA=="_s;
const QStringList kStandard = {u"Title"_s, u"UserName"_s, u"Password"_s, u"URL"_s, u"Notes"_s};

QString newUuid() { return QString::fromLatin1(randomBytes(16).toBase64()); }

// KDBX 4: segundos desde 0001-01-01 UTC, inteiro de 64 bits em Base64
constexpr qint64 kEpochOffset = 62135596800;
QString toTime(const QDateTime &t)
{
    const qint64 v = qToLittleEndian<qint64>(t.toSecsSinceEpoch() + kEpochOffset);
    return QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(&v), 8).toBase64());
}
QDateTime fromTime(const QString &text)
{
    const QByteArray raw = QByteArray::fromBase64(text.toLatin1());
    if (raw.size() == 8 && !text.contains(u':'))
        return QDateTime::fromSecsSinceEpoch(qFromLittleEndian<qint64>(raw.constData()) - kEpochOffset);
    return QDateTime::fromString(text, Qt::ISODate);
}

XmlNode *stringNode(const XmlNode *entry, const QString &key)
{
    for (XmlNode *s : entry->all(u"String"))
        if (s->childText(u"Key") == key)
            return s;
    return nullptr;
}
QString getString(const XmlNode *entry, const QString &key)
{
    const XmlNode *s = stringNode(entry, key);
    return s ? s->childText(u"Value") : QString();
}
void setString(XmlNode *entry, const QString &key, const QString &value, bool secret = false)
{
    XmlNode *s = stringNode(entry, key);
    if (!s) {
        auto node = std::make_unique<XmlNode>(u"String"_s);
        node->add(u"Key"_s, key);
        node->add(u"Value"_s);
        s = entry->insertAfterLast(u"String", std::move(node));
        s->child(u"Value")->isProtected = secret;
    }
    s->setChildText(u"Value"_s, value);
    if (secret)
        s->child(u"Value")->isProtected = true;
}
void removeString(XmlNode *entry, const QString &key)
{
    if (XmlNode *s = stringNode(entry, key))
        entry->take(s);
}

QString customData(const XmlNode *entry, const QString &key)
{
    if (const XmlNode *cd = entry->child(u"CustomData"))
        for (const XmlNode *item : cd->all(u"Item"))
            if (item->childText(u"Key") == key)
                return item->childText(u"Value");
    return {};
}
void setCustomData(XmlNode *entry, const QString &key, const QString &value)
{
    XmlNode *cd = entry->child(u"CustomData");
    if (cd) {
        for (XmlNode *item : cd->all(u"Item")) {
            if (item->childText(u"Key") != key)
                continue;
            if (value.isEmpty())
                cd->take(item);
            else
                item->setChildText(u"Value"_s, value);
            return;
        }
    }
    if (value.isEmpty())
        return;
    if (!cd)
        cd = entry->add(u"CustomData"_s);
    XmlNode *item = cd->add(u"Item"_s);
    item->add(u"Key"_s, key);
    item->add(u"Value"_s, value);
}

QStringList tags(const XmlNode *entry)
{
    static const QRegularExpression separators(u"[;,]"_s);
    QStringList out = entry->childText(u"Tags").split(separators, Qt::SkipEmptyParts);
    for (QString &t : out)
        t = t.trimmed();
    return out;
}
bool isFavorite(const XmlNode *entry) { return tags(entry).contains(kFavorite, Qt::CaseInsensitive); }
void setFavoriteTag(XmlNode *entry, bool on)
{
    QStringList t = tags(entry);
    if (t.contains(kFavorite, Qt::CaseInsensitive) == on)
        return;
    if (on)
        t += kFavorite;
    else
        t.removeIf([](const QString &s) { return s.compare(kFavorite, Qt::CaseInsensitive) == 0; });
    entry->setChildText(u"Tags"_s, t.join(u';'));
}

void addTimes(XmlNode *node, const QDateTime &created, const QDateTime &modified)
{
    XmlNode *t = node->add(u"Times"_s);
    const QString now = toTime(QDateTime::currentDateTimeUtc());
    t->add(u"LastModificationTime"_s, modified.isValid() ? toTime(modified) : now);
    t->add(u"CreationTime"_s, created.isValid() ? toTime(created) : now);
    t->add(u"LastAccessTime"_s, now);
    t->add(u"ExpiryTime"_s, now);
    t->add(u"Expires"_s, u"False"_s);
    t->add(u"UsageCount"_s, u"0"_s);
    t->add(u"LocationChanged"_s, now);
}

std::unique_ptr<XmlNode> makeGroup(const QString &name, int icon)
{
    auto g = std::make_unique<XmlNode>(u"Group"_s);
    g->add(u"UUID"_s, newUuid());
    g->add(u"Name"_s, KdbxXml::sanitized(name));
    g->add(u"Notes"_s);
    g->add(u"IconID"_s, QString::number(icon));
    addTimes(g.get(), {}, {});
    g->add(u"IsExpanded"_s, u"True"_s);
    g->add(u"DefaultAutoTypeSequence"_s);
    g->add(u"EnableAutoType"_s, u"null"_s);
    g->add(u"EnableSearching"_s, u"null"_s);
    g->add(u"LastTopVisibleEntry"_s, kNullUuid);
    return g;
}

const QStringList kOtpKeys = {
    u"otp"_s, u"TOTP Seed"_s, u"TOTP Settings"_s,
    u"TimeOtp-Secret"_s, u"TimeOtp-Secret-Hex"_s, u"TimeOtp-Secret-Base32"_s, u"TimeOtp-Secret-Base64"_s,
    u"TimeOtp-Length"_s, u"TimeOtp-Period"_s, u"TimeOtp-Algorithm"_s,
    u"HmacOtp-Secret"_s, u"HmacOtp-Secret-Hex"_s, u"HmacOtp-Secret-Base32"_s, u"HmacOtp-Secret-Base64"_s, u"HmacOtp-Counter"_s};

// KeePass 2 aceita o segredo em quatro formas
QByteArray keepassSecret(const XmlNode *e, const QString &prefix)
{
    if (const QString v = getString(e, prefix + u"-Secret-Base32"_s); !v.isEmpty())
        return Base32::decode(v).value_or(QByteArray());
    if (const QString v = getString(e, prefix + u"-Secret-Hex"_s); !v.isEmpty())
        return QByteArray::fromHex(v.toLatin1());
    if (const QString v = getString(e, prefix + u"-Secret-Base64"_s); !v.isEmpty())
        return QByteArray::fromBase64(v.toLatin1());
    return getString(e, prefix + u"-Secret"_s).toUtf8();
}

std::optional<OtpAccount> readOtp(const XmlNode *e)
{
    OtpAccount a;
    try {
        const QString uri = getString(e, u"otp"_s);
        if (uri.contains("://"_L1)) {
            a = OtpAuth::parse(uri, OtpAccount::Digits::Compatible);
        } else if (uri.startsWith("key="_L1)) {             // KeeOtp: key=…&step=…&size=…
            const QUrlQuery q(uri);
            a.secret = Base32::decode(q.queryItemValue(u"key"_s, QUrl::FullyDecoded)).value_or(QByteArray());
            if (q.hasQueryItem(u"step"_s)) a.period = q.queryItemValue(u"step"_s).toInt();
            if (q.hasQueryItem(u"size"_s)) a.digits = q.queryItemValue(u"size"_s).toInt();
            a.algorithm = OtpAuth::algorithmFromName(q.queryItemValue(u"otpHashMode"_s));
        } else if (const QByteArray s = keepassSecret(e, u"TimeOtp"_s); !s.isEmpty()) {
            a.secret = s;
            if (const int n = getString(e, u"TimeOtp-Length"_s).toInt()) a.digits = n;
            if (const int n = getString(e, u"TimeOtp-Period"_s).toInt()) a.period = n;
            a.algorithm = OtpAuth::algorithmFromName(getString(e, u"TimeOtp-Algorithm"_s));
        } else if (const QByteArray s = keepassSecret(e, u"HmacOtp"_s); !s.isEmpty()) {
            a.type = OtpAccount::Hotp;
            a.secret = s;
            a.counter = getString(e, u"HmacOtp-Counter"_s).toULongLong();
            const QStringList format = customData(e, kHotpFormat).split(u';');
            if (format.size() == 2) {
                a.digits = format.at(0).toInt();
                a.algorithm = OtpAuth::algorithmFromName(format.at(1));
            }
        } else if (const QString seed = getString(e, u"TOTP Seed"_s); !seed.isEmpty()) { // KeeTrayTOTP
            a.secret = Base32::decode(seed).value_or(QByteArray());
            const QStringList settings = getString(e, u"TOTP Settings"_s).split(u';');
            if (settings.size() >= 2) {
                a.period = settings.at(0).toInt();
                if (settings.at(1) == "S"_L1) a.type = OtpAccount::Steam;
                else a.digits = settings.at(1).toInt();
            }
        } else {
            return std::nullopt;
        }
        // Na entrada, título e usuário valem mais do que o rótulo do endereço otpauth
        if (const QString t = getString(e, u"Title"_s); !t.isEmpty()) a.issuer = t;
        if (const QString u = getString(e, u"UserName"_s); !u.isEmpty()) a.account = u;
        a.validate(OtpAccount::Digits::Compatible); // o que já está no cofre continua funcionando
        return a;
    } catch (const PError &) {
        return std::nullopt; // valor de outro programa que não entendemos: fica intacto no arquivo
    }
}

bool noteOnly(const XmlNode *e)
{
    if (customData(e, kTypeKey) == "note"_L1)
        return true;
    return getString(e, u"UserName"_s).isEmpty() && getString(e, u"Password"_s).isEmpty() && getString(e, u"URL"_s).isEmpty()
        && !getString(e, u"Notes"_s).isEmpty() && !readOtp(e);
}

// Nome com que cada campo extra é gravado: sem vazios, repetidos ou reservados
QStringList fieldKeys(const Record &r)
{
    QSet<QString> used;
    QStringList out;
    for (const Record::Field &f : r.fields) {
        const QString base = f.name.trimmed().isEmpty() ? u"Campo"_s : KdbxXml::sanitized(f.name.trimmed());
        QString key = base;
        for (int n = 2; used.contains(key) || kStandard.contains(key) || kOtpKeys.contains(key); ++n)
            key = base + u" (%1)"_s.arg(n);
        used.insert(key);
        out += key;
    }
    return out;
}

[[noreturn]] void missing() { throw PError(PError::Generic, u"O item não existe mais no cofre."_s); }

}

Vault::Vault(std::shared_ptr<Kdbx::Document> document) : m_doc(std::move(document)) { reindex(); }

std::shared_ptr<Kdbx::Document> Vault::createDocument(const QString &name, const Kdbx::Kdf &kdf, Kdbx::Cipher cipher)
{
    auto doc = std::make_shared<Kdbx::Document>();
    doc->header.kdf = kdf;
    doc->header.cipher = cipher;
    doc->root = std::make_unique<XmlNode>(u"KeePassFile"_s);
    const QString now = toTime(QDateTime::currentDateTimeUtc());
    XmlNode *m = doc->root->add(u"Meta"_s);
    m->add(u"Generator"_s, u"PVault"_s);
    m->add(u"DatabaseName"_s, KdbxXml::sanitized(name));
    m->add(u"DatabaseNameChanged"_s, now);
    m->add(u"DatabaseDescription"_s);
    m->add(u"DatabaseDescriptionChanged"_s, now);
    m->add(u"DefaultUserName"_s);
    m->add(u"DefaultUserNameChanged"_s, now);
    m->add(u"MaintenanceHistoryDays"_s, u"365"_s);
    m->add(u"Color"_s);
    m->add(u"MasterKeyChanged"_s, now);
    m->add(u"MasterKeyChangeRec"_s, u"-1"_s);
    m->add(u"MasterKeyChangeForce"_s, u"-1"_s);
    XmlNode *p = m->add(u"MemoryProtection"_s);
    for (const QString &k : kStandard)
        p->add(u"Protect"_s + k, k == "Password"_L1 ? u"True"_s : u"False"_s);
    m->add(u"CustomIcons"_s);
    m->add(u"RecycleBinEnabled"_s, u"True"_s);
    m->add(u"RecycleBinUUID"_s, kNullUuid);
    m->add(u"RecycleBinChanged"_s, now);
    m->add(u"EntryTemplatesGroup"_s, kNullUuid);
    m->add(u"EntryTemplatesGroupChanged"_s, now);
    m->add(u"LastSelectedGroup"_s, kNullUuid);
    m->add(u"LastTopVisibleGroup"_s, kNullUuid);
    m->add(u"HistoryMaxItems"_s, u"10"_s);
    m->add(u"HistoryMaxSize"_s, u"6291456"_s);
    m->add(u"SettingsChanged"_s, now);
    m->add(u"CustomData"_s);
    XmlNode *r = doc->root->add(u"Root"_s);
    r->children.push_back(makeGroup(name, 48));
    r->add(u"DeletedObjects"_s);
    return doc;
}

void Vault::reindex()
{
    m_index.clear();
    m_groups.clear();
    m_order.clear();
    m_trashUid = meta()->childText(u"RecycleBinUUID");
    if (m_trashUid == kNullUuid)
        m_trashUid.clear();
    m_paths.clear();
    indexGroup(root(), false, {});
    if (!m_groups.contains(m_trashUid))
        m_trashUid.clear();
}

void Vault::indexGroup(XmlNode *group, bool trashed, const QStringList &path)
{
    const QString uid = group->childText(u"UUID");
    trashed = trashed || (!m_trashUid.isEmpty() && uid == m_trashUid);
    m_groups.insert(uid, group);
    if (!trashed)
        m_paths.insert(group, path);
    for (XmlNode *e : group->all(u"Entry")) {
        const QString id = e->childText(u"UUID");
        if (id.isEmpty() || m_index.contains(id))
            continue;
        m_index.insert(id, {e, group, trashed});
        m_order += id;
    }
    for (XmlNode *g : group->all(u"Group"))
        indexGroup(g, trashed, path + QStringList{g->childText(u"Name")});
}

const Vault::Slot &Vault::slot(const QString &uid) const
{
    const auto it = m_index.constFind(uid);
    if (it == m_index.constEnd())
        missing();
    return *it;
}

XmlNode *Vault::groupNode(const QString &uid) const
{
    if (uid.isEmpty())
        return root();
    XmlNode *g = m_groups.value(uid);
    return g ? g : root();
}

QString Vault::name() const
{
    const QString n = meta()->childText(u"DatabaseName");
    return n.isEmpty() ? root()->childText(u"Name") : n;
}

QList<Vault::Entry> Vault::entries() const
{
    QList<Entry> out;
    out.reserve(m_order.size());
    const QString rootUid = root()->childText(u"UUID");
    for (const QString &uid : m_order) {
        const Slot &s = m_index[uid];
        Entry e;
        e.uid = uid;
        e.title = getString(s.entry, u"Title"_s);
        e.username = getString(s.entry, u"UserName"_s);
        e.url = getString(s.entry, u"URL"_s);
        e.groupUid = s.group->childText(u"UUID");
        if (e.groupUid == rootUid)
            e.groupUid.clear();
        e.kind = noteOnly(s.entry) ? Kind::Note : Kind::Login;
        e.favorite = isFavorite(s.entry);
        e.trashed = s.trashed;
        e.hasOtp = readOtp(s.entry).has_value();
        if (const XmlNode *t = s.entry->child(u"Times"))
            e.modified = fromTime(t->childText(u"LastModificationTime"));
        out += e;
    }
    return out;
}

QList<Vault::Group> Vault::groups() const
{
    QList<Group> out;
    const auto walk = [&](const auto &self, const XmlNode *parent, const QString &prefix, int depth) -> void {
        for (const XmlNode *g : parent->all(u"Group")) {
            Group item;
            item.uid = g->childText(u"UUID");
            if (item.uid == m_trashUid)
                continue;
            item.name = g->childText(u"Name");
            item.path = prefix + item.name;
            item.depth = depth;
            item.count = int(g->all(u"Entry").size());
            out += item;
            self(self, g, item.path + u" / "_s, depth + 1);
        }
    };
    walk(walk, root(), {}, 0);
    return out;
}

QString Vault::password(const QString &uid) const { return getString(slot(uid).entry, u"Password"_s); }
QString Vault::notes(const QString &uid) const { return getString(slot(uid).entry, u"Notes"_s); }
std::optional<OtpAccount> Vault::otp(const QString &uid) const { return readOtp(slot(uid).entry); }

Record Vault::record(const QString &uid) const
{
    const Slot &s = slot(uid);
    Record r;
    r.kind = noteOnly(s.entry) ? Record::Note : Record::Login;
    r.title = getString(s.entry, u"Title"_s);
    r.username = getString(s.entry, u"UserName"_s);
    r.password = getString(s.entry, u"Password"_s);
    r.url = getString(s.entry, u"URL"_s);
    r.notes = getString(s.entry, u"Notes"_s);
    r.favorite = isFavorite(s.entry);
    r.otp = readOtp(s.entry);
    for (const XmlNode *n : s.entry->all(u"String")) {
        const QString key = n->childText(u"Key");
        // Um "otp" que não entendemos aparece como campo extra em vez de sumir
        if (kStandard.contains(key) || (r.otp && kOtpKeys.contains(key)))
            continue;
        const XmlNode *v = n->child(u"Value");
        r.fields += {key, v ? v->text : QString(), v && v->isProtected};
    }
    if (const XmlNode *t = s.entry->child(u"Times")) {
        r.created = fromTime(t->childText(u"CreationTime"));
        r.modified = fromTime(t->childText(u"LastModificationTime"));
    }
    r.group = m_paths.value(s.group);
    return r;
}

QStringList Vault::attachments(const QString &uid) const
{
    QStringList out;
    for (const XmlNode *b : slot(uid).entry->all(u"Binary"))
        out += b->childText(u"Key");
    return out;
}

QList<Record> Vault::records() const
{
    QList<Record> out;
    for (const QString &uid : m_order)
        if (!m_index[uid].trashed)
            out += record(uid);
    return out;
}

void Vault::touch(XmlNode *entry)
{
    entry->ensure(u"Times"_s)->setChildText(u"LastModificationTime"_s, toTime(QDateTime::currentDateTimeUtc()));
}

void Vault::pushHistory(XmlNode *entry)
{
    auto old = entry->clone();
    if (XmlNode *h = old->child(u"History"))
        old->take(h);
    XmlNode *history = entry->ensure(u"History"_s);
    history->children.push_back(std::move(old));
    bool ok = false;
    int max = meta()->childText(u"HistoryMaxItems").toInt(&ok);
    if (!ok)
        max = 10;
    while (max >= 0 && int(history->children.size()) > max)
        history->children.erase(history->children.begin());
}

void Vault::writeOtp(XmlNode *e, const std::optional<OtpAccount> &otp)
{
    if (!otp) {
        if (readOtp(e))
            for (const QString &k : kOtpKeys)
                removeString(e, k);
        setCustomData(e, kHotpFormat, {});
        return;
    }
    const bool keepass2 = stringNode(e, u"TimeOtp-Secret-Base32"_s) != nullptr;
    for (const QString &k : kOtpKeys)
        removeString(e, k);
    if (otp->type == OtpAccount::Hotp) {
        setString(e, u"HmacOtp-Secret-Base32"_s, Base32::encode(otp->secret), true);
        setString(e, u"HmacOtp-Counter"_s, QString::number(otp->counter));
        const bool plain = otp->digits == 6 && otp->algorithm == OtpAccount::Sha1;
        setCustomData(e, kHotpFormat, plain ? QString() : QString::number(otp->digits) + u';' + OtpAuth::algorithmName(otp->algorithm));
        return;
    }
    setCustomData(e, kHotpFormat, {});
    setString(e, u"otp"_s, OtpAuth::toUri(*otp, true), true);
    if (keepass2 && otp->type == OtpAccount::Totp) { // o cofre também é usado no KeePass 2
        setString(e, u"TimeOtp-Secret-Base32"_s, Base32::encode(otp->secret), true);
        setString(e, u"TimeOtp-Length"_s, QString::number(otp->digits));
        setString(e, u"TimeOtp-Period"_s, QString::number(otp->period));
        const QString name = otp->algorithm == OtpAccount::Sha256 ? u"HMAC-SHA-256"_s : otp->algorithm == OtpAccount::Sha512 ? u"HMAC-SHA-512"_s : u"HMAC-SHA-1"_s;
        setString(e, u"TimeOtp-Algorithm"_s, name);
    }
}

void Vault::applyRecord(XmlNode *e, const Record &r)
{
    setString(e, u"Title"_s, r.title);
    setString(e, u"UserName"_s, r.username);
    setString(e, u"Password"_s, r.password, true);
    setString(e, u"URL"_s, r.url);
    setString(e, u"Notes"_s, r.notes);
    setFavoriteTag(e, r.favorite);
    setCustomData(e, kTypeKey, r.kind == Record::Note ? u"note"_s : QString());
    // Só regrava o 2FA se ele mudou: preserva a forma original de outros programas
    const auto current = readOtp(e);
    const auto same = [](const OtpAccount &a, const OtpAccount &b) {
        return a.sameSecretAs(b) && a.algorithm == b.algorithm && a.digits == b.digits && a.period == b.period && a.counter == b.counter;
    };
    if (current.has_value() != r.otp.has_value() || (current && !same(*current, *r.otp)))
        writeOtp(e, r.otp);
}

QString Vault::add(const Record &r, const QString &groupUid)
{
    const QString uid = insert(r, groupUid);
    reindex();
    return uid;
}

QString Vault::insert(const Record &r, const QString &groupUid)
{
    auto e = std::make_unique<XmlNode>(u"Entry"_s);
    const QString uid = newUuid();
    e->add(u"UUID"_s, uid);
    e->add(u"IconID"_s, r.kind == Record::Note ? u"7"_s : u"0"_s);
    e->add(u"ForegroundColor"_s);
    e->add(u"BackgroundColor"_s);
    e->add(u"OverrideURL"_s);
    e->add(u"Tags"_s);
    addTimes(e.get(), r.created, r.modified);
    applyRecord(e.get(), r);
    const QStringList keys = fieldKeys(r);
    for (qsizetype i = 0; i < keys.size(); ++i)
        setString(e.get(), keys.at(i), r.fields.at(i).value, r.fields.at(i).secret);
    XmlNode *autoType = e->add(u"AutoType"_s);
    autoType->add(u"Enabled"_s, u"True"_s);
    autoType->add(u"DataTransferObfuscation"_s, u"0"_s);
    autoType->add(u"DefaultSequence"_s);
    XmlNode *g = groupNode(groupUid);
    g->insertAfterLast(u"Entry", std::move(e));
    return uid;
}

void Vault::update(const QString &uid, const Record &r, const QString &groupUid)
{
    const Slot s = slot(uid);
    pushHistory(s.entry);
    applyRecord(s.entry, r);
    touch(s.entry);
    XmlNode *target = groupNode(groupUid);
    if (!s.trashed && target != s.group) {
        target->insertAfterLast(u"Entry", s.group->take(s.entry));
        s.entry->ensure(u"Times"_s)->setChildText(u"LocationChanged"_s, toTime(QDateTime::currentDateTimeUtc()));
    }
    reindex();
}

void Vault::setFavorite(const QString &uid, bool favorite)
{
    setFavoriteTag(slot(uid).entry, favorite);
    touch(slot(uid).entry);
}

void Vault::setHotpCounter(const QString &uid, quint64 counter)
{
    XmlNode *e = slot(uid).entry;
    auto a = readOtp(e);
    if (!a || a->type != OtpAccount::Hotp)
        missing();
    if (counter > OtpAccount::kMaxCounter)
        throw PError(PError::Invalid, u"O contador deste código chegou ao limite. Configure a verificação de novo no site."_s);
    a->counter = counter;
    writeOtp(e, a);
    touch(e);
}

void Vault::clearOtp(const QString &uid)
{
    XmlNode *e = slot(uid).entry;
    pushHistory(e);
    writeOtp(e, std::nullopt);
    touch(e);
}

XmlNode *Vault::trash(bool create)
{
    if (!m_trashUid.isEmpty())
        return m_groups.value(m_trashUid);
    if (!create)
        return nullptr;
    auto g = makeGroup(u"Lixeira"_s, 43);
    g->setChildText(u"EnableAutoType"_s, u"False"_s);
    g->setChildText(u"EnableSearching"_s, u"False"_s);
    const QString uid = g->childText(u"UUID");
    XmlNode *raw = root()->insertAfterLast(u"Group", std::move(g));
    meta()->setChildText(u"RecycleBinEnabled"_s, u"True"_s);
    meta()->setChildText(u"RecycleBinUUID"_s, uid);
    meta()->setChildText(u"RecycleBinChanged"_s, toTime(QDateTime::currentDateTimeUtc()));
    m_trashUid = uid;
    m_groups.insert(uid, raw);
    return raw;
}

void Vault::moveToTrash(const QString &uid)
{
    const Slot s = slot(uid);
    if (s.trashed)
        return;
    setCustomData(s.entry, kPreviousGroup, s.group == root() ? QString() : s.group->childText(u"UUID"));
    XmlNode *bin = trash(true);
    bin->insertAfterLast(u"Entry", s.group->take(s.entry));
    s.entry->ensure(u"Times"_s)->setChildText(u"LocationChanged"_s, toTime(QDateTime::currentDateTimeUtc()));
    reindex();
}

void Vault::restore(const QString &uid)
{
    const Slot s = slot(uid);
    if (!s.trashed)
        return;
    XmlNode *target = m_groups.value(customData(s.entry, kPreviousGroup));
    if (!target || target == trash(false))
        target = root();
    setCustomData(s.entry, kPreviousGroup, {});
    target->insertAfterLast(u"Entry", s.group->take(s.entry));
    s.entry->ensure(u"Times"_s)->setChildText(u"LocationChanged"_s, toTime(QDateTime::currentDateTimeUtc()));
    reindex();
}

void Vault::removeForever(const QString &uid)
{
    erase(uid);
    reindex();
}

void Vault::erase(const QString &uid)
{
    const Slot s = slot(uid);
    s.group->take(s.entry);
    // Registro que o KeePass usa para sincronizar exclusões entre cópias
    XmlNode *deleted = m_doc->root->child(u"Root")->ensure(u"DeletedObjects"_s)->add(u"DeletedObject"_s);
    deleted->add(u"UUID"_s, uid);
    deleted->add(u"DeletionTime"_s, toTime(QDateTime::currentDateTimeUtc()));
}

void Vault::emptyTrash()
{
    QStringList uids;
    for (auto it = m_index.cbegin(); it != m_index.cend(); ++it)
        if (it->trashed)
            uids += it.key();
    for (const QString &uid : std::as_const(uids))
        erase(uid);
    if (XmlNode *bin = trash(false))
        for (XmlNode *g : bin->all(u"Group"))
            bin->take(g);
    reindex();
}

QString Vault::addGroup(const QString &name, const QString &parentUid)
{
    if (name.trimmed().isEmpty())
        throw PError(PError::Invalid, u"Dê um nome à categoria."_s);
    XmlNode *parent = groupNode(parentUid);
    for (const XmlNode *g : parent->all(u"Group"))
        if (g->childText(u"UUID") != m_trashUid && g->childText(u"Name").compare(name.trimmed(), Qt::CaseInsensitive) == 0)
            return g->childText(u"UUID");
    auto g = makeGroup(name.trimmed(), 48);
    const QString uid = g->childText(u"UUID");
    m_groups.insert(uid, parent->insertAfterLast(u"Group", std::move(g)));
    return uid;
}

void Vault::renameGroup(const QString &uid, const QString &name)
{
    XmlNode *g = m_groups.value(uid);
    if (!g || name.trimmed().isEmpty())
        missing();
    g->setChildText(u"Name"_s, name.trimmed());
    g->ensure(u"Times"_s)->setChildText(u"LastModificationTime"_s, toTime(QDateTime::currentDateTimeUtc()));
}

void Vault::removeGroup(const QString &uid)
{
    XmlNode *g = m_groups.value(uid);
    if (!g || g == root() || uid == m_trashUid)
        missing();
    const auto collect = [&](const auto &self, XmlNode *from) -> void {
        for (XmlNode *e : from->all(u"Entry"))
            root()->insertAfterLast(u"Entry", from->take(e));
        for (XmlNode *sub : from->all(u"Group"))
            self(self, sub);
    };
    collect(collect, g);
    const auto drop = [&](const auto &self, XmlNode *parent) -> bool {
        if (parent->take(g))
            return true;
        for (XmlNode *sub : parent->all(u"Group"))
            if (self(self, sub))
                return true;
        return false;
    };
    drop(drop, root());
    XmlNode *deleted = m_doc->root->child(u"Root")->ensure(u"DeletedObjects"_s)->add(u"DeletedObject"_s);
    deleted->add(u"UUID"_s, uid);
    deleted->add(u"DeletionTime"_s, toTime(QDateTime::currentDateTimeUtc()));
    reindex();
}

int Vault::import(const QList<Record> &incoming, int *duplicates)
{
    // A impressão fica só na memória e evita comparar cada item com todos os outros
    const auto print = [](const Record &r) {
        QByteArray all;
        const auto part = [&](const QByteArray &b) { all += QByteArray::number(b.size()) + ':' + b; };
        for (const QString *s : {&r.title, &r.username, &r.password, &r.url, &r.notes})
            part(KdbxXml::sanitized(*s).trimmed().toUtf8());
        if (r.otp) { // o contador do HOTP anda com o uso e não distingue contas
            part(QByteArray::number(r.otp->type) + r.otp->secret);
            part(QByteArray::number(r.otp->digits) + ';' + QByteArray::number(r.otp->algorithm) + ';'
                 + QByteArray::number(r.otp->type == OtpAccount::Hotp ? 0 : r.otp->period));
        }
        const QStringList keys = fieldKeys(r);
        for (qsizetype i = 0; i < keys.size(); ++i) {
            part(keys.at(i).toUtf8());
            part(KdbxXml::sanitized(r.fields.at(i).value).toUtf8());
        }
        const QByteArray h = Crypto::digest(Crypto::Hash::Sha256, all);
        wipe(all);
        return h;
    };
    QSet<QByteArray> known;
    for (const Record &r : records())
        known.insert(print(r));
    int added = 0, repeated = 0;
    for (Record r : incoming) {
        if (r.title.trimmed().isEmpty())
            r.title = !r.url.isEmpty() ? r.url : !r.username.isEmpty() ? r.username : u"Sem título"_s;
        const QByteArray h = print(r);
        if (known.contains(h)) {
            ++repeated;
            continue;
        }
        known.insert(h);
        QString parent;
        for (const QString &g : r.group.mid(0, 8))
            if (!g.trimmed().isEmpty())
                parent = addGroup(g, parent);
        insert(r, parent);
        ++added;
    }
    reindex();
    if (duplicates)
        *duplicates = repeated;
    return added;
}
