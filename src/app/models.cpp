// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "models.h"
#include "core/error.h"

#include <QCollator>
#include <QDateTime>
#include <QUrl>

using namespace Qt::StringLiterals;

namespace {

// Sem acentos nem maiúsculas: "acao" acha "Ação"
QString folded(const QString &s)
{
    QString d = s.normalized(QString::NormalizationForm_D);
    d.removeIf([](QChar c) { return c.category() == QChar::Mark_NonSpacing; });
    return d.toCaseFolded();
}

bool matches(const QString &search, const QStringList &texts)
{
    if (search.isEmpty())
        return true;
    const QString all = folded(texts.join(u'\n'));
    for (const QString &word : folded(search).split(u' ', Qt::SkipEmptyParts))
        if (!all.contains(word))
            return false;
    return true;
}

QCollator collator()
{
    QCollator c;
    c.setCaseSensitivity(Qt::CaseInsensitive);
    c.setNumericMode(true);
    return c;
}

}

// ---------- EntryModel ----------

void EntryModel::setSession(Session *s)
{
    if (m_session == s)
        return;
    if (m_session)
        m_session->disconnect(this);
    m_session = s;
    if (s)
        connect(s, &Session::changed, this, &EntryModel::rebuild);
    rebuild();
    emit filterChanged();
}

void EntryModel::setSection(const QString &s)
{
    if (m_section == s)
        return;
    m_section = s;
    rebuild();
    emit filterChanged();
}

void EntryModel::setSearch(const QString &s)
{
    if (m_search == s.trimmed())
        return;
    m_search = s.trimmed();
    rebuild();
    emit filterChanged();
}

void EntryModel::rebuild()
{
    QList<Vault::Entry> items;
    if (m_session) {
        for (const Vault::Entry &e : m_session->entries()) {
            const bool in = m_section == "trash"_L1 ? e.trashed
                : !e.trashed && (m_section == "all"_L1 || (m_section == "favorites"_L1 && e.favorite)
                                 || (m_section == "notes"_L1 && e.kind == Vault::Kind::Note) || e.groupUid == m_section);
            if (in && matches(m_search, {e.title, e.username, e.url}))
                items += e;
        }
    }
    const QCollator c = collator();
    std::stable_sort(items.begin(), items.end(), [&](const auto &a, const auto &b) { return c.compare(a.title, b.title) < 0; });
    // Mesmos itens na mesma ordem: só avisa a mudança, para a lista não perder a posição
    bool same = items.size() == m_items.size();
    for (qsizetype i = 0; same && i < items.size(); ++i)
        same = items[i].uid == m_items[i].uid;
    if (same) {
        m_items = items;
        if (!items.isEmpty())
            emit dataChanged(index(0), index(count() - 1));
        return;
    }
    beginResetModel();
    m_items = items;
    endResetModel();
    emit countChanged();
}

QVariant EntryModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_items.size())
        return {};
    const Vault::Entry &e = m_items.at(index.row());
    switch (role) {
    case Uid: return e.uid;
    case Title: return e.title.isEmpty() ? tr("Sem título") : e.title;
    case Subtitle:
        if (e.kind == Vault::Kind::Note || !e.username.isEmpty())
            return e.kind == Vault::Kind::Note ? tr("Nota segura") : e.username;
        // Um endereço pode levar uma senha junto: não vai para a lista
        return e.url.contains(u'@') || e.url.contains(u'?') || e.url.contains(u'#') ? QUrl(e.url).host() : e.url;
    case Note: return e.kind == Vault::Kind::Note;
    case Favorite: return e.favorite;
    case HasOtp: return e.hasOtp;
    }
    return {};
}

QHash<int, QByteArray> EntryModel::roleNames() const
{
    return {{Uid, "uid"}, {Title, "title"}, {Subtitle, "subtitle"}, {Note, "note"}, {Favorite, "favorite"}, {HasOtp, "hasOtp"}};
}

int EntryModel::indexOf(const QString &uid) const
{
    for (qsizetype i = 0; i < m_items.size(); ++i)
        if (m_items.at(i).uid == uid)
            return int(i);
    return -1;
}

// ---------- OtpModel ----------

OtpModel::OtpModel(QObject *parent) : QAbstractListModel(parent)
{
    m_timer.setSingleShot(true);
    m_timer.setTimerType(Qt::PreciseTimer);
    connect(&m_timer, &QTimer::timeout, this, &OtpModel::tick);
}

void OtpModel::setSession(Session *s)
{
    if (m_session == s)
        return;
    if (m_session)
        m_session->disconnect(this);
    m_session = s;
    if (s)
        connect(s, &Session::changed, this, &OtpModel::rebuild);
    rebuild();
    emit filterChanged();
}

void OtpModel::setSearch(const QString &s)
{
    if (m_search == s.trimmed())
        return;
    m_search = s.trimmed();
    rebuild();
    emit filterChanged();
}

void OtpModel::setOnly(const QString &uid)
{
    if (m_only == uid)
        return;
    m_only = uid;
    rebuild();
    emit filterChanged();
}

void OtpModel::setActive(bool on)
{
    if (m_active == on)
        return;
    m_active = on;
    if (on) tick();
    else m_timer.stop();
    emit filterChanged();
}

void OtpModel::rebuild()
{
    QList<Item> items;
    if (m_session && m_session->vault()) {
        const Vault &v = *m_session->vault();
        QHash<QString, QString> names;
        for (const Vault::Group &g : v.groups())
            names.insert(g.uid, g.path);
        for (const Vault::Entry &e : m_session->entries()) {
            if (e.trashed || !e.hasOtp || (!m_only.isEmpty() && e.uid != m_only))
                continue;
            const QString group = names.value(e.groupUid);
            if (matches(m_search, {e.title, e.username, group}))
                items += {e.uid, group, *v.otp(e.uid), e.favorite};
        }
    } else {
        for (QString &code : m_generated)
            wipe(code);
        m_generated.clear();
        m_generating.clear();
    }
    const QCollator c = collator();
    std::stable_sort(items.begin(), items.end(), [&](const Item &a, const Item &b) {
        if (a.favorite != b.favorite) return a.favorite;
        const int n = c.compare(a.account.issuer, b.account.issuer);
        return n ? n < 0 : c.compare(a.account.account, b.account.account) < 0;
    });
    bool same = items.size() == m_items.size();
    for (qsizetype i = 0; same && i < items.size(); ++i)
        same = items[i].uid == m_items[i].uid;
    if (!same)
        beginResetModel();
    m_items = items; // as contas antigas zeram a chave ao sair
    if (!same) {
        endResetModel();
        emit countChanged();
    } else if (!items.isEmpty()) {
        emit dataChanged(index(0), index(count() - 1));
    }
    if (m_active)
        tick();
}

void OtpModel::tick()
{
    if (!m_active || m_items.isEmpty())
        return;
    emit dataChanged(index(0), index(count() - 1), {Code, SecondsLeft});
    // Alinhado à virada do segundo, para o código trocar na hora certa
    m_timer.start(int(1000 - QDateTime::currentMSecsSinceEpoch() % 1000) + 5);
}

QString OtpModel::codeOf(const Item &item) const
{
    return item.account.type == OtpAccount::Hotp ? m_generated.value(item.uid) : item.account.codeAt(QDateTime::currentSecsSinceEpoch());
}

QVariant OtpModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_items.size())
        return {};
    const Item &e = m_items.at(index.row());
    const bool counter = e.account.type == OtpAccount::Hotp;
    switch (role) {
    case Uid: return e.uid;
    case Issuer: return e.account.issuer;
    case Account: return e.account.account;
    case Code: {
        QString c = codeOf(e);
        if (c.isEmpty())
            return u"• • •"_s;
        if (c.size() >= 6)
            c.insert(c.size() / 2, u' ');
        return c;
    }
    case SecondsLeft: return counter ? 0 : e.account.secondsLeft(QDateTime::currentSecsSinceEpoch());
    case Period: return e.account.period;
    case IsCounter: return counter;
    case Favorite: return e.favorite;
    case Group: return e.group;
    }
    return {};
}

QHash<int, QByteArray> OtpModel::roleNames() const
{
    return {{Uid, "uid"}, {Issuer, "issuer"}, {Account, "account"}, {Code, "code"}, {SecondsLeft, "secondsLeft"},
            {Period, "period"}, {IsCounter, "isCounter"}, {Favorite, "favorite"}, {Group, "group"}};
}

QString OtpModel::code(const QString &uid) const
{
    for (const Item &i : m_items)
        if (i.uid == uid)
            return codeOf(i);
    return {};
}

void OtpModel::nextCounter(const QString &uid)
{
    for (const Item &i : std::as_const(m_items)) {
        if (i.uid != uid || i.account.type != OtpAccount::Hotp || !m_session)
            continue;
        if (m_generating.contains(uid)) // um clique duplo não gasta dois códigos
            return;
        // O contador é gravado antes de mostrar: um código nunca sai duas vezes
        auto code = std::make_shared<QString>();
        const bool queued = m_session->change([uid, code](Vault &v) {
            const auto a = v.otp(uid);
            if (!a || a->type != OtpAccount::Hotp)
                throw PError(PError::Invalid, u"Este item não existe mais no cofre."_s);
            v.setHotpCounter(uid, a->counter + 1); // recusa no limite, antes de dar a volta
            *code = a->codeForCounter(a->counter);
        }, false, [self = QPointer(this), uid, code](bool ok) {
            if (!self)
                return;
            self->m_generating.remove(uid);
            if (!ok || !self->m_session || !self->m_session->vault())
                return;
            self->m_generated.insert(uid, *code);
            if (!self->m_items.isEmpty())
                emit self->dataChanged(self->index(0), self->index(self->count() - 1), {Code});
        });
        if (queued)
            m_generating.insert(uid);
        return;
    }
}
