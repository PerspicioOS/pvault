// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "session.h"
#include "core/error.h"
#include "core/generator.h"
#include "core/safefile.h"
#include "settings.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QLocale>
#include <QThreadPool>
#include <utility>

using namespace Qt::StringLiterals;

struct Session::Outcome {
    std::unique_ptr<VaultFile> file;
    VaultFile::Candidate candidate, second;
    QList<Vault::Entry> entries, secondEntries;
    bool ok = false, kept = false, published = false;
    int code = -1;          // PError::Code, -1: sem erro
    QString message;
};

Session::Session(const QString &kind, const QString &defaultPath, const QString &backupDir, QObject *parent)
    : QObject(parent), m_kind(kind), m_defaultPath(defaultPath), m_backupDir(backupDir)
{
    const Settings *s = Settings::instance();
    m_path = s ? s->text(u"vaults/"_s + kind) : QString();
    m_keyFile = s ? s->text(u"vaults/"_s + kind + u"KeyFile"_s) : QString();
    if (m_path.isEmpty())
        m_path = defaultPath;
}

Session::~Session() = default;

QString Session::state() const { return m_file ? u"unlocked"_s : QFileInfo::exists(m_path) ? u"locked"_s : u"none"_s; }

QString Session::displayPath() const
{
    const QString home = QDir::homePath();
    return m_path.startsWith(home + u'/') ? u'~' + m_path.mid(home.size()) : m_path;
}

QString Session::keyFileName() const { return m_keyFile.isEmpty() ? QString() : QFileInfo(m_keyFile).fileName(); }

QString Session::protection() const
{
    if (!m_file)
        return {};
    const Kdbx::Header &h = m_file->header();
    return (h.cipher == Kdbx::Cipher::Aes256 ? u"AES-256"_s : u"ChaCha20"_s) + u" · "_s + h.kdf.description();
}

void Session::setError(const QString &text, bool damaged)
{
    m_error = text;
    m_damaged = damaged;
    emit errorChanged();
}

SecureKey Session::keyFileContent() const
{
    if (m_keyFile.isEmpty())
        return {};
    try {
        auto bytes = VaultFile::readAll(m_keyFile, 10 << 20);
        return SecureKey::take(bytes);
    } catch (const std::bad_alloc &) {
        throw PError::allocation(false);
    } catch (const PError &) {
        throw PError(PError::Io, u"Não foi possível ler o arquivo-chave “%1”. Se ele fica num pendrive, conecte-o."_s.arg(keyFileName()));
    }
}

// ---------- fila de operações ----------

void Session::execute(const std::function<void(Outcome &)> &work, Outcome &out)
{
    try {
        work(out);
    } catch (const PError &e) {
        out.code = e.code();
        out.message = e.message();
    } catch (const std::bad_alloc &) {
        out.ok = false;
        out.file.reset();
        out.code = out.published ? PError::Uncertain : PError::Generic;
        out.message = out.published ? u"Memória insuficiente após gravar. Reabra e confira o cofre."_s
                                    : u"Não há memória livre suficiente para esta operação."_s;
    }
}

void Session::setBusy(bool on)
{
    if (m_busy == on)
        return;
    m_busy = on;
    emit busyChanged();
}

void Session::countChange(int n)
{
    const bool before = saving();
    m_changes += n;
    if (before != saving())
        emit savingChanged();
}

bool Session::run(std::function<void(Outcome &)> work, std::function<void(Outcome &)> done)
{
    if (m_busy)
        return false;
    m_ops += Op{std::move(work), std::move(done), true};
    setBusy(true);
    next();
    return true;
}

void Session::next()
{
    if (m_running || m_pending || m_ops.isEmpty()) // m_pending: espera a resposta sobre o conflito
        return;
    std::shared_ptr<Outcome> out;
    try {
        out = std::make_shared<Outcome>();
    } catch (const std::bad_alloc &) {
        auto op = m_ops.takeFirst();
        Outcome failure;
        failure.code = PError::Generic;
        failure.message = PError::allocation(false).message();
        if (op.heavy)
            setBusy(false);
        op.done(failure);
        settle();
        return;
    }
    m_running = true;
    QThreadPool::globalInstance()->start([self = QPointer(this), op = m_ops.takeFirst(), out]() mutable {
        execute(op.work, *out);
        op.work = nullptr; // solta logo as senhas capturadas
        QMetaObject::invokeMethod(qApp, [self, out, heavy = op.heavy, done = std::move(op.done)] {
            if (!self)
                return;
            // A fila pertence à versão em memória que acabou de perder validade.
            if (out->code == PError::Uncertain) {
                self->lockNow();
                self->setError(out->message);
                if (!heavy)
                    self->setBusy(false); // uma operação pesada na fila também foi cancelada
            }
            self->m_running = false;
            if (heavy)
                self->setBusy(false);
            done(*out);
            if (self)
                self->settle();
        }, Qt::QueuedConnection);
    });
}

void Session::settle()
{
    if (m_running)
        return;
    if (!m_ops.isEmpty() && !m_pending)
        return next();
    if (m_lockWhenDone) {
        m_lockWhenDone = false;
        const bool lost = bool(m_pending);
        lockNow();
        if (lost)
            emit failed(u"A última mudança não foi salva"_s, u"O arquivo do cofre foi alterado por outro programa, e o cofre foi bloqueado antes de você escolher qual versão manter. O arquivo no disco continua como o outro programa deixou."_s);
    }
    if (!working())
        emit idle();
}

void Session::reserve(bool on)
{
    m_running = on;
    setBusy(on);
}

// ---------- abrir, criar e bloquear ----------

void Session::adopt(Outcome &o)
{
    m_file = std::move(o.file);
    m_entries = std::move(o.entries);
    setError({});
    ++m_revision;
    emit changed();
    emit stateChanged();
}

void Session::refresh()
{
    m_entries = m_file ? m_file->vault().entries() : QList<Vault::Entry>();
    ++m_revision;
    emit changed();
}

void Session::create(const QString &password, bool confirmed)
{
    if (m_file || m_busy)
        return;
    // Nunca por cima de um arquivo que já existe
    if (QFileInfo::exists(m_path) || QFileInfo(m_path).isSymLink())
        return setError(u"Já existe um cofre neste local."_s);
    if (!confirmed && passwordScore(password) <= kWeakScore) {
        emit weakPassword();
        return;
    }
    m_keyFile.clear();
    Settings::instance()->setText(u"vaults/"_s + m_kind + u"KeyFile"_s, {});
    const QString name = m_kind == "auth"_L1 ? u"Autenticação"_s : u"Senhas"_s;
    run([path = m_path, backups = m_backupDir, name, secret = std::make_shared<const Passphrase>(password)](Outcome &o) {
        const Crypto::DemandingScope ours(true); // parâmetros calibrados aqui mesmo
        o.file = VaultFile::create(path, backups, name, *secret, {}, Kdbx::Kdf::standard());
        o.published = true;
        o.entries = o.file->vault().entries();
    }, [this](Outcome &o) {
        if (!o.file) setError(o.message);
        else if (m_lockWhenDone) emit stateChanged(); // pediram para bloquear no meio: nem chega a abrir
        else adopt(o);
    });
}

void Session::unlock(const QString &password, bool confirmed) { open(std::make_shared<const Passphrase>(password), false, confirmed); }
void Session::unlockQuietly(Secret password) { open(std::move(password), true, false); }

void Session::open(Secret password, bool quiet, bool confirmed)
{
    if (m_file || m_busy)
        return;
    SecureKey key;
    try {
        key = keyFileContent();
    } catch (const PError &e) {
        if (!quiet) setError(e.message());
        return;
    }
    if (!quiet)
        setError({});
    run([path = m_path, backups = m_backupDir, password, key = std::move(key), confirmed](Outcome &o) {
        const Crypto::DemandingScope scope(confirmed);
        o.file = VaultFile::open(path, backups, *password, key.view());
        o.entries = o.file->vault().entries();
    }, [this, quiet, password](Outcome &o) {
        if (o.file) {
            if (m_lockWhenDone)
                return;
            adopt(o);
            if (!quiet && Settings::instance()->unlockTogether()) emit passwordAccepted(password);
        } else if (!quiet && o.code == PError::Demanding) {
            emit demanding(o.message);
        } else if (!quiet) {
            const bool hint = o.code == PError::WrongKey && !m_keyFile.isEmpty();
            setError(hint ? u"Senha ou arquivo-chave incorretos."_s : o.message, o.code == PError::Corrupted);
        }
    });
}

void Session::lock()
{
    if (working() && !m_pending) { // termina a gravação ou derivação em andamento e bloqueia em seguida
        m_lockWhenDone = true;
        return;
    }
    lockNow();
}

void Session::lockNow()
{
    ++m_lockEpoch;
    m_lockWhenDone = false;
    // Os textos da lista primeiro: quem sair por último é que zera
    const bool open = bool(m_file);
    m_entries.clear();
    m_file.reset();
    m_pending = nullptr;
    for (Op &op : std::exchange(m_ops, {})) { // o que esperava atrás de um conflito não tem mais onde entrar
        Outcome none;
        none.code = PError::Conflict;
        op.work = nullptr;
        op.done(none);
    }
    if (const auto done = std::exchange(m_pendingDone, nullptr)) {
        countChange(-1);
        done(false);
    }
    if (!open)
        return;
    refresh();
    emit stateChanged();
}

bool Session::useFile(const QString &path)
{
    if (m_busy)
        return false;
    if (m_other && SafeFile::sameFile(m_other->path(), path)) {
        emit failed(u"Este arquivo já está em uso"_s, u"Ele é o seu outro cofre. Cada cofre precisa de um arquivo próprio."_s);
        return false;
    }
    return run([path](Outcome &o) {
        Kdbx::readHeader(VaultFile::readAll(path, Kdbx::kMaxFileSize));
        o.ok = true;
    }, [this, path](Outcome &o) {
        if (!o.ok) {
            emit failed(u"Não foi possível usar este arquivo"_s, o.message);
            return;
        }
        lockNow();
        m_path = QFileInfo(path).absoluteFilePath();
        m_keyFile.clear();
        Settings::instance()->setText(u"vaults/"_s + m_kind, m_path == m_defaultPath ? QString() : m_path);
        Settings::instance()->setText(u"vaults/"_s + m_kind + u"KeyFile"_s, {});
        setError({});
        emit stateChanged();
    });
}

void Session::useDefault()
{
    if (working())
        return;
    lock();
    m_path = m_defaultPath;
    m_keyFile.clear();
    Settings::instance()->setText(u"vaults/"_s + m_kind, {});
    Settings::instance()->setText(u"vaults/"_s + m_kind + u"KeyFile"_s, {});
    setError({});
    emit stateChanged();
}

void Session::setKeyFile(const QString &path)
{
    m_keyFile = path;
    Settings::instance()->setText(u"vaults/"_s + m_kind + u"KeyFile"_s, path);
    setError({});
    emit stateChanged();
}

void Session::changePassword(const QString &current, const QString &next, bool removeBackups, bool confirmed)
{
    if (!m_file || m_busy)
        return;
    if (!confirmed && passwordScore(next) <= kWeakScore) {
        emit weakPassword();
        return;
    }
    SecureKey key;
    try {
        key = keyFileContent();
    } catch (const PError &e) {
        emit failed(u"A senha não foi alterada"_s, e.message());
        return;
    }
    auto left = std::make_shared<int>(0);
    run([file = m_file, left, removeBackups, key = std::move(key), path = m_path, backups = m_backupDir, was = std::make_shared<const Passphrase>(current),
         now = std::make_shared<const Passphrase>(next)](Outcome &o) {
        o.candidate = file->buildPassword(*was, key.view(), *now);
        o.entries = o.candidate.vault->entries();
        file->write(o.candidate, true); // a cópia da versão anterior existe até a nova estar no disco
        o.published = true;
        if (removeBackups)
            *left = VaultFile::removeBackups(backups, path);
        o.ok = true;
    }, [this, left](Outcome &o) {
        if (!o.ok) {
            emit failed(o.code == PError::Uncertain ? u"Confira a senha ao reabrir o cofre"_s : u"A senha não foi alterada"_s, o.message);
            return;
        }
        m_file->adopt(o.candidate);
        m_entries = std::move(o.entries);
        ++m_revision;
        emit changed();
        emit saved({});
        emit notify(*left ? tr("Senha alterada, mas alguns backups antigos não puderam ser apagados") : tr("Senha do cofre alterada"));
    });
}

bool Session::checkPassword(Secret password, std::function<void(bool)> done)
{
    if (!m_file || m_busy)
        return false;
    SecureKey key;
    try {
        key = keyFileContent();
    } catch (const PError &e) {
        emit failed(u"Não foi possível conferir a senha"_s, e.message());
        return false;
    }
    return run([file = std::shared_ptr<const VaultFile>(m_file), password, key = std::move(key)](Outcome &o) { o.ok = file->checkPassword(*password, key.view()); },
               [done = std::move(done)](Outcome &o) { done(o.ok); });
}

// ---------- mudanças ----------

bool Session::change(Change what, bool backupFirst, std::function<void(bool)> done)
{
    if (!m_file || m_lockWhenDone)
        return false;
    countChange(1);
    m_ops += Op{[file = m_file, what, backupFirst](Outcome &o) {
        o.candidate = file->build(what);
        o.entries = o.candidate.vault->entries();
        file->write(o.candidate, backupFirst);
        o.ok = true;
    }, [this, what, done = std::move(done)](Outcome &o) {
        if (o.code == PError::Conflict && m_file) {
            m_pending = what;
            m_pendingDone = done ? done : [](bool) {};
            if (!m_lockWhenDone)
                emit conflict();
            return; // continua contando como mudança pendente
        }
        countChange(-1);
        if (o.ok) {
            m_file->adopt(o.candidate);
            m_entries = std::move(o.entries);
            ++m_revision;
            emit changed();
        } else if (o.code != PError::Conflict) {
            emit failed(u"Não foi possível salvar"_s, o.message);
        }
        if (done)
            done(o.ok);
    }};
    next();
    return true;
}

void Session::resolveConflict(bool keepMine)
{
    if (!m_file || !m_pending || m_running)
        return;
    if (!keepMine) { // a versão do disco pode ter outra senha: pede para desbloquear de novo
        lockNow();
        emit idle();
        return;
    }
    const Change what = std::exchange(m_pending, nullptr);
    const auto done = std::exchange(m_pendingDone, nullptr);
    m_ops.prepend(Op{[file = m_file, what](Outcome &o) {
        o.candidate = file->build(what);
        o.entries = o.candidate.vault->entries();
        file->writeKeepingMine(o.candidate);
        o.ok = true;
    }, [this, done](Outcome &o) {
        countChange(-1);
        if (o.ok) {
            m_file->adopt(o.candidate);
            m_entries = std::move(o.entries);
            ++m_revision;
            emit changed();
        } else {
            emit failed(u"Não foi possível salvar"_s, o.message);
        }
        done(o.ok);
    }});
    next();
}

void Session::changeBoth(Session *first, Change a, Session *second, Change b, const QString &title, std::function<void(bool)> done)
{
    if (!first->m_file || !second->m_file || first->m_pending || second->m_pending || first->m_lockWhenDone || second->m_lockWhenDone)
        return done(false);
    for (Session *s : {first, second}) {
        if (s->working()) { // espera a fila dos dois acabar
            const auto left = first->m_lockEpoch, right = second->m_lockEpoch;
            const QPointer<Session> peer(second);
            connect(s, &Session::idle, first, [=] {
                if (!peer || first->m_lockEpoch != left || peer->m_lockEpoch != right)
                    return done(false);
                changeBoth(first, a, peer, b, title, done);
            }, Qt::ConnectionType(Qt::QueuedConnection | Qt::SingleShotConnection));
            return;
        }
    }
    std::shared_ptr<Outcome> out;
    try {
        out = std::make_shared<Outcome>();
    } catch (const std::bad_alloc &) {
        emit first->failed(title, PError::allocation(false).message());
        return done(false);
    }
    first->reserve(true);
    second->reserve(true);
    QThreadPool::globalInstance()->start([=, one = QPointer(first), two = QPointer(second), f1 = first->m_file, f2 = second->m_file] {
        execute([&](Outcome &o) {
            o.candidate = f1->build(a);
            o.second = f2->build(b);
            o.entries = o.candidate.vault->entries();
            o.secondEntries = o.second.vault->entries();
            VaultFile::writeBoth(*f1, o.candidate, *f2, o.second, &o.kept);
            o.ok = true;
        }, *out);
        QMetaObject::invokeMethod(qApp, [one, two, out, title, done] {
            if (out->code == PError::Uncertain || !one || !two) {
                for (auto s : {one, two}) {
                    if (s) {
                        s->lockNow();
                        s->setError(out->message);
                    }
                }
                if (!one || !two) {
                    if (one) { one->reserve(false); one->settle(); }
                    if (two) { two->reserve(false); two->settle(); }
                    return;
                }
            }
            one->reserve(false);
            two->reserve(false);
            const auto take = [](Session *s, VaultFile::Candidate &c, QList<Vault::Entry> &entries) {
                s->m_file->adopt(c);
                s->m_entries = std::move(entries);
                ++s->m_revision;
                emit s->changed();
            };
            if (out->ok || out->kept)
                take(one, out->candidate, out->entries);
            if (out->ok)
                take(two, out->second, out->secondEntries);
            else
                emit one->failed(title, out->message);
            done(out->ok);
            one->settle();
            two->settle();
        }, Qt::QueuedConnection);
    });
}

QVariantList Session::groups() const
{
    QVariantList out;
    if (m_file)
        for (const Vault::Group &g : m_file->vault().groups())
            out += QVariantMap{{u"uid"_s, g.uid}, {u"name"_s, g.name}, {u"path"_s, g.path}, {u"depth"_s, g.depth}, {u"count"_s, g.count}};
    return out;
}

QVariantMap Session::entry(const QString &uid) const
{
    if (!m_file || !m_file->vault().contains(uid))
        return {};
    const Vault &v = m_file->vault();
    const Record r = v.record(uid);
    QVariantList fields;
    for (const Record::Field &f : r.fields)
        fields += QVariantMap{{u"name"_s, f.name}, {u"value"_s, f.secret ? QString() : f.value}, {u"secret"_s, f.secret}};
    QVariantMap out{{u"uid"_s, uid}, {u"note"_s, r.kind == Record::Note}, {u"title"_s, r.title}, {u"username"_s, r.username}, {u"url"_s, r.url},
                    {u"notes"_s, r.notes}, {u"hasPassword"_s, !r.password.isEmpty()}, {u"favorite"_s, r.favorite}, {u"group"_s, r.group.join(u" / "_s)},
                    {u"fields"_s, fields}, {u"attachments"_s, v.attachments(uid).size()}, {u"hasOtp"_s, r.otp.has_value()},
                    {u"modified"_s, r.modified.isValid() ? QLocale().toString(r.modified.toLocalTime(), QLocale::ShortFormat) : QString()}};
    for (const Vault::Entry &e : m_entries)
        if (e.uid == uid) {
            out.insert(u"groupUid"_s, e.groupUid);
            out.insert(u"trashed"_s, e.trashed);
        }
    if (r.otp) {
        out.insert(u"otpType"_s, int(r.otp->type));
        out.insert(u"otpAlgorithm"_s, int(r.otp->algorithm));
        out.insert(u"otpDigits"_s, r.otp->digits);
        out.insert(u"otpPeriod"_s, r.otp->period);
        out.insert(u"otpCounter"_s, QString::number(r.otp->counter));
    }
    return out;
}

QString Session::password(const QString &uid) const
{
    return m_file && m_file->vault().contains(uid) ? m_file->vault().password(uid) : QString();
}

QString Session::fieldValue(const QString &uid, int index) const
{
    if (!m_file || !m_file->vault().contains(uid))
        return {};
    return m_file->vault().record(uid).fields.value(index).value;
}

bool Session::save(const QVariantMap &m)
{
    if (m.value(u"title"_s).toString().trimmed().isEmpty()) {
        emit failed(u"Não foi possível salvar"_s, u"Dê um título ao item."_s);
        return false;
    }
    // A mudança pode ser refeita depois de um conflito: ela lê o formulário e só escreve em "saved"
    auto savedUid = std::make_shared<QString>();
    return change([m, savedUid](Vault &v) {
        const QString uid = m.value(u"uid"_s).toString();
        Record r = uid.isEmpty() ? Record() : v.record(uid);
        r.kind = m.value(u"note"_s).toBool() ? Record::Note : Record::Login;
        r.title = m.value(u"title"_s).toString().trimmed();
        r.username = m.value(u"username"_s).toString();
        r.password = m.value(u"password"_s).toString();
        r.url = m.value(u"url"_s).toString().trimmed();
        r.notes = m.value(u"notes"_s).toString();
        r.favorite = m.value(u"favorite"_s, r.favorite).toBool();
        const QString group = m.value(u"groupUid"_s).toString();
        *savedUid = uid;
        if (uid.isEmpty())
            *savedUid = v.add(r, group);
        else
            v.update(uid, r, group);
    }, false, [this, savedUid](bool ok) { if (ok) emit saved(*savedUid); });
}

namespace {
// Aplica o formulário de uma conta 2FA; PError se algo não servir. "doubt" recebe o que é válido
// mas costuma ser engano.
void applyOtp(Record &r, const QVariantMap &m, QString *doubt)
{
    const QString input = m.value(u"secret"_s).toString();
    const int oldDigits = r.otp ? r.otp->digits : OtpAccount::kMinDigits;
    OtpAccount a;
    bool spareBits = false;
    if (!input.trimmed().isEmpty()) a = OtpAuth::fromUserInput(input, OtpAccount::Digits::Compatible, &spareBits);
    else if (r.otp) a = *r.otp;
    else throw PError(PError::Invalid, u"Digite a chave secreta."_s);
    const bool uri = input.contains("://"_L1);
    r.title = m.value(u"issuer"_s).toString().trimmed();
    r.username = m.value(u"account"_s).toString().trimmed();
    if (uri) { // o endereço colado traz tudo; o que a pessoa digitou tem prioridade
        if (r.title.isEmpty()) r.title = a.issuer.isEmpty() ? a.account : a.issuer;
        if (r.username.isEmpty() && r.title != a.account) r.username = a.account;
    } else {
        a.type = OtpAccount::Type(qBound(0, m.value(u"type"_s).toInt(), 2));
        a.algorithm = a.type == OtpAccount::Steam ? OtpAccount::Sha1 : OtpAccount::Algorithm(qBound(0, m.value(u"algorithm"_s).toInt(), 2));
        a.digits = a.type == OtpAccount::Steam ? 5 : m.value(u"digits"_s, 6).toInt();
        a.period = m.value(u"period"_s, 30).toInt();
        a.counter = m.value(u"counter"_s).toString().toULongLong();
    }
    if (r.title.isEmpty())
        throw PError(PError::Invalid, u"Dê um nome ao serviço."_s);
    // Menos de 6 dígitos: só o que a conta já usava, ou um endereço do próprio serviço, confirmado
    const bool legacy = uri || (r.otp && a.digits == oldDigits);
    a.validate(legacy ? OtpAccount::Digits::Compatible : OtpAccount::Digits::Standard);
    if (doubt && uri && a.shortCode())
        *doubt = Session::tr("Este endereço pede um código de só %1 dígitos, menos que os 6 de costume, e é mais fácil de adivinhar. Confira no site se é isso mesmo.").arg(a.digits);
    else if (doubt && !uri && spareBits)
        *doubt = Session::tr("Esta chave parece incompleta: o último caractere não é o que costuma aparecer. Confira se ela foi copiada inteira. Alguns serviços usam chaves assim, e ela pode funcionar.");
    r.otp = a;
    r.notes = m.value(u"notes"_s, r.notes).toString();
}
}

bool Session::saveOtp(const QVariantMap &m)
{
    if (!m_file)
        return false;
    const QString uid = m.value(u"uid"_s).toString();
    try { // confere já, para a pessoa corrigir no formulário
        Record r = uid.isEmpty() ? Record() : m_file->vault().record(uid);
        QString doubt;
        applyOtp(r, m, &doubt);
        if (!doubt.isEmpty() && !m.value(u"confirmed"_s).toBool()) {
            emit otpDoubt(doubt);
            return false;
        }
    } catch (const PError &e) {
        emit failed(u"Não foi possível salvar"_s, e.message());
        return false;
    }
    auto savedUid = std::make_shared<QString>(uid);
    return change([m, uid, savedUid](Vault &v) {
        Record r = uid.isEmpty() ? Record() : v.record(uid);
        applyOtp(r, m, nullptr);
        if (uid.isEmpty())
            *savedUid = v.add(r);
        else
            v.update(uid, r, m.value(u"groupUid"_s).toString());
    }, false, [this, savedUid](bool ok) { if (ok) emit saved(*savedUid); });
}

void Session::setFavorite(const QString &uid, bool on) { change([=](Vault &v) { v.setFavorite(uid, on); }); }
void Session::moveToTrash(const QString &uid) { change([=](Vault &v) { v.moveToTrash(uid); }); }
void Session::restore(const QString &uid) { change([=](Vault &v) { v.restore(uid); }); }
void Session::removeForever(const QString &uid) { change([=](Vault &v) { v.removeForever(uid); }); }
void Session::emptyTrash() { change([](Vault &v) { v.emptyTrash(); }, true); }
void Session::renameGroup(const QString &uid, const QString &name) { change([=](Vault &v) { v.renameGroup(uid, name); }); }
void Session::removeGroup(const QString &uid) { change([=](Vault &v) { v.removeGroup(uid); }); }

void Session::addGroup(const QString &name)
{
    auto uid = std::make_shared<QString>();
    change([=](Vault &v) { *uid = v.addGroup(name); }, false, [this, uid](bool ok) { if (ok) emit groupAdded(*uid); });
}

QVariantList Session::removed() const
{
    QVariantList out;
    for (const Vault::Entry &e : m_entries)
        if (e.trashed)
            out += QVariantMap{{u"id"_s, e.uid}, {u"text"_s, e.title}, {u"detail"_s, e.username}};
    return out;
}

QVariantList Session::backups() const
{
    QVariantList out;
    for (const VaultFile::Backup &b : VaultFile::backups(m_backupDir, m_path))
        out += QVariantMap{{u"path"_s, b.path}, {u"when"_s, QLocale().toString(b.when, QLocale::ShortFormat)}, {u"size"_s, QLocale().formattedDataSize(b.size)}};
    return out;
}

void Session::restoreBackup(const QString &backup, const QString &password, bool confirmed)
{
    if (m_busy)
        return;
    SecureKey key;
    try {
        key = keyFileContent();
    } catch (const PError &e) {
        if (e.code() != PError::Io) {
            emit failed(u"O backup não foi restaurado"_s, e.message());
            return;
        }
        // O backup pode ser de antes do arquivo-chave: tenta só com a senha
    }
    run([=, path = m_path, backups = m_backupDir, secret = std::make_shared<const Passphrase>(password),
         key = std::move(key)](Outcome &o) {
        const Crypto::DemandingScope scope(confirmed);
        VaultFile::restore(backup, path, backups, *secret, key.view());
        o.ok = true;
    }, [this](Outcome &o) {
        if (o.code == PError::Demanding) {
            emit demanding(o.message);
        } else if (!o.ok) {
            if (o.code == PError::Uncertain) {
                emit failed(u"Confira a restauração ao reabrir o cofre"_s, o.message);
                return;
            }
            emit failed(u"O backup não foi restaurado"_s, (o.code == PError::WrongKey ? u"A senha não é a que o cofre tinha nesta data."_s : o.message) + u" O cofre atual não foi alterado."_s);
        } else {
            lockNow(); // o que estava aberto não corresponde mais ao arquivo
            setError({});
            emit stateChanged();
            emit restored();
            emit notify(tr("Backup restaurado. Desbloqueie com a senha que ele tinha."));
        }
    });
}
