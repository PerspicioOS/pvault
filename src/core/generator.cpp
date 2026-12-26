// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "generator.h"
#include "crypto/secret.h"

#include <QStringList>

#include <cmath>
#include <sodium.h>
#include <zxcvbn.h>

using namespace Qt::StringLiterals;

static QStringList groupsOf(const PasswordRules &r)
{
    QStringList g;
    if (r.lower) g += u"abcdefghijklmnopqrstuvwxyz"_s;
    if (r.upper) g += u"ABCDEFGHIJKLMNOPQRSTUVWXYZ"_s;
    if (r.digits) g += u"0123456789"_s;
    if (r.symbols) g += u"!@#$%&*()-_=+[]{};:,.?/|"_s;
    if (g.isEmpty()) g += u"abcdefghijklmnopqrstuvwxyz"_s;
    if (r.avoidAmbiguous)
        for (QString &s : g)
            s.removeIf([](QChar c) { return u"Il1O0o|"_s.contains(c); });
    return g;
}

int PasswordRules::alphabetSize() const { return int(groupsOf(*this).join(QString()).size()); }

QString PasswordRules::generate() const
{
    const QStringList groups = groupsOf(*this);
    const QString all = groups.join(QString());
    const int n = qBound(4, length, 128);
    // Sorteia a senha inteira e repete até ter todos os grupos: mantém a distribuição uniforme
    // entre as senhas válidas, ao contrário de forçar posições
    for (;;) {
        QString out(n, Qt::Uninitialized);
        for (QChar &c : out)
            c = all.at(randombytes_uniform(quint32(all.size())));
        bool complete = true;
        for (const QString &g : groups) {
            bool found = false;
            for (const QChar c : g)
                found = found || out.contains(c);
            complete = complete && found;
        }
        if (complete)
            return out;
    }
}

double PasswordRules::entropyBits() const
{
    // Inclusão e exclusão: de todas as sequências, tira as que não têm algum dos grupos
    const QStringList groups = groupsOf(*this);
    const int n = qBound(4, length, 128);
    const long double all = alphabetSize();
    long double valid = 0;
    for (int mask = 0; mask < 1 << groups.size(); ++mask) {
        long double missing = 0;
        int count = 0;
        for (int g = 0; g < groups.size(); ++g) {
            if (mask >> g & 1) {
                missing += groups.at(g).size();
                ++count;
            }
        }
        valid += (count % 2 ? -1.0L : 1.0L) * std::pow(1.0L - missing / all, (long double)n);
    }
    return double(n * std::log2(all) + std::log2(valid));
}

// O dicionário da biblioteca é inglês, e ela tomaria palavras de outros idiomas por letras
// sorteadas. Trecho só de letras com jeito de palavra (tem vogais na proporção de costume) vale
// cerca de 2 bits por letra, o que se mede em textos, mais a escolha da palavra.
static double wordLikeBits(const QString &password)
{
    double bits = 0;
    const auto natural = [](qsizetype letters, qsizetype vowels) { return letters >= 4 && vowels * 10 >= letters * 3 && vowels * 20 <= letters * 13; };
    for (qsizetype i = 0; i < password.size();) {
        qsizetype end = i, vowels = 0;
        while (end < password.size() && password.at(end).isLetter()) {
            vowels += u"aeiouy"_s.contains(password.at(end).toLower().decomposition().isEmpty() ? password.at(end).toLower() : password.at(end).toLower().decomposition().at(0));
            ++end;
        }
        if (end == i) {
            bits += password.at(i).isDigit() ? 3.3 : 5;
            ++i;
            continue;
        }
        // "Casa", "casa" e "CASA" são jeitos de escrever; "cAsA" já não
        const QString run = password.mid(i, end - i), rest = run.mid(1);
        const bool written = rest == rest.toLower() || run == run.toUpper();
        bits += written && natural(end - i, vowels) ? 6 + 2.2 * double(end - i) : 5.7 * double(end - i);
        i = end;
    }
    return bits;
}

double passwordBits(const QString &password)
{
    // Comuns no Brasil e fora do dicionário (inglês) da biblioteca
    static const char *words[] = {
        "senha", "senhas", "mudar", "mudar123", "acesso", "entrar", "cofre", "segredo", "usuario", "administrador", "sistema", "computador", "internet",
        "pvault", "perspicio", "brasil", "brasileiro", "saopaulo", "riodejaneiro", "bahia", "minas", "brasilia", "curitiba", "recife", "fortaleza", "salvador",
        "flamengo", "corinthians", "palmeiras", "santos", "saopaulofc", "vasco", "botafogo", "fluminense", "gremio", "internacional", "cruzeiro", "atletico",
        "amor", "teamo", "amoreterno", "minhavida", "familia", "felicidade", "saudade", "querida", "princesa", "gatinha", "gatinho", "amigos", "vida",
        "deus", "jesus", "jesuscristo", "deusefiel", "maria", "nossasenhora", "igreja", "biblia",
        "jose", "joao", "antonio", "francisco", "carlos", "paulo", "pedro", "lucas", "luiz", "marcos", "luis", "gabriel", "rafael", "daniel", "marcelo", "bruno",
        "eduardo", "felipe", "rodrigo", "fernando", "gustavo", "leonardo", "ricardo", "fabio", "ana", "francisca", "antonia", "adriana", "juliana", "marcia",
        "fernanda", "patricia", "aline", "sandra", "camila", "amanda", "bruna", "jessica", "leticia", "julia", "luciana", "vanessa", "mariana", "beatriz",
        "janeiro", "fevereiro", "marco", "abril", "maio", "junho", "julho", "agosto", "setembro", "outubro", "novembro", "dezembro",
        "segunda", "terca", "quarta", "quinta", "sexta", "sabado", "domingo", "verao", "inverno", "outono", "primavera",
        "marinha", "exercito", "aeronautica", "policia", "quartel", "trabalho", "escola", "faculdade", "empresa", "banco", "dinheiro",
        "cachorro", "gato", "futebol", "musica", "carro", "moto", "casa", "praia", "chocolate", "cerveja", "banana", "abacaxi", nullptr};
    if (password.isEmpty())
        return 0;
    // O custo cresce com o quadrado do tamanho; 100 caracteres já passam da nota máxima
    QByteArray utf8 = password.left(100).toUtf8();
    const double bits = qMin(ZxcvbnMatch(utf8.constData(), words, nullptr), wordLikeBits(password));
    wipe(utf8);
    return bits;
}

int passwordScore(const QString &password)
{
    const double bits = passwordBits(password);
    return bits < 28 ? 0 : bits < 40 ? 1 : bits < 55 ? 2 : bits < 75 ? 3 : 4;
}
