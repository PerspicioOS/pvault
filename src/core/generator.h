// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once
#include <QString>

// Gerador de senhas com o gerador aleatório da libsodium (sem viés de módulo)
struct PasswordRules
{
    int length = 20;            // 4 a 128
    bool upper = true, lower = true, digits = true, symbols = true;
    bool avoidAmbiguous = false; // sem I l 1 O 0 o |

    QString generate() const;    // ao menos um caractere de cada grupo ligado
    // log2 da quantidade de senhas que podem sair, descontadas as que não têm todos os grupos
    double entropyBits() const;
    int alphabetSize() const;
};

// Senha mestra digitada: 0 (muito fraca) a 4 (forte), pelos bits que a libzxcvbn estima contra
// quem tenta palavras comuns, nomes, datas, teclas vizinhas e repetições, com um reforço de
// palavras em português. É uma estimativa: não vê o que só um conhecido saberia.
double passwordBits(const QString &password);
int passwordScore(const QString &password);
constexpr int kWeakScore = 0;    // até aqui, criar um cofre ou trocar a senha pede confirmação
