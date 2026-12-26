// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#pragma once

// Proteções do processo, aplicadas antes de qualquer segredo: sem despejo de memória em falhas e
// restrição de leitura via ptrace. M_PERTURB não garante limpeza global.
namespace Hardening {

// Devolve false se o sistema recusou ou não manteve alguma delas; o programa segue e avisa
bool apply();
bool active();      // confere de novo com o núcleo

}
