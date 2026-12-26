// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Perspicio OS
#include "hardening.h"

#include <malloc.h>
#include <sys/prctl.h>
#include <sys/resource.h>

namespace Hardening {

bool apply()
{
    // M_PERTURB é defesa adicional. A glibc pode omitir blocos no tcache,
    // e o ajuste não alcança todas as cópias internas do Qt ou QML.
    const bool perturbRequested = ::mallopt(M_PERTURB, 0x5C) == 1;
    const rlimit none{0, 0};
    const bool limited = ::setrlimit(RLIMIT_CORE, &none) == 0;
    const bool hidden = ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
    return perturbRequested && limited && hidden && active();
}

bool active()
{
    rlimit core{};
    return ::prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 && ::getrlimit(RLIMIT_CORE, &core) == 0 && core.rlim_cur == 0;
}

}
