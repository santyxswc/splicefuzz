/*
 * @file no-core.c
 * @brief Keeps the crashes of a target from the core dump handler of the host.
 * @details AFL++ sets the limit for core dumps to 0. If the host pipes core
 *          dumps to a program, the kernel ignores that limit and starts the
 *          program at each crash. It does not for a process that says that it
 *          is not dumpable. Linked into the targets of AFL++ only: libFuzzer
 *          ends with an exit code.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

#include <sys/prctl.h>

/** @brief Runs before main. */
__attribute__((constructor)) static void refuse_core_dumps(void)
{
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}
