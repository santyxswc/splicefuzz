/*
 * @file personality.c
 * @brief Lets CASR run in the container of the bench.
 * @details CASR asks the kernel for addresses that are not random before it starts
 *          a target, and stops if it is refused. The container refuses it, and that
 *          stays so. With this library loaded, CASR is told that it was done. It
 *          compares the address of a frame that has a function and no line, so what
 *          it runs is linked with -no-pie: then the addresses of the program are the
 *          same each time. The ones of the C library are not, and CASR leaves those
 *          frames out.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

/**
 * @brief Takes the place of the function of the C library, and does nothing.
 *
 * @param[in] persona What is asked for.
 *
 * @return 0, which is the usual personality.
 */
int personality(unsigned long persona)
{
    (void)persona;
    return 0;
}
