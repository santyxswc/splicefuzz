/*
 * @file null-dereference.c
 * @brief A name that is not in the table, and is used without asking.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

#include "mark.h"

/** @brief An entry of the table. */
struct entry {
    /** Its name. */
    char name;
    /** Its value. */
    int value;
};

/** The table. */
static const struct entry entries[] = {{'a', 1}, {'b', 2}};

/**
 * @brief Looks for a name.
 *
 * @param[in] name The name.
 *
 * @return The entry.
 *
 * @retval NULL There is none.
 */
__attribute__((noinline)) static const struct entry *find(char name) {
    for (size_t at = 0; at < sizeof entries / sizeof *entries; at++) {
        if (entries[at].name == name) {
            return &entries[at];
        }
    }
    return NULL;
}

/**
 * @brief Reads the value of a name, and has the bug.
 *
 * @param[in] name The name.
 *
 * @return The value.
 */
__attribute__((noinline)) static int value_of(char name) {
    const volatile struct entry *entry = find(name);
    BUG_MARK("null-dereference", entry == NULL);
    return entry->value;
}

int main(void) {
    char text[64];
    size_t length = bug_input(text, sizeof text);
    if (length < 2) {
        return 0;
    }
    /* The value, or the opposite one. */
    if (text[0] == '-') {
        return -value_of(text[1]) == 7;
    }
    return value_of(text[0]) == 7;
}
