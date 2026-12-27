/* the same checks with libu8ident and libu8ident_c */
#include <stdio.h>
#include <stdint.h>
#include HDR

static int fails;

static void check(const char *id, int want_ok) {
    enum u8id_errors r = u8ident_check((const uint8_t *)id, NULL);
    if ((r >= U8ID_EOK) != want_ok) {
        printf("FAIL %s: %d\n", id, r);
        fails++;
    } else
        printf("ok %s: %d\n", id, r);
}

int main(void) {
    if (u8ident_init(U8ID_PROFILE_TR39_4, U8ID_NFC, 0) < 0)
        return 2;
    check("café", 1);
    check("ascii_name", 1);
    u8ident_free();
    u8ident_init(U8ID_PROFILE_TR39_4, U8ID_NFC, 0);
    /* Latin with a Cyrillic а: not allowed with the moderately restrictive profile */
    check("p\xd0\xb0ypal", 0);
    u8ident_free();
    return fails;
}
