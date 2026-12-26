/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021,2022,2026 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
*/
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdbool.h>
#include "u8id_private.h"
#include "u8ident.h"
#include "u8idscr.h"
#ifdef HAVE_CROARING
#  include "u8idroar.h"
#endif
#define EXTERN_SCRIPTS
#include "unitr39.h"
#include "medial.h"
#undef EXTERN_SCRIPTS
#ifdef HAVE_CONFUS
#  ifndef HAVE_CROARING
#    define EXTERN_SCRIPTS
#  endif
#  include "confus.h"
#endif

#if U8ID_TR31 != 3 /* != TR39 */
static char buf[128]; // for hex display
#endif

// private access
unsigned u8ident_options(void);
enum u8id_profile u8ident_profile(void);
#ifndef U8ID_PROFILE_TR39
char *enc_utf8(char *dest, size_t *lenp, const uint32_t cp);
#endif

static inline bool is_profile_6(void) {
  return u8ident_profile() == 6 || u8ident_profile() == C11_6;
}
// the profiles which restrict the scripts and the marks
static inline bool is_restricted(void) {
  return u8ident_profile() < 5 || u8ident_profile() == TR39_4;
}
// static inline bool is_profile_4(void) {
//   return u8ident_profile() == 4 || u8ident_profile() == TR39_4;
// }

// check if the library can be used without init: script lookups, default checks
void test_scripts_no_init(void) {
#if defined(HAVE_CROARING) && !defined(U8ID_PROFILE_TR39)
  // well, this needs an init
  assert(!u8ident_roar_init());
#endif
  assert(u8ident_get_script(0x41) == 2);
  assert(u8ident_get_script(0x5a) == 2);
  assert(strcmp(u8ident_script_name(0), "Common") == 0);
  assert(strcmp(u8ident_script_name(1), "Inherited") == 0);
  assert(strcmp(u8ident_script_name(u8ident_get_script(0x2EB)), "Bopomofo") ==
         0);
  assert(strcmp(u8ident_script_name(u8ident_get_script(0x371)), "Greek") == 0);
  assert(strcmp(u8ident_script_name(u8ident_get_script(0x3132)), "Hangul") ==
         0);
  assert(!u8ident_get_scx(0x3132));
  const struct scx *scx = u8ident_get_scx(0x309A);
  assert(scx);
  assert(scx->gc == GC_Mn);
  assert(strlen(scx->scx) == 2);
  assert(scx->scx[0] == 0x11); // Hiragana
  assert(scx->scx[1] == 0x12); // Katakana
  scx = u8ident_get_scx(0x30FC);
  assert(scx);
  assert(scx->gc == GC_Lm);
  assert(strlen(scx->scx) == 2);
  assert(scx->scx[0] == 0x11); // Hiragana
  assert(scx->scx[1] == 0x12); // Katakana
  scx = u8ident_get_scx(0x064B);
  assert(scx);
  assert(scx->gc == GC_Mn);
  assert(strlen(scx->scx) == 2);
  assert(scx->scx[0] == 0x03); // Arab
  assert(strcmp(u8ident_script_name((uint8_t)scx->scx[0]), "Arabic") == 0);
  assert(strcmp(u8ident_script_name((uint8_t)scx->scx[1]), "Syriac") == 0);
#ifndef DISABLE_CHECK_XID
#ifndef U8ID_PROFILE_TR39
  assert(!isID_start('0'));
  assert(!isXID_start('0'));
  assert(!isALLOWED_start('0'));
  assert(!isC11_start('0'));
#endif
#  if (!defined(U8ID_NORM) || U8ID_NORM == 1) && !defined(U8ID_PROFILE_TR39)
  assert(!isC23_start('0'));
#  endif
  assert(!isTR39_start('0'));
  assert(!isALLUTF8_start('0'));
  assert(!isASCII_start('0'));
#ifndef U8ID_PROFILE_TR39
  assert(isID_cont('0'));
  assert(isXID_cont('0'));
  assert(isALLOWED_cont('0'));
  assert(isC11_cont('0'));
#endif
#  if (!defined(U8ID_NORM) || U8ID_NORM == 1) && !defined(U8ID_PROFILE_TR39)
  assert(isC23_cont('0'));
#  endif
  assert(isTR39_cont('0'));
  assert(isALLUTF8_cont('0'));
  assert(isASCII_cont('0'));

#ifndef U8ID_PROFILE_TR39
  assert(!isID_start('$'));
  assert(!isXID_start('$'));
  assert(!isID_cont('$'));
  assert(!isXID_cont('$'));
  assert(!isALLOWED_start('$'));
  assert(!isALLOWED_cont('$'));
#endif
  // GH #25: It is implementation-defined if $ is allowed in identifiers
#  ifdef ALLOW_DOLLAR /* default */
#ifndef U8ID_PROFILE_TR39
  assert(isC11_start('$'));
#endif
  assert(isTR39_start('$'));
#ifndef U8ID_PROFILE_TR39
  assert(isC23_start('$'));
  assert(isC11_cont('$'));
#endif
  assert(isTR39_cont('$'));
#ifndef U8ID_PROFILE_TR39
  assert(isC23_cont('$'));
#endif
#  else
#ifndef U8ID_PROFILE_TR39
  assert(!isC11_start('$'));
#endif
  assert(!isTR39_start('$'));
#ifndef U8ID_PROFILE_TR39
  assert(!isC23_start('$'));
  assert(!isC11_cont('$'));
#endif
  assert(!isTR39_cont('$'));
#ifndef U8ID_PROFILE_TR39
  assert(!isC23_cont('$'));
#endif
#  endif

#ifndef U8ID_PROFILE_TR39
  assert(isALLOWED_cont(0x27));  // '
  assert(!isALLOWED_cont(0x26)); // &
#endif
#  if (!defined(U8ID_NORM) || U8ID_NORM == 1) && !defined(U8ID_PROFILE_TR39)
  assert(isC23_cont(0x311)); // ̑
#  endif

#ifndef U8ID_PROFILE_TR39
  assert(u8ident_get_idtypes(0x102E2) == (U8ID_Obsolete | U8ID_Not_XID));
#endif
#endif
  // check that no list elements can be merged
#if !defined DISABLE_CHECK_XID && !defined ENABLE_CHECK_XID
  for (size_t i = 0; i < ARRAY_SIZE(xid_script_list) - 1; i++) {
    const struct sc *r = &xid_script_list[i];
    const struct sc *n = &xid_script_list[i + 1];
    assert(r->from <= r->to);
    assert(r->to <= n->from);
    if (r->to + 1 >= n->from) {
      if (r->scr == n->scr)
        printf("ERROR U+%X .. U+%X both with SC %d\n", r->to, n->from, r->scr);
      assert(r->scr != n->scr); // can not be merged
    }
    // if (r->to + 1 != n->from) {
    //   printf("  Unknown at U+%X .. U+%X Zzzz\n", r->to + 1, n->from - 1);
    // }
  }
#endif
  for (size_t i = 0; i < ARRAY_SIZE(nonxid_script_list) - 1; i++) {
    const struct sc *r = &nonxid_script_list[i];
    const struct sc *n = &nonxid_script_list[i + 1];
    assert(r->from <= r->to);
    assert(r->to <= n->from);
    if (r->to + 1 >= n->from) {
      if (r->scr == n->scr)
        printf("ERROR U+%X .. U+%X both with SC %d\n", r->to, n->from, r->scr);
      assert(r->scr != n->scr); // can not be merged
    }
  }
#ifndef DISABLE_CHECK_XID
#ifndef U8ID_PROFILE_TR39
  for (size_t i = 0; i < ARRAY_SIZE(allowed_id_list) - 1; i++) {
    const struct range_bool *r = &allowed_id_list[i];
    const struct range_bool *n = &allowed_id_list[i + 1];
    assert(r->from <= r->to);
    assert(r->to + 1 < n->from); // can not be merged
  }
  for (size_t i = 0; i < ARRAY_SIZE(idtype_list) - 1; i++) {
    const struct range_short *r = &idtype_list[i];
    const struct range_short *n = &idtype_list[i + 1];
    assert(r->from <= r->to);
    assert(r->to <= n->from);
    if (r->to + 1 >= n->from)
      assert(r->types != n->types); // can not be merged
  }
#endif
#endif
}

#if U8ID_TR31 != 3 /* != TR39 */
static int sign(int i) { return (i < 0) ? -1 : (i == 0) ? 0 : 1; }
static char *xstr(const char *s) {
  unsigned i;
  memset(buf, 0, sizeof(buf));
  for (i = 0; i < strlen(s); i++) {
    snprintf(&buf[i * 2], 128 - (i * 2), "%02x", (unsigned char)s[i]);
  }
  // buf[i] = 0;
  return buf;
}
#endif
#define CHECK_RET(ret, wanted, ctx)                                            \
  do {                                                                         \
    check_ret(ret, wanted, ctx);                                               \
    assert(ret == wanted);                                                     \
  } while (0)

static void check_ret(int ret, enum u8id_errors wanted, int ctx) {
  if (ret != wanted) {
    if (ret == U8ID_EOK_NORM) {
      printf("ERROR %s in profile %u, expected %s.\n", // print hexstr diff?
             u8ident_errstr(ret), u8ident_profile(), u8ident_errstr(wanted));
      return;
    }
    const char *scripts = u8ident_existing_scripts(ctx);
    if (ret)
      printf("ERROR %s U+%X %s in profile %u, expected %s. Have scripts: %s\n",
             u8ident_failed_script_name(ctx), u8ident_failed_char(ctx),
             u8ident_errstr(ret), u8ident_profile(), u8ident_errstr(wanted),
             scripts);
    else
      printf("ERROR %s in profile %u, expected %s. Have scripts: %s\n",
             u8ident_errstr(ret), u8ident_profile(), u8ident_errstr(wanted),
             scripts);
    free((void *)scripts);
  }
}

// check if a script is detected and added properly
void test_script(void) {
  int ctx = u8ident_new_ctx();
  // first in a range 0x0388 .. 0x03E1
  assert(strEQc(u8ident_script_name(u8ident_get_script(0x388)), "Greek"));
  // middle
  assert(strEQc(u8ident_script_name(u8ident_get_script(0x3BB)), "Greek"));
  // last
  assert(strEQc(u8ident_script_name(u8ident_get_script(0x3E1)), "Greek"));
  // Δ Greek is currently not latin-greek confusable
  int ret = u8ident_check((const uint8_t *)"Δ2", NULL);
  CHECK_RET(ret, U8ID_EOK, ctx); // Greek only
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  const char *s = u8ident_existing_scripts(ctx);
  assert(strcmp(s, "Greek") == 0);
  free((char *)s);
#endif

  ret = u8ident_check((const uint8_t *)"aΔ", NULL); // Latin + Greek
  // Moderately Restrictive disallows Latin + Greek, also in this order.
  // Only C26/TR39_4 allows Greek with Latin.
  // A compile-time U8ID_PROFILE overrides the runtime profile.
#ifdef U8ID_PROFILE
  const int profile = U8ID_PROFILE;
#else
  const int profile = u8ident_profile();
#endif
  if (profile < 5) {
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, ctx);
  } else {
    CHECK_RET(ret, U8ID_EOK, ctx);
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5
    s = u8ident_existing_scripts(ctx);
    assert(strEQc(s, "Greek, Latin"));
    free((char *)s);
#endif
  }
  assert(u8ident_free_ctx(ctx) == 0);
}

struct norms_t {
  const char *id;
  const char *norm;
  const int result;
};

#if U8ID_TR31 != 3 /* != TR39 */
static void testnorm(const char *name, const struct norms_t *testids) {
  struct norms_t *p;
  for (p = (struct norms_t *)testids; p->id; p++) {
    char *norm = u8ident_normalize(p->id, strlen(p->id));
    assert(norm);
    if (strcmp(p->norm, norm) != 0) {
      printf("%s[%ld]: %s [%s] != ", name, (long)(p - testids), p->norm,
             xstr(p->norm));
      printf("%s [%s]\n", norm, xstr(norm));
    }
    if (sign(strcmp(p->id, norm)) != sign(p->result))
      printf("%s[%ld]: %s [%s] => %d\n", name, (long)(p - testids), p->id,
             xstr(p->id), strcmp(p->id, norm));
    assert(strcmp(norm, p->norm) == 0);
    assert(sign(strcmp(p->id, norm)) == sign(p->result));
    free(norm);
  }
  // every code point, alone and before two non-composing marks: no crash,
  // no overflow (check-asan), and the result is stable
  for (uint32_t cp = 0x80; cp < 0x30000; cp++) {
    char buf[16];
    int l = 0;
    if (cp >= 0xD800 && cp <= 0xDFFF)
      continue;
    if (cp < 0x800) {
      buf[l++] = (char)(0xC0 | (cp >> 6));
    } else if (cp < 0x10000) {
      buf[l++] = (char)(0xE0 | (cp >> 12));
      buf[l++] = (char)(0x80 | ((cp >> 6) & 0x3F));
    } else {
      buf[l++] = (char)(0xF0 | (cp >> 18));
      buf[l++] = (char)(0x80 | ((cp >> 12) & 0x3F));
      buf[l++] = (char)(0x80 | ((cp >> 6) & 0x3F));
    }
    buf[l++] = (char)(0x80 | (cp & 0x3F));
    for (int marks = 0; marks < 2; marks++) {
      char *norm, *norm2;
      if (marks) {
        memcpy(&buf[l], "\xcc\x87\xcc\xa3" "b", 6); // U+0307 U+0323 b
        l += 5;
      }
      buf[l] = '\0';
      norm = u8ident_normalize(buf, l);
      assert(norm);
      norm2 = u8ident_normalize(norm, strlen(norm));
      assert(norm2);
      if (strcmp(norm, norm2) != 0)
        printf("%s U+%04X: [%s] not stable\n", name, cp, xstr(norm));
      assert(strcmp(norm, norm2) == 0);
      free(norm);
      free(norm2);
    }
  }
}
#endif

/*
  all differences: unichars -a '\pL' 'NFC ne NFKC'

  sub wstr($) {
    join('',map{sprintf'\x%02x',$_} unpack 'W*', encode_utf8 $_[0]);
  }
  ./mktest-norm.pl
  Café [\x43\x61\x66\x65\xcc\x81]:
  NFC:  Café [\x43\x61\x66\xc3\xa9]
  NFKC: Café [\x43\x61\x66\xc3\xa9]
  FCC:  Café [\x43\x61\x66\xc3\xa9]
  NFD:  Café [\x43\x61\x66\x65\xcc\x81]
  NFKD: Café [\x43\x61\x66\x65\xcc\x81]
  FCD:  Café [\x43\x61\x66\x65\xcc\x81]

  Café [\x43\x61\x66\xc3\xa9]:
  NFC:  Café [\x43\x61\x66\xc3\xa9]
  NFKC: Café [\x43\x61\x66\xc3\xa9]
  FCC:  Café [\x43\x61\x66\xc3\xa9]
  NFD:  Café [\x43\x61\x66\x65\xcc\x81]
  NFKD: Café [\x43\x61\x66\x65\xcc\x81]
  FCD:  Café [\x43\x61\x66\xc3\xa9]

  ᾇ [\xe1\xbe\x87]:
  NFC:  ᾇ [\xe1\xbe\x87]
  NFKC: ᾇ [\xe1\xbe\x87]
  FCC:  ᾇ [\xe1\xbe\x87]
  NFD:  ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]
  NFKD: ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]
  FCD:  ᾇ [\xe1\xbe\x87]

  ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]:
  NFC:  ᾇ [\xe1\xbe\x87]
  NFKC: ᾇ [\xe1\xbe\x87]
  FCC:  ᾇ [\xe1\xbe\x87]
  NFD:  ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]
  NFKD: ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]
  FCD:  ᾇ [\xce\xb1\xcc\x94\xcd\x82\xcd\x85]

  ǅŀ [\xc7\x85\xc5\x80]: \x{1c5}\x{140}
  NFC:  ǅŀ [\xc7\x85\xc5\x80]
  NFKC: Džl· [\x44\xc5\xbe\x6c\xc2\xb7]
  FCC:  ǅŀ [\xc7\x85\xc5\x80]
  NFD:  ǅŀ [\xc7\x85\xc5\x80]
  NFKD: Džl· [\x44\x7a\xcc\x8c\x6c\xc2\xb7]
  FCD:  ǅŀ [\xc7\x85\xc5\x80]

  Džl· [\x44\xc5\xbe\x6c\xc2\xb7]:
  NFC:  Džl· [\x44\xc5\xbe\x6c\xc2\xb7]
  NFKC: Džl· [\x44\xc5\xbe\x6c\xc2\xb7]
  FCC:  Džl· [\x44\xc5\xbe\x6c\xc2\xb7]
  NFD:  Džl· [\x44\x7a\xcc\x8c\x6c\xc2\xb7]
  NFKD: Džl· [\x44\x7a\xcc\x8c\x6c\xc2\xb7]
  FCD:  Džl· [\x44\xc5\xbe\x6c\xc2\xb7]
*/
#if !defined U8ID_NORM || U8ID_NORM == NFKC
void test_norm_nfkc(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Caf" "\xc3\xa9", -1}, // U+301 => U+E9
    {"Caf" "\xc3\xa9", "Caf" "\xc3\xa9", 0},   // U+E9  => U+E9
    // Greek Small Letter Alpha with Dasia and Perispomeni and Ypogegrammeni
    {"\xce\xb1" "\xcc\x94" "\xcd\x85" "\xcd\x82", "\xe1\xbe\x87", -19}, // ᾇ => U+1f87 with reorder
    {"\xc7\x85\xc5\x80", "\x44\xc5\xbe\x6c\xc2\xb7", 1}, // ǅŀ
    {"\xea\xb0\x80", "\xea\xb0\x80", 0}, // Hangul U+AC00 stays
    {"\xe1\x84\x80\xe1\x85\xa1", "\xea\xb0\x80", -1}, // jamos => U+AC00
    {"\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", "\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", 0}, // U+AC01 U+10FFFF
    {"q\xcc\x81" "b", "q\xcc\x81" "b", 0}, // pending non-composing mark
    {"q\xcc\x87\xcc\xa3" "b", "q\xcc\xa3\xcc\x87" "b", -1}, // two pending marks, reordered
    {"\xef\xbc\x81", "!", 1}, // U+FF01 => first entry of the 1-byte table
    {"\xe0\xa5\x98\xef\xbd\x97", "\xe0\xa4\x95\xe0\xa4\xbc" "w", 1}, // U+0958 U+FF57, excluded from composition
    {NULL, NULL, 0},
      // clang-format on
  };
#endif
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NFKC, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("NFKC", testids);
#endif

  char *norm = NULL;
  int ret = u8ident_check((const uint8_t *)"Cafe\xcc\x81", &norm);
  if (u8ident_tr31() != U8ID_TR31_C23) { // which demands NFC already
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
    assert(strEQc(norm, "Caf\xc3\xa9"));
  }
  free(norm);
}
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFC
void test_norm_nfc(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Caf" "\xc3\xa9", -1}, // U+301 => U+E9
    {"Caf" "\xc3\xa9", "Caf" "\xc3\xa9", 0},   // U+E9  => U+E9
    {"\xce\xb1" "\xcc\x94" "\xcd\x85" "\xcd\x82", "\xe1\xbe\x87", -19}, // => U+1f87 with reorder
    {"\x44\x7a\xcc\x8c\x6c\xc2\xb7", "\x44\xc5\xbe\x6c\xc2\xb7", -75}, // ǅŀ
    {"\xea\xb0\x80", "\xea\xb0\x80", 0}, // Hangul U+AC00 stays
    {"\xe1\x84\x80\xe1\x85\xa1", "\xea\xb0\x80", -1}, // jamos => U+AC00
    {"\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", "\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", 0}, // U+AC01 U+10FFFF
    {"q\xcc\x81" "b", "q\xcc\x81" "b", 0}, // pending non-composing mark
    {"q\xcc\x87\xcc\xa3" "b", "q\xcc\xa3\xcc\x87" "b", -1}, // two pending marks, reordered
    {"\xcd\xbe", ";", 1}, // U+037E => first entry of the 1-byte table
    {"\xe0\xa5\x98\xef\xbd\x97", "\xe0\xa4\x95\xe0\xa4\xbc\xef\xbd\x97", 1}, // U+0958 excluded from composition
    {NULL, NULL, 0},
      // clang-format on
  };
#endif
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NFC, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("NFC", testids);
#endif

  // which demands NFC already, so fails on XID earlier
  if (u8ident_tr31() != U8ID_TR31_C23) {
    char *norm = NULL;
    int ret = u8ident_check((const uint8_t *)"Cafe\xcc\x81", &norm);
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
    assert(strEQc(norm, "Caf\xc3\xa9"));
    free(norm);
  }
}
#endif
#if !defined U8ID_NORM || U8ID_NORM == FCC
void test_norm_fcc(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Caf" "\xc3\xa9", -1}, // U+301 => U+E9
    {"Caf" "\xc3\xa9",  "Caf" "\xc3\xa9", 0},  // U+E9  => U+E9
    {"\xce\xb1\xcc\x94\xcd\x82\xcd\x85", "\xe1\xbe\x87", -19},   // U+1f87
    {"\xc7\x85\xc5\x80", "\xc7\x85\xc5\x80", 0}, // ǅŀ
    {"\xea\xb0\x80", "\xea\xb0\x80", 0}, // Hangul U+AC00 stays
    {"\xe1\x84\x80\xe1\x85\xa1", "\xea\xb0\x80", -1}, // jamos => U+AC00
    {"\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", "\xea\xb0\x81\xf4\x8f\xbf\xbf" "aa", 0}, // U+AC01 U+10FFFF
    {"q\xcc\x81" "b", "q\xcc\x81" "b", 0}, // pending non-composing mark
    // only contiguous compositions: U+316 does not compose with a, and
    // blocks U+301 (NFC: á U+316)
    {"a\xcc\x96\xcc\x81", "a\xcc\x96\xcc\x81", 0},
    {"\xc3\xa1\xcc\x96", "a\xcc\x96\xcc\x81", 1},
    // contiguous after reordering: a U+301 U+323 => ạ U+301
    {"a\xcc\x81\xcc\xa3", "\xe1\xba\xa1\xcc\x81", -1},
    {NULL, NULL, 0},
      // clang-format on
  };
#endif
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_FCC, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("FCC", testids);
#endif
}
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFKD
void test_norm_nfkd(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Cafe" "\xcc\x81", 0},  // U+301 => U+301
    {"Caf" "\xc3\xa9",  "Cafe" "\xcc\x81", 94},  // U+E9  => U+301
    {"\xe1\xbe\x87", "\xce\xb1\xcc\x94\xcd\x82\xcd\x85", 19}, // U+1f87 => exc: α U+03B1 U+0314 U+0342 U+0345
    {"\xc7\x85\xc5\x80", "\x44\x7a\xcc\x8c\x6c\xc2\xb7", 1}, // ǅŀ
    {"\x44\xc5\xbe\x6c\xc2\xb7", "\x44\x7a\xcc\x8c\x6c\xc2\xb7", 1}, // ǅŀ
    {"\xea\xb0\x80", "\xe1\x84\x80\xe1\x85\xa1", 1}, // Hangul U+AC00 => 2 jamos
    {"\xea\xb0\x81", "\xe1\x84\x80\xe1\x85\xa1\xe1\x86\xa8", 1}, // U+AC01 => 3 jamos
    {"\xef\xbc\x81", "!", 1}, // U+FF01 => first entry of the 1-byte table
    {"\xe0\xa5\x98\xef\xbd\x97", "\xe0\xa4\x95\xe0\xa4\xbc" "w", 1}, // U+0958 U+FF57
    {NULL, NULL, 0},
      // clang-format on
  };
#endif
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NFKD, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("NFKD", testids);
#endif

#if U8ID_TR31 != 3 /* != TR39 */
  char *norm = NULL;
  int ret = u8ident_check((const uint8_t *)"Caf\xc3\xa9", &norm);
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
  assert(strEQc(norm, "Cafe\xcc\x81"));
  free(norm);
#endif
}
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFD
void test_norm_nfd(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Cafe" "\xcc\x81", 0},  // U+301 => U+301
    {"Caf" "\xc3\xa9",  "Cafe" "\xcc\x81", 94}, // U+E9  => U+301
    {"\xe1\xbe\x87", "\xce\xb1\xcc\x94\xcd\x82\xcd\x85", 19},   // U+1f87 => exc: α U+03B1 U+0314 U+0342 U+0345
    {"\xc7\x85\xc5\x80", "\xc7\x85\xc5\x80", 0}, // ǅŀ
    {"\x44\xc5\xbe\x6c\xc2\xb7", "\x44\x7a\xcc\x8c\x6c\xc2\xb7", 1}, // ǅŀ
    {"\xea\xb0\x80", "\xe1\x84\x80\xe1\x85\xa1", 1}, // Hangul U+AC00 => 2 jamos
    {"\xea\xb0\x81", "\xe1\x84\x80\xe1\x85\xa1\xe1\x86\xa8", 1}, // U+AC01 => 3 jamos
    {"\xcd\xbe", ";", 1}, // U+037E => first entry of the 1-byte table
    {NULL, NULL, 0},
      // clang-format on
  };
#endif
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NFD, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("NFD", testids);
#endif

#if U8ID_TR31 != 3 /* != TR39 */
  char *norm = NULL;
  int ret = u8ident_check((const uint8_t *)"Caf\xc3\xa9", &norm);
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
  assert(strEQc(norm, "Cafe\xcc\x81"));
  free(norm);
#endif
}
#endif
#if !defined U8ID_NORM || U8ID_NORM == FCD
void test_norm_fcd(void) {
#if U8ID_TR31 != 3 /* != TR39 */
  const struct norms_t testids[] = {
      // clang-format off
    {"abcd", "abcd", 0},
    {"Cafe" "\xcc\x81", "Cafe" "\xcc\x81", 0}, // U+301 => U+301
    {"Caf" "\xc3\xa9",  "Caf" "\xc3\xa9", 0},  // U+E9  => U+E9
    {"\xe1\xbe\x87", "\xe1\xbe\x87", 0},       // U+1f87
    {"\xce\xb1\xcc\x94\xcd\x82\xcd\x85", "\xce\xb1\xcc\x94\xcd\x82\xcd\x85", 0},   // U+1f87
    {"\xc7\x85\xc5\x80", "\xc7\x85\xc5\x80", 0}, // ǅŀ
    {"\xea\xb0\x80", "\xea\xb0\x80", 0},         // Hangul U+AC00 stays
    {"\xea\xb0\x81\xcc\x81", "\xea\xb0\x81\xcc\x81", 0}, // U+AC01 U+301 stays
    // not FCD: only the offending segment is decomposed and reordered
    {"a\xcc\x81\xcc\xa3" "b", "a\xcc\xa3\xcc\x81" "b", -1}, // a U+301 U+323
    {"Caf\xc3\xa9\xcc\xa3", "Cafe\xcc\xa3\xcc\x81", 1},     // é U+323
    {"\xc3\xa9\xe1\xbe\x87\xcc\xa3",                         // é ᾇ U+323
     "\xc3\xa9\xce\xb1\xcc\xa3\xcc\x94\xcd\x82\xcd\x85", 1},
    {NULL, NULL, 0},
      // clang-format on
  };
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_FCD, 0));
#if U8ID_TR31 != 3 /* != TR39 */
  testnorm("FCD", testids);
#endif
#endif
  u8ident_free();
}
#endif

// latin plus greek or cyrillic is disallowed with profile 4
// only CFK or any Recommended script. No ctx here so Latin is first, and
// Bengali 2nd/ https://www.unicode.org/reports/tr39/#Mixed_Script_Detection
void test_mixed_scripts(int xid_check) {
  int ret;
  // printf("test_mixed_scripts(%d)\n", xid_check);
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  int xid = u8ident_tr31();
  ret = u8ident_check((const uint8_t *)"abcd", NULL);
  CHECK_RET(ret, U8ID_EOK, 0); // Latin only

  ret = u8ident_check((const uint8_t *)"aঅ", NULL); // Latin + Bengali U+985
#if !defined U8ID_PROFILE || U8ID_PROFILE > 3
  if (xid == U8ID_TR31_ASCII)
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else
    CHECK_RET(ret, U8ID_EOK, 0);
#else
  // 2 single script, 3 +CFK.
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#endif
  u8ident_free();

#if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  // Cyrillic U+430 + Latin, and Latin + Cyrillic: independent of the order
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  ret = u8ident_check((const uint8_t *)"\xd0\xb0"
                                       "bcx",
                      NULL);
  if (xid == U8ID_TR31_ASCII)
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  u8ident_free();
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  ret = u8ident_check((const uint8_t *)"x\xd0\xb0"
                                       "bc",
                      NULL);
  if (xid == U8ID_TR31_ASCII)
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  u8ident_free();
  // Arabic U+628 + Thai U+E44: two Recommended scripts without Latin
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  ret = u8ident_check((const uint8_t *)"\xd8\xa8\xe0\xb9\x84", NULL);
  if (xid == U8ID_TR31_ASCII)
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  u8ident_free();
#endif

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  // Latin + U+386 Greek
  ret = u8ident_check((const uint8_t *)"a\xce\x86", NULL);
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0); // c26 allows greek
#elif !defined U8ID_NORM || U8ID_NORM == NFKC || U8ID_NORM == NFC ||           \
    U8ID_NORM == FCC || U8ID_NORM == FCD
  CHECK_RET(ret, U8ID_EOK, 0);
#else
  CHECK_RET(ret, U8ID_EOK_NORM, 0); // U+386
#endif

  // decomposed, in all TR31 sets
  ret = u8ident_check((const uint8_t *)"Cafe\xcc\x81", NULL);
#if !defined U8ID_NORM || U8ID_NORM == NFKC || U8ID_NORM == NFC ||             \
    U8ID_NORM == FCC
  CHECK_RET(ret, U8ID_EOK_NORM, 0); // U+301
#else
  CHECK_RET(ret, U8ID_EOK, 0); // U+301
#endif

  ret = u8ident_check((const uint8_t *)"\xc3\xb7", NULL);
#ifdef DISABLE_CHECK_XID
  CHECK_RET(ret, U8ID_EOK, 0);
#else
  if (xid != U8ID_TR31_ALLUTF8) {
    CHECK_RET(ret, U8ID_ERR_XID, 0); // division sign U+F7 Sm forbidden as XID
    ret = u8ident_check((const uint8_t *)"\xc6\x80", NULL);
    // small letter b with stroke U+180 is in xid, but not allowed
    if (xid == U8ID_TR31_ALLOWED) {
      CHECK_RET(ret, U8ID_ERR_XID, 0);
      ret = u8ident_check((const uint8_t *)"\xe1\xac\x85", NULL);
      // Balinese U+1B05 is limited: not allowed because of its script
      if (is_restricted())
        CHECK_RET(ret, U8ID_ERR_SCRIPT, 0);
      else
        CHECK_RET(ret, U8ID_ERR_XID, 0);
    } else {
      CHECK_RET(ret, U8ID_EOK, 0);
      ret = u8ident_check((const uint8_t *)"\xe1\xac\x85", NULL);
      // Balinese U+1B05 is limited. TR39 fails earlier, with the same reason
      if (u8ident_tr31() == U8ID_TR31_TR39 && !is_restricted())
        CHECK_RET(ret, U8ID_ERR_XID, 0);
      else if (!is_profile_6())
        CHECK_RET(ret, U8ID_ERR_SCRIPT, 0);
      else
        CHECK_RET(ret, U8ID_EOK, 0);
    }
  } else {
    // division sign U+F7 Math_Symbol allowed without XID check.
    CHECK_RET(ret, U8ID_EOK, 0); // FIXME COMBINE
    ret = u8ident_check((const uint8_t *)"\xc6\x80", NULL);
    CHECK_RET(ret, U8ID_EOK, 0); // small letter b with stroke U+180
    ret = u8ident_check((const uint8_t *)"\xe1\xac\x85", NULL);
    if (!is_profile_6())
      CHECK_RET(ret, U8ID_ERR_SCRIPT, 0); // U+1B05 Balinese is limited
    else
      CHECK_RET(ret, U8ID_EOK, 0);
  }
#endif

#if U8ID_UNICODE_MAJOR < 15
  // GREEK SMALL LETTER LAMDA did have no LATIN counter-part then (it has now)
  ret = u8ident_check((const uint8_t *)"abcλ", NULL); // Greek
#  if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#  else
  CHECK_RET(ret, U8ID_EOK, 0);
#  endif
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  ret = u8ident_check((const uint8_t *)"abcλѝ", NULL); // Greek + Cyrillic
#  if !defined U8ID_PROFILE || U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#  elif !defined U8ID_NORM || U8ID_NORM == NFKC || U8ID_NORM == NFC ||         \
      U8ID_NORM == FCC || U8ID_NORM == FCD
  CHECK_RET(ret, U8ID_EOK, 0);
#  else
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#  endif
  u8ident_free();

#else // new UNICODE 16 confusables

  // Now confusable LATIN SMALL LETTER LAMBDA → GREEK SMALL LETTER LAMDA
  ret = u8ident_check((const uint8_t *)"abcΔ", NULL); // Greek
#  if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#  else
  CHECK_RET(ret, U8ID_EOK, 0);
#  endif
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, xid_check);
  // Cyrillic U+45D not Allowed anymore. replaced by U+45C
  ret = u8ident_check((const uint8_t *)"abcΔќ", NULL); // Greek + Cyrillic U+45C
#  if !defined U8ID_PROFILE || U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#  elif !defined U8ID_NORM || U8ID_NORM == NFKC || U8ID_NORM == NFC ||         \
      U8ID_NORM == FCC || U8ID_NORM == FCD
  CHECK_RET(ret, U8ID_EOK, 0);
#  else
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#  endif
  u8ident_free();

#endif // new UNICODE 16 confusables

  // U+386 Greek, U+985 Bengali. 37B confusable with latin
  ret = u8ident_check((const uint8_t *)"Άঅ", NULL);
  // TR39_4 is 4 + Greek with Latin: Greek + Bengali without Latin fails
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#elif U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#else
  CHECK_RET(ret, U8ID_EOK, 0); // multi-scripts allowed in 5 and 6
#endif

  // han + hangul is allowed, ditto hangul + han
  // han + katakana is allowed, ditto katakana + han
  // hiragana + katakana is allowed, ditto katakana + hiragana, ...
  u8ident_free();
}

// check if mixed scripts per ctx work
void test_mixed_scripts_with_ctx(void) {
  int ctx = u8ident_new_ctx(); // new ctx 1 (no Latin)
  // U+37B Greek confusable, but not Allowed anymore. Replaced by U+386
  int ret = u8ident_check((const uint8_t *)"Ά", NULL);
#if U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, ctx);
#else
  CHECK_RET(ret, U8ID_EOK, ctx); // Greek alone
#endif
  assert(u8ident_free_ctx(ctx) == 0);

  assert(!u8ident_init(u8ident_profile(), u8ident_norm(), u8ident_options()));
  int tr31 = u8ident_tr31();
  ctx = u8ident_new_ctx();
  assert(ctx == 1);
  // U+45D, replaced by U+45C
  ret = u8ident_check((const uint8_t *)"ќ", NULL); // Cyrillic alone
  // NFD to U+438,U+300 (d0b8cc800a)
#if U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, ctx);
#else
  CHECK_RET(ret, U8ID_EOK, ctx);
#endif
  assert(u8ident_free_ctx(ctx) == 0);

  // back to old empty ctx 0
  ret = u8ident_check((const uint8_t *)"aηώ", NULL);
  // TR39_4 allows Greek (not confusable)
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0); // Latin + Greek disallowed in 2-4
#elif U8ID_NORM == NFKD || U8ID_NORM == NFD
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#else
  CHECK_RET(ret, U8ID_EOK, 0); // Latin + Greek
                               // assert(ret >= 0); // Latin + Greek
#endif

  ctx = u8ident_new_ctx(); // new ctx
  ret = u8ident_check((const uint8_t *)"\u0710", NULL);
  if (tr31 == U8ID_TR31_ALLOWED || tr31 == U8ID_TR31_TR39) {
    // not allowed because of its script
    if (is_restricted())
      CHECK_RET(ret, U8ID_ERR_SCRIPT, ctx);
    else
      CHECK_RET(ret, U8ID_ERR_XID, ctx);
  } else {
#if !defined U8ID_PROFILE || U8ID_PROFILE < 6 || U8ID_PROFILE == TR39_4
    CHECK_RET(ret, U8ID_ERR_SCRIPT, ctx); // U+0710 Syriac is limited use
#else
    CHECK_RET(ret, U8ID_EOK, ctx); // 6 allows even these
#endif
  }
  assert(u8ident_free_ctx(ctx) == 0);
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  ctx = u8ident_new_ctx(); // new ctx
  // check legal and illegal 0x30FC runs. KATAKANA-HIRAGANA PROLONGED SOUND MARK
  ret = u8ident_check((const uint8_t *)"\u30fa\u30fc", NULL);
#if U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, ctx);
#else
  CHECK_RET(ret, U8ID_EOK, ctx);
#endif
  assert(u8ident_free_ctx(ctx) == 0);
  u8ident_free();

  // disallow Latin + 0x30FC
  ret = u8ident_check((const uint8_t *)"a\u30fc", NULL);
#if !defined U8ID_PROFILE || U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#else
  CHECK_RET(ret, U8ID_EOK, 0);
#endif
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  // Allow Latin plus other Japanese Lm VERTICAL KANA REPEAT MARK
  ret = u8ident_check((const uint8_t *)"a\u3031", NULL);
  if (tr31 == U8ID_TR31_ALLOWED) {
    // 3031 Lm is not in TR31_ALLOWED, just XID
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  } else {
#if defined U8ID_PROFILE && U8ID_PROFILE < 3
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
#else
    CHECK_RET(ret, U8ID_EOK, 0);
#endif
  }
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  ret = u8ident_check((const uint8_t *)"أحرارًا", NULL);
  // already NFC: only decomposing norms change it.
  // TR39 has the mark U+64B too, which is never composed.
#if U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#else
  CHECK_RET(ret, U8ID_EOK, 0);
#endif
  u8ident_free();
}

// The contexts are a set, not a stack: each one lives until it is deleted.
void test_contexts(void) {
  u8id_ctx_t ids[12];
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  u8id_ctx_t c1 = u8ident_new_ctx();
  assert(u8ident_add_script(SC_Thai) == 0);
  u8id_ctx_t c2 = u8ident_new_ctx();
  assert(c1 != 0 && c2 != 0 && c1 != c2);
  assert(!u8ident_has_script(SC_Thai)); // fresh
  assert(u8ident_add_script(SC_Greek) == 0);

  // changing to c1 or to the default context keeps c2
  assert(u8ident_set_ctx(c1) == 0);
  assert(u8ident_has_script(SC_Thai) && !u8ident_has_script(SC_Greek));
  assert(u8ident_set_ctx(0) == 0);
  assert(!u8ident_has_script(SC_Thai) && !u8ident_has_script(SC_Greek));
  assert(u8ident_set_ctx(c2) == 0);
  assert(u8ident_has_script(SC_Greek) && !u8ident_has_script(SC_Thai));
  // no such context: still in c2
  assert(u8ident_set_ctx(c2 + 97) == -1);
  assert(u8ident_free_ctx(c2 + 97) == -1);
  assert(u8ident_has_script(SC_Greek));

  // deleting c1 keeps c2, the current one
  assert(u8ident_free_ctx(c1) == 0);
  assert(u8ident_set_ctx(c1) == -1);
  assert(u8ident_free_ctx(c1) == -1);
  assert(u8ident_has_script(SC_Greek));
  // a new context is fresh, also with the id of a deleted one
  u8id_ctx_t c3 = u8ident_new_ctx();
  assert(c3 != 0 && c3 != c2);
  assert(!u8ident_has_script(SC_Thai) && !u8ident_has_script(SC_Greek));
  // deleting the current context returns to the one it was created in
  assert(u8ident_free_ctx(c3) == 0);
  assert(u8ident_has_script(SC_Greek));
  // deleting the default context forgets its scripts only
  assert(u8ident_set_ctx(0) == 0);
  assert(u8ident_add_script(SC_Hebrew) == 0);
  assert(u8ident_free_ctx(0) == 0);
  assert(u8ident_set_ctx(0) == 0 && !u8ident_has_script(SC_Hebrew));
  assert(u8ident_set_ctx(c2) == 0 && u8ident_has_script(SC_Greek));

  // more contexts than the 5 preallocated
  for (size_t i = 0; i < ARRAY_SIZE(ids); i++) {
    ids[i] = u8ident_new_ctx();
    assert(ids[i] != 0 && ids[i] != c2);
    for (size_t j = 0; j < i; j++)
      assert(ids[i] != ids[j]);
    assert(!u8ident_has_script(SC_Greek));
    assert(u8ident_add_script((uint8_t)(SC_Arabic + i)) == 0);
  }
  for (size_t i = 0; i < ARRAY_SIZE(ids); i++) {
    assert(u8ident_set_ctx(ids[i]) == 0);
    assert(u8ident_has_script((uint8_t)(SC_Arabic + i)));
    assert(i == 0 || !u8ident_has_script((uint8_t)(SC_Arabic + i - 1)));
  }
  assert(u8ident_set_ctx(c2) == 0 && u8ident_has_script(SC_Greek));

  // a failed init keeps the contexts
  assert(u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 1024) == -1);
  assert(u8ident_set_ctx(ids[11]) == 0);
  // u8ident_init deletes them all
  assert(!u8ident_init(u8ident_profile(), u8ident_norm(), u8ident_options()));
  assert(u8ident_set_ctx(c2) == -1 && u8ident_set_ctx(ids[11]) == -1);
  c1 = u8ident_new_ctx();
  assert(c1 == 1 && !u8ident_has_script(SC_Greek));
  u8ident_free();
}

#ifndef DISABLE_CHECK_XID
// the result of a check in a new context, without scripts
static int check_fresh(const char *s) {
  const u8id_ctx_t c = u8ident_new_ctx();
  const int ret = u8ident_check((const uint8_t *)s, NULL);
  assert(u8ident_free_ctx(c) == 0);
  return ret;
}
#endif

#if U8ID_TR31 == 3
// a valid identifier, which is not in NFC
static void check_tr39_nfc(const char *s, const char *nfc) {
  const u8id_ctx_t c = u8ident_new_ctx();
  char *norm = NULL;
  const int ret = u8ident_check((const uint8_t *)s, &norm);
  if (ret != U8ID_EOK_NORM || !norm || !strEQ(norm, nfc))
    printf("FAIL %s: %d %s, expected %s\n", s, ret, norm ? norm : "", nfc);
  assert(ret == U8ID_EOK_NORM && norm && strEQ(norm, nfc));
  free(norm);
  assert(u8ident_free_ctx(c) == 0);
}
#endif

// The result does not depend on the order of the scripts, on rejected
// identifiers, nor on the normalization of the identifier.
void test_order(void) {
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
#if U8ID_TR31 == 3
  // TR39 normalizes to NFC with its own lists, without u8idnorm.c
  assert(check_fresh("Caf\u00e9") == U8ID_EOK);
  check_tr39_nfc("Cafe\u0301", "Caf\u00e9");
  check_tr39_nfc("e\u0301" "e\u0301" "e\u0301" "e\u0301" "e\u0301",
                 "\u00e9\u00e9\u00e9\u00e9\u00e9");
  // é U+323 is not composed: decomposed to ẹ U+301
  check_tr39_nfc("\u00e9\u0323", "\u1eb9\u0301");
  // the marks in any order: U+323 (ccc 220) is before U+302 (ccc 230)
  check_tr39_nfc("a\u0323\u0302", "\u1ead");
  check_tr39_nfc("a\u0302\u0323", "\u1ead");
  check_tr39_nfc("\u00e2\u0323", "\u1ead");
  check_tr39_nfc("\u03b9\u0308\u0301", "\u0390"); // Greek ΐ
  check_tr39_nfc("\u0627\u0654", "\u0623");       // Arabic أ
  check_tr39_nfc("\u0995\u09c7\u09be", "\u0995\u09cb"); // Bengali কো
  // Devanagari: not composed to U+958, a Composition Exclusion
  assert(check_fresh("\u0915\u093c") == U8ID_EOK);
  // a mark which is not composed with its base is valid as it is
  {
    const u8id_ctx_t c = u8ident_new_ctx();
    char *norm = NULL;
    assert(u8ident_check((const uint8_t *)"q\u0301", &norm) == U8ID_EOK);
    assert(norm && strEQc(norm, "q\u0301"));
    free(norm);
    assert(u8ident_free_ctx(c) == 0);
  }
#  if !defined U8ID_PROFILE || U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4
  // é U+307 U+301 has an acute on a base with one
  assert(check_fresh("e\u0301\u0307\u0301") == U8ID_ERR_COMBINE);
  assert(check_fresh("\u00e9\u0307\u0301") == U8ID_ERR_COMBINE);
#  endif
  // The characters must be TR39 before and after the normalization:
  // U+212B ANGSTROM SIGN is not, nor U+3099, nor U+1E8F for y U+307.
  assert(check_fresh("\u212b") == U8ID_ERR_XID);
  assert(check_fresh("\u304b\u3099") == U8ID_ERR_XID);
  assert(check_fresh("y\u0307") == U8ID_ERR_XID);
  assert(check_fresh("\u0301" "e") == U8ID_ERR_XID); // no base
  // The marks, which are never composed,
  assert(check_fresh("\u0e01\u0e48") == U8ID_EOK); // Thai with MAI EK
  assert(check_fresh("\u0915\u093f\u0902") == U8ID_EOK); // Devanagari
  // are sorted too: U+E38 (ccc 103), U+E48 (ccc 107)
  assert(check_fresh("\u0e01\u0e38\u0e48") == U8ID_EOK);
  check_tr39_nfc("\u0e01\u0e48\u0e38", "\u0e01\u0e38\u0e48");
  assert(check_fresh("a\u064e") == U8ID_ERR_COMBINE); // not on a Latin base
  assert(check_fresh("\ud55c") == U8ID_EOK);          // Hangul syllable
  assert(check_fresh("_\u0436\u04349") == U8ID_EOK);  // _ is not Latin
  // U+331 has no Hangul in its Script_Extensions
  assert(check_fresh("a\u0331") == U8ID_EOK);
  assert(check_fresh("\ud55c\u0331") == U8ID_ERR_COMBINE);
  // Only well-formed UTF-8: no missing or lone continuation byte,
  assert(check_fresh("a\xc3(") == U8ID_ERR_ENCODING);
  assert(check_fresh("B\xcc" "A") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\x80") == U8ID_ERR_ENCODING);
  // no overlong form, surrogate, nor above U+10FFFF
  assert(check_fresh("\xc1\x81") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xe0\x81\x81") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xed\xa0\x80") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xf4\x90\x80\x80") == U8ID_ERR_ENCODING);
#  ifdef U8ID_AMALGAM
  // A Greek letter confusable with Latin, and then Latin
  assert(check_fresh("a\u03bf") == U8ID_ERR_CONFUS);
  assert(check_fresh("\u03bfa") == U8ID_ERR_CONFUS);
  assert(u8ident_check((const uint8_t *)"\u03bf", NULL) == U8ID_EOK);
  assert(u8ident_check((const uint8_t *)"a", NULL) == U8ID_ERR_CONFUS);
#  endif
#elif !defined DISABLE_CHECK_XID
  const int profile = u8ident_profile();
  const int tr31 = u8ident_tr31();
  // only with the default XID, NFC and Moderately Restrictive
  if ((tr31 != 0 && tr31 != U8ID_TR31_XID) || u8ident_norm() != U8ID_NFC ||
      (profile != 4 && profile != TR39_4)) {
    u8ident_free();
    return;
  }
  // Only well-formed UTF-8: no missing or lone continuation byte,
  assert(check_fresh("a\xc3(") == U8ID_ERR_ENCODING);
  assert(check_fresh("B\xcc" "A") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\x80") == U8ID_ERR_ENCODING);
  // no overlong form, surrogate, nor above U+10FFFF
  assert(check_fresh("\xc1\x81") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xe0\x81\x81") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xed\xa0\x80") == U8ID_ERR_ENCODING);
  assert(check_fresh("a\xf4\x90\x80\x80") == U8ID_ERR_ENCODING);
  // U+331 has no Hangul in its Script_Extensions
  assert(check_fresh("a\u0331") == U8ID_EOK);
  assert(check_fresh("\ud55c\u0331") == U8ID_ERR_COMBINE);
  {
    // Marks which are never composed are sorted too: U+E38 (ccc 103)
    // before U+E48 (ccc 107)
    const u8id_ctx_t c = u8ident_new_ctx();
    char *norm = NULL;
    int r = u8ident_check((const uint8_t *)"\u0e01\u0e48\u0e38", &norm);
    CHECK_RET(r, U8ID_EOK_NORM, 0);
    assert(norm && strEQc(norm, "\u0e01\u0e38\u0e48"));
    free(norm);
    assert(u8ident_free_ctx(c) == 0);
    assert(check_fresh("\u0e01\u0e38\u0e48") == U8ID_EOK);
  }
  // Only the scripts of valid identifiers are remembered. The scripts of a
  // rejected one are still reported, until the next check.
  int ret = u8ident_check((const uint8_t *)"\u0436" "abc", NULL);
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  char *s = (char *)u8ident_existing_scripts(0);
  assert(strEQc(s, "Cyrillic"));
  free(s);
  ret = u8ident_check((const uint8_t *)"abc", NULL);
  CHECK_RET(ret, U8ID_EOK, 0);
  s = (char *)u8ident_existing_scripts(0);
  assert(strEQc(s, "Latin"));
  free(s);
  ret = u8ident_check((const uint8_t *)"\u0436\u0434", NULL);
  CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  ret = u8ident_check((const uint8_t *)"abc", NULL);
  CHECK_RET(ret, U8ID_EOK, 0);

  // Latin and one other script, in any order
  assert(check_fresh("a\u0e01") == U8ID_EOK);
  assert(check_fresh("\u0e01a") == U8ID_EOK);
  assert(check_fresh("a\u0e01\u0915") == U8ID_ERR_SCRIPTS);
  assert(check_fresh("\u0915\u0e01a") == U8ID_ERR_SCRIPTS);
  // Latin, Arabic and Han
  assert(check_fresh("a\u0622\u4e2d") == U8ID_ERR_SCRIPTS);
  assert(check_fresh("\u0622\u4e2d" "a") == U8ID_ERR_SCRIPTS);
  // Latin + Han + Hangul, Latin + Han + Bopomofo
  assert(check_fresh("a\u65e5\ud55c") == U8ID_EOK);
  assert(check_fresh("\ud55c\u65e5" "a") == U8ID_EOK);
  assert(check_fresh("a\u65e5\u3105") == U8ID_EOK);
  assert(check_fresh("\u3105\u65e5" "a") == U8ID_EOK);
  // but not Hiragana + Hangul, nor Bopomofo + Hangul
  assert(check_fresh("\u3042\ud55c") == U8ID_ERR_SCRIPTS);
  assert(check_fresh("\ud55c\u3042") == U8ID_ERR_SCRIPTS);
  assert(check_fresh("\u3105\ud55c") == U8ID_ERR_SCRIPTS);
  // U+30FC only continues a kana run, also as first character
  assert(check_fresh("\u30ab\u30fc") == U8ID_EOK);
  assert(check_fresh("\u30fc\u0436") == U8ID_ERR_SCRIPTS);
  assert(check_fresh("\u0436\u30fc") == U8ID_ERR_SCRIPTS);

  // Not more than 4 nonspacing marks in a row, not in the identifier
  assert(check_fresh("q\u0301q\u0301q\u0301q\u0301q\u0301") == U8ID_EOK);
  assert(check_fresh("e\u0301" "e\u0301" "e\u0301" "e\u0301" "e\u0301") ==
         U8ID_EOK_NORM);
  // A mark with a script needs a base of its script
  assert(check_fresh("\u0e01\u0e48") == U8ID_EOK);
  assert(check_fresh("a\u0e48") == U8ID_ERR_COMBINE);
  assert(check_fresh("\u0e48") < 0);
  // Canonically equivalent identifiers are checked alike: in NFC
  // é U+307 U+301 has an acute on a base with one.
  assert(check_fresh("e\u0301\u0307\u0301") == U8ID_ERR_COMBINE);
  assert(check_fresh("\u00e9\u0307\u0301") == U8ID_ERR_COMBINE);
  assert(check_fresh("a\u0e48\u030a") == U8ID_ERR_COMBINE);
  assert(check_fresh("a\u030a\u0e48") == U8ID_ERR_COMBINE);
  assert(check_fresh("\u00e5\u0e48") == U8ID_ERR_COMBINE);
  {
    // also if longer than the maxlength of the normalization
    char nfd[300 * 3 + 1], nfc[300 * 2 + 1];
    char *norm = NULL;
    for (int i = 0; i < 300; i++) {
      memcpy(&nfd[3 * i], "e\u0301", 3);
      memcpy(&nfc[2 * i], "\u00e9", 2);
    }
    nfd[sizeof(nfd) - 1] = nfc[sizeof(nfc) - 1] = '\0';
    ret = u8ident_check_buf(nfd, sizeof(nfd) - 1, &norm);
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
    assert(norm && strEQ(norm, nfc));
    free(norm);
    assert(u8ident_maxlength() == 1024);
  }

#  ifndef ENABLE_CHECK_XID // else the TR31 set is hardcoded
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_ALLOWED);
  // A mark alone is Allowed, but has no base
  assert(check_fresh("\u0e48") == U8ID_ERR_COMBINE);
  // not Allowed because of its script: Runic is Excluded
  assert(check_fresh("\u16a0") == U8ID_ERR_SCRIPT);
  // U+212B ANGSTROM SIGN is not Allowed, only its NFC Å
  assert(check_fresh("\u212b") == U8ID_ERR_XID);
  assert(check_fresh("\u00c5") == U8ID_EOK);
  // y U+307 is Allowed, but not its NFC U+1E8F
  assert(check_fresh("y\u0307") == U8ID_ERR_XID);
  assert(check_fresh("\u1e8f") == U8ID_ERR_XID);
#  endif
#endif
  u8ident_free();
}

// Test invalid encodings (Combining marks)
void test_combine() {
  int ret;
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  int tr31 = u8ident_tr31();
  // these have safe XIDs, disallowing combiners
  if (tr31 == U8ID_TR31_ALLOWED || tr31 == U8ID_TR31_TR39 ||
      tr31 == U8ID_TR31_C23)
    return;
  if (is_profile_6()) // this bypasses combiner checks
    return;

  // Disallow Latin plus Japanese Mn
  ret = u8ident_check((const uint8_t *)"a\u3099", NULL);
  CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

  // Disallow Latin plus Vedic Mn (in SCX)
  ret = u8ident_check((const uint8_t *)"a\u1cd0", NULL);
  CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

  // Disallow Latin plus Deva Mn (now also in SCX)
  ret = u8ident_check((const uint8_t *)"a\u1cd1", NULL);
  CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

#ifndef DISABLE_CHECK_XID
  int prof = u8ident_profile();
  if (prof != 5) {
    // Disallow equal combiners (Inherited, Recommended, Mn)
    ret = u8ident_check((const uint8_t *)"a\u0300\u0300", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

    // Disallow more then 4 combiners (Inherited, Recommended, Mn).
    // In the normalized form: with NFC à and 5 more.
    ret = u8ident_check(
        (const uint8_t *)"a\u0300\u0301\u0302\u0303\u0304\u0305", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

    // Special cases DOT ABOVE:
    // Disallow i with DOT ABOVE
    ret = u8ident_check((const uint8_t *)"i\u0307", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

    // Disallow DOTLESS I with DOT ABOVE
    ret = u8ident_check((const uint8_t *)"ı\u0307", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

    // Regular nsm_letters[] cases:
    // Disallow Ä with DIAERESIS
    ret = u8ident_check((const uint8_t *)"Ä\u0308", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

    // Disallow Å with RING ABOVE
    ret = u8ident_check((const uint8_t *)"Å\u030a", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);

#  if !defined U8ID_PROFILE || U8ID_PROFILE == 8
    // U8ID_TR31_TR39 disallows combiners at all
    u8ident_init(U8ID_PROFILE_TR39_4, U8ID_NORM_DEFAULT, 0);
    // \UXXXXXXXXX letter support
    u8ident_add_script(
        SC_Yezidi); // EXCLUDED_SCRIPT only addable with profile 6
    ret = u8ident_check((const uint8_t *)"\U00010EB0\u0307", NULL);
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0); // FIXME
#  endif
  }
#endif

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  // But ignore spacing marks Mc (Devanagari)
  ret = u8ident_check((const uint8_t *)"\u0904\u0903\u0903", NULL);
  // CHECK_RET(ret, U8ID_EOK or EOK_NORM, 0);
  assert(ret >= 0);
  ret = u8ident_check((const uint8_t *)"\u0904\u0903\u093b\u093e\u093b\u093e",
                      NULL);
  // CHECK_RET(ret, U8ID_EOK or EOK_NORM, 0);
  assert(ret >= 0);

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  // Disallow Latin plus Cyrillic Mn. not in SCX: not the script of its base
  ret = u8ident_check((const uint8_t *)"a\u2dfa", NULL);
  if (u8ident_profile() == 5)
    CHECK_RET(ret, U8ID_EOK, 0);
  else
    CHECK_RET(ret, U8ID_ERR_COMBINE, 0);
  u8ident_free();

  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0);
  // Arabic-only combiners
  // "\xd8\xa3\xd8\xad\xd8\xb1\xd8\xa7\xd8\xb1\xd9\x8b\xd8\xa7" from
  // texts/arabic-1.txt
  ret = u8ident_check((const uint8_t *)"أحرارًا", NULL);
#if U8ID_NORM == NFD || U8ID_NORM == NFKD
  CHECK_RET(ret, U8ID_EOK_NORM, 0);
#else
  CHECK_RET(ret, U8ID_EOK, 0);
#endif
  u8ident_free();
}

void test_init(void) {
  // wrong inits
  assert(u8ident_init(0, 0, 0)); // missing profile
  assert(u8ident_init(0, 0, 6));
  assert(u8ident_init(2048, 0, 0));
  assert(u8ident_init(0, 0, U8ID_TR31_ALLOWED)); // missing PROFILE
  assert(!u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT,
                       U8ID_TR31_ALLOWED));
  assert(u8ident_init(U8ID_PROFILE_DEFAULT, 8, 0)); // wrong norm
  assert(u8ident_init(1, 0, 2048));
  u8ident_free();
}

void test_scx_singles(void) {
  // check scripts of all scx singles, if really only Common and Inherited. (Yes
  // with UCD 14.0)
  int c = u8ident_new_ctx();
  struct ctx_t *ctx = u8ident_ctx();
  // uint8_t oldscr = 0;
  for (size_t i = 0; i < ARRAY_SIZE(scx_list); i++) {
    if (scx_list[i].scx && strlen(scx_list[i].scx) == 1) {
#ifdef PRINT_SCX_SINGLES
      uint8_t scrx = (uint8_t)scx_list[i].scx[0];
#endif
      for (uint32_t j = scx_list[i].from; j <= scx_list[i].from; j++) {
        uint8_t scr = u8ident_get_script(j);
        if (!u8ident_has_script_ctx(scr, ctx)) {
          u8ident_add_script_ctx(scr, ctx);
          // oldscr = 0;
        }
        // if (scr != oldscr)
#ifdef PRINT_SCX_SINGLES
        printf("SCX single: U+%X %s => %s\n", (unsigned)j,
               u8ident_script_name(scr), u8ident_script_name(scrx));
#endif
        // oldscr = scr;
        if (scx_list[i].from == scx_list[i].to)
          break;
      }
    }
  }
  for (uint8_t scr = 0; scr <= LAST_SCRIPT; scr++) {
    if (u8ident_has_script_ctx(scr, ctx)) {
      printf("SC: %s\n", u8ident_script_name(scr));
      assert(scr == SC_Common || scr == SC_Inherited);
    }
  }
  u8ident_free_ctx(c);
}

void test_scx_crosscheck(void) {
  // Cross-check tr39_*_list NULL scx against scx_list[].
  // Every NULL scx in tr39 lists should NOT be in scx_list,
  // and every scx_list entry overlapping tr39 lists must match.
  const struct sc_tr39 *lists[] = {tr39_start_list, tr39_cont_list};
  size_t list_sizes[] = {
      ARRAY_SIZE(tr39_start_list),
      ARRAY_SIZE(tr39_cont_list),
  };

  // Check 1: NULL scx in tr39 lists => not in scx_list
  for (int li = 0; li < 2; li++) {
    for (size_t i = 0; i < list_sizes[li]; i++) {
      const struct sc_tr39 *e = &lists[li][i];
      if (e->scx != NULL)
        continue;
      for (uint32_t cp = e->from; cp <= e->to; cp++) {
        const struct scx *sc = u8ident_get_scx(cp);
        assert(!sc);
      }
    }
  }

  // Check 2: scx_list entries in tr39 lists must match
  for (size_t i = 0; i < ARRAY_SIZE(scx_list); i++) {
    const struct scx *sc = &scx_list[i];
    for (uint32_t cp = sc->from; cp <= sc->to; cp++) {
      const struct sc_tr39 *tr = NULL;
      for (size_t j = 0; j < ARRAY_SIZE(tr39_start_list); j++) {
        if (cp >= tr39_start_list[j].from && cp <= tr39_start_list[j].to) {
          tr = &tr39_start_list[j];
          break;
        }
      }
      if (!tr) {
        for (size_t j = 0; j < ARRAY_SIZE(tr39_cont_list); j++) {
          if (cp >= tr39_cont_list[j].from && cp <= tr39_cont_list[j].to) {
            tr = &tr39_cont_list[j];
            break;
          }
        }
      }
      if (!tr)
        continue; // filtered out of tr39 lists, OK
      assert(tr->scx != NULL);
      assert(strEQ(tr->scx, sc->scx));
    }
  }
}

#ifndef U8ID_PROFILE_TR39
void test_gc(void) {
  // check consecutive and alternating GC ranges
  assert(gc_list[0].from == 0);
  for (size_t i = 1; i < ARRAY_SIZE(gc_list); i++) {
    assert(gc_list[i - 1].to != gc_list[i].from);
    assert(gc_list[i - 1].gc != gc_list[i].gc);
  }
}
#endif

void test_medial(void) {
#ifndef U8ID_PROFILE_TR39
  // check consecutive medial ranges
  for (size_t i = 1; i < ARRAY_SIZE(medial_list); i++) {
    assert(medial_list[i - 1].to != medial_list[i].from);
  }
#endif

#ifndef DISABLE_CHECK_XID
  if (u8ident_tr31() == U8ID_TR31_ALLOWED)
    return; // FB8A FB91 are all disallowed
  const enum u8id_norm norm = u8ident_norm();
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_ID);
  // medial at end
  int ret = u8ident_check((const uint8_t *)"\u06A2\uFB8A\uFB91", NULL);
  if (!is_profile_6())
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else if (norm == U8ID_NFKC || norm == U8ID_NFKD)
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
  else
    CHECK_RET(ret, U8ID_EOK, 0);
  if (u8ident_tr31() == U8ID_TR31_TR39 || u8ident_tr31() == U8ID_TR31_C23)
    return; // FB8A is disallowed
  // medial at medial
  ret = u8ident_check((const uint8_t *)"\u06A2\uFB8A\uFB91\uFB51", NULL);
  if (norm == U8ID_NFKC || norm == U8ID_NFKD)
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
  else
    CHECK_RET(ret, U8ID_EOK, 0);
  // medial at start
  ret = u8ident_check((const uint8_t *)"\uFB91\uFB51", NULL);
  // which tr31 is not broken and detects medial at start? Only TR39 so far.
  // unicode bug filed for UCD versions 1-14. v15 might have it fixed.
  if (u8ident_tr31() == U8ID_TR31_TR39)
    CHECK_RET(ret, U8ID_ERR_XID, 0);
  else if (norm == U8ID_NFKC || norm == U8ID_NFKD)
    CHECK_RET(ret, U8ID_EOK_NORM, 0);
  else
    CHECK_RET(ret, U8ID_EOK, 0);
  u8ident_free();
#endif
}

// The ranges are sorted. Adjacent ranges differ in the script, the
// General_Category or the Script_Extensions: else they are one range.
static void check_tr39_ranges(const struct sc_tr39 *list, const size_t len) {
  for (size_t i = 1; i < len; i++) {
    const struct sc_tr39 *p = &list[i - 1], *r = &list[i];
    if (p->to >= r->from)
      printf("[%lu].to U+%X >= [%lu].from U+%X\n", i - 1, p->to, i, r->from);
    assert(p->from <= p->to && p->to < r->from);
    if (p->to + 1 == r->from)
      assert(p->sc != r->sc || p->gc != r->gc || !p->scx != !r->scx ||
             (p->scx && strcmp(p->scx, r->scx)));
  }
}

void test_tr39(void) {
  // check consecutive and alternating scripts and tr39 ranges
  check_tr39_ranges(tr39_start_list, ARRAY_SIZE(tr39_start_list));
  check_tr39_ranges(tr39_cont_list, ARRAY_SIZE(tr39_cont_list));
  // only marks have a Canonical_Combining_Class
  for (size_t i = 0; i < ARRAY_SIZE(tr39_ccc_list); i++) {
    const struct range_ccc *r = &tr39_ccc_list[i];
    assert(r->ccc && r->from <= r->to);
    assert(!i || tr39_ccc_list[i - 1].to < r->from);
    for (uint32_t cp = r->from; cp <= r->to; cp++) {
      // some are only in a canonical decomposition, as U+345
      const struct sc_tr39 *t = u8ident_get_tr39(cp);
      assert(!t || t->gc == GC_Mn || t->gc == GC_Mc || t->gc == GC_Me);
    }
  }
#if U8ID_TR31 == 3
  // the canonical compositions are sorted by b, a. And by c in tr39_nfd_list
  for (size_t i = 1; i < ARRAY_SIZE(tr39_nfc_list); i++) {
    const struct nfc_tr39 *p = &tr39_nfc_list[i - 1], *q = &tr39_nfc_list[i];
    assert(p->b < q->b || (p->b == q->b && p->a < q->a));
    assert(tr39_nfd_list[i] < ARRAY_SIZE(tr39_nfc_list));
    assert(tr39_nfc_list[tr39_nfd_list[i - 1]].c <
           tr39_nfc_list[tr39_nfd_list[i]].c);
  }
#endif
}

/* Verify that every codepoint in the TR39 lists is NFC-stable.
   This is the key invariant that allows stripping the NFC normalization
   engine from the TR39 build (commit 002b4a4).  The TR39 build only
   composes these characters, with tr39_nfc_list: a TR39 codepoint which
   is replaced by NFC would stay as it is, and mixed-script / confusable
   checks that depend on normalized forms would silently break.

   This test must run in the full (non-TR39) build where the real NFC
   engine is linked. */
#if U8ID_TR31 != 3 /* != TR39 */
static void check_tr39_list_nfc(const char *name,
                                const struct sc_tr39 *list, size_t len) {
  char tmp[8];
  unsigned failures = 0;
  /* The test only works when the real NFC engine is compiled in. When
     U8ID_NORM is a different normalization (e.g., NFKD), u8ident_init fails
     and the normalize call uses the wrong engine. */
  if (u8ident_init(U8ID_PROFILE_4, U8ID_NFC, 0) != 0) {
    u8ident_free();
    return;
  }
  for (size_t i = 0; i < len; i++) {
    for (uint32_t cp = list[i].from; cp <= list[i].to; cp++) {
      size_t n;
      if (!enc_utf8(tmp, &n, cp))
        continue;
      char *norm = u8ident_normalize(tmp, (int)n);
      if (!norm) {
        printf("FAIL %s U+%04X: normalize returned NULL\n", name, cp);
        failures++;
        continue;
      }
      if (n != strlen(norm) || memcmp(tmp, norm, n) != 0) {
        printf("FAIL %s U+%04X: not NFC-stable (got %s)\n", name, cp,
               xstr(norm));
        failures++;
      }
      free(norm);
    }
  }
  u8ident_free();
  if (failures)
    printf("FAIL %s: %u codepoints are not NFC-stable\n", name, failures);
  assert(failures == 0);
}

void test_tr39_nfc_stable(void) {
  check_tr39_list_nfc("tr39_start_list", tr39_start_list,
                       ARRAY_SIZE(tr39_start_list));
  check_tr39_list_nfc("tr39_cont_list", tr39_cont_list,
                       ARRAY_SIZE(tr39_cont_list));
  check_tr39_list_nfc("tr39_excl_start_list", tr39_excl_start_list,
                       ARRAY_SIZE(tr39_excl_start_list));
  check_tr39_list_nfc("tr39_excl_cont_list", tr39_excl_cont_list,
                       ARRAY_SIZE(tr39_excl_cont_list));
}
#endif /* U8ID_TR31 != 3 */

void test_greek(void) {
  // check consecutive greek_confus_list
  for (size_t i = 1; i < ARRAY_SIZE(greek_confus_list); i++) {
    assert(greek_confus_list[i - 1] < greek_confus_list[i]);
  }
  // check mixed script c26_4 logic
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_ID);
  int ret = u8ident_check((const uint8_t *)"a", NULL);
  // allow some greek with latin
  if (u8ident_profile() == TR39_4) {
    ret = u8ident_check((const uint8_t *)"θ", NULL); // U+38B not confus
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"Α", NULL); // U+391 confusable
    // Greek/Latin confusables are re-checked on every codepoint, even for
    // an already-established script (see u8ident.c: "not is new, but
    // still a possible greek confusable").
#if defined(HAVE_CONFUS) || defined(U8ID_AMALGAM)
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    // A Greek letter which looks like a Latin one is only confusable, if
    // its identifier has a Latin letter, or no Greek letter without a
    // Latin look-alike.
    ret = u8ident_check((const uint8_t *)"ο", NULL); // a lone omicron
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"λο", NULL); // as U+A7DB and o
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"λογος", NULL); // ς is distinct
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"οΔ", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"οΔx", NULL); // with a Latin letter
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"xοΔ", NULL);
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"όο", NULL); // ό looks like ó
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    // and a Latin letter which looks like a Greek one, with Greek
    ret = u8ident_check((const uint8_t *)"Δo", NULL); // Latin o
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"oΔ", NULL);
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
    ret = u8ident_check((const uint8_t *)"Δο", NULL); // omicron
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"Δt", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    // CONFUS_BUG: α does not look like a
    ret = u8ident_check((const uint8_t *)"α", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"aΔ", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    u8ident_free();

    // Greek first: only a counted confusable forbids a later Latin
    u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_ID);
    ret = u8ident_check((const uint8_t *)"λογος", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"a", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    u8ident_free();
    u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_ID);
    ret = u8ident_check((const uint8_t *)"ο", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"a", NULL);
    CHECK_RET(ret, U8ID_ERR_CONFUS, 0);
#else
    CHECK_RET(ret, U8ID_EOK, 0);
#endif
  } else if (u8ident_profile() < 5) {
    ret = u8ident_check((const uint8_t *)"θ", NULL);
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
    ret = u8ident_check((const uint8_t *)"Α", NULL);
    CHECK_RET(ret, U8ID_ERR_SCRIPTS, 0);
  } else {
    ret = u8ident_check((const uint8_t *)"θ", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
    ret = u8ident_check((const uint8_t *)"Α", NULL);
    CHECK_RET(ret, U8ID_EOK, 0);
  }
  u8ident_free();
}

#if U8ID_TR31 != 3 /* != TR39: u8ident_normalize_static only in the full lib */
// Fixes #19: u8ident_check/u8ident_check_buf must not require the caller
// to free anything when outnorm is NULL. u8ident_normalize_static() gives
// the same result as u8ident_normalize() without ever allocating, and
// check_buf's outnorm==NULL path must agree with its outnorm!=NULL path.
void test_normalize_static(void) {
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NORM_DEFAULT, 0));

  const char *src = "Cafe\xcc\x81";
  char *heap = u8ident_normalize(src, (int)strlen(src));
  const char *stat = u8ident_normalize_static(src, (int)strlen(src));
  assert(heap);
  assert(stat);
  assert(strEQ(heap, stat));
  free(heap);

  // u8ident_tr31() == TR39/C23 demand pre-normalized input and fail on
  // XID before ever reaching the normalize step; skip those for the
  // check()-agreement part, same as test_norm_nfc().
  if (u8ident_tr31() != U8ID_TR31_TR39 && u8ident_tr31() != U8ID_TR31_C23) {
    char *norm = NULL;
    int ret_with_outnorm = u8ident_check((const uint8_t *)src, &norm);
    free(norm);
    int ret_without_outnorm = u8ident_check((const uint8_t *)src, NULL);
    assert(ret_with_outnorm == ret_without_outnorm);
  }

  // Oversized input (exceeds the static buffer / u8ident_maxlength) must
  // gracefully report "doesn't fit" from the static-buffer variant.
  // check()'s outnorm==NULL and outnorm!=NULL paths must still agree
  // with each other for such oversized input (both fall back to the
  // same underlying u8ident_normalize(), which itself may fail for
  // input this large -- see #22 -- but the two call styles must not
  // *disagree*, which is the actual guarantee #19 is about).
  char big[1200];
  memset(big, 'a', sizeof(big) - 1);
  big[sizeof(big) - 1] = 0;
  assert(!u8ident_normalize_static(big, (int)strlen(big)));
  if (u8ident_tr31() != U8ID_TR31_TR39 && u8ident_tr31() != U8ID_TR31_C23) {
    char *norm_big = NULL;
    int ret_big_outnorm = u8ident_check((const uint8_t *)big, &norm_big);
    free(norm_big);
    int ret_big_noout = u8ident_check((const uint8_t *)big, NULL);
    assert(ret_big_outnorm == ret_big_noout);
  }

  u8ident_free();
}


// #31: U8ID_FOLDCASE was declared/stored but never implemented.
void test_foldcase(void) {
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NORM_DEFAULT, U8ID_FOLDCASE));

  // Mixed case folds and is reported as needing normalization; the
  // returned normalized form is the folded (lowercase) string.
  char *norm = NULL;
  int ret = u8ident_check((const uint8_t *)"FooBar", &norm);
  assert(ret == U8ID_EOK_NORM);
  assert(norm && strEQ(norm, "foobar"));
  free(norm);

  // Already-folded input needs no further folding: ret must not carry
  // U8ID_ERR_*, and if outnorm gets allocated at all (some builds,
  // e.g. -DU8ID_PROFILE=6 -DU8ID_TR31=NONE, unconditionally allocate
  // it even when content is unchanged -- see u8ident_check_buf_impl's
  // profile-6 shortcut in u8ident.c), its content must still be the
  // unchanged folded string.
  norm = NULL;
  ret = u8ident_check((const uint8_t *)"foobar", &norm);
  assert(ret == U8ID_EOK || ret == U8ID_EOK_NORM);
  if (norm)
    assert(strEQ(norm, "foobar"));
  free(norm);

  // KELVIN SIGN U+212A simple-case-folds to 'k': "K" + KELVIN SIGN +
  // "elvin" folds to plain ASCII "kkelvin".
  norm = NULL;
  ret = u8ident_check((const uint8_t *)"K\xe2\x84\xaa" "elvin", &norm);
  assert(ret == U8ID_EOK_NORM);
  assert(norm && strEQ(norm, "kkelvin"));
  free(norm);

  // outnorm==NULL path must not crash/leak and must agree on validity.
  ret = u8ident_check((const uint8_t *)"FooBar", NULL);
  assert(ret == U8ID_EOK_NORM);

  // Without U8ID_FOLDCASE, case is preserved (no folding happens);
  // same outnorm-allocation caveat as above applies.
  u8ident_free();
  assert(!u8ident_init(U8ID_PROFILE_4, U8ID_NORM_DEFAULT, 0));
  norm = NULL;
  ret = u8ident_check((const uint8_t *)"FooBar", &norm);
  assert(ret == U8ID_EOK || ret == U8ID_EOK_NORM);
  if (norm)
    assert(strEQ(norm, "FooBar"));
  free(norm);

  u8ident_free();
}
#endif

void test_add_scripts(void) {
  int c = u8ident_new_ctx();
  struct ctx_t *ctx = u8ident_ctx();
  for (uint8_t i = 2; i < FIRST_LIMITED_USE_SCRIPT; i++) {
    assert(u8ident_add_script(i) == U8ID_EOK);
    assert(u8ident_has_script(i));
    assert(u8ident_has_script_ctx(i, ctx));
  }
  u8ident_free_ctx(c);

  c = u8ident_new_ctx();
  assert(u8ident_add_script_name("Greek") == 0);
  assert(u8ident_has_script(SC_Greek));
  assert(u8ident_add_script_name("braille") == 0); // Excluded
  assert(u8ident_has_script(SC_Braille));
  assert(u8ident_add_script_name("old italic") == 0); // Old_Italic
  assert(u8ident_add_script_name("OLD-ITALIC") == 0); // only once
  const char *scripts = u8ident_existing_scripts(c);
  assert(scripts && !strcmp(scripts, "Greek, Braille, Old_Italic"));
  free((char *)scripts);
  // a set: the uint8_t count must not wrap and overwrite the scripts
  for (int i = 0; i < 300; i++)
    assert(u8ident_add_script_ctx(SC_Greek, u8ident_ctx()) == 0);
  scripts = u8ident_existing_scripts(c);
  assert(scripts && !strcmp(scripts, "Greek, Braille, Old_Italic"));
  free((char *)scripts);
  assert(u8ident_add_script_name("Hira") == 0); // short name
  assert(u8ident_has_script(SC_Hiragana));
  assert(u8ident_add_script_name("Common") == -1);
  assert(u8ident_add_script_name("Adlam") == -1); // Limited_Use
  assert(u8ident_add_script_name("Klingon") == -1);
  assert(u8ident_add_script_name("Gree") == -1);
  assert(u8ident_add_script_name("Greeks") == -1);
  assert(u8ident_add_script_name("") == -1);
  u8ident_free_ctx(c);

  // every long name, and the short names and aliases
  for (int i = 0; i <= LAST_SCRIPT; i++)
    assert(u8ident_script_by_name(u8ident_script_name(i)) == i);
  assert(u8ident_script_by_name("Grek") == SC_Greek);
  assert(u8ident_script_by_name("latn") == SC_Latin);
  assert(u8ident_script_by_name("Qaac") == SC_Coptic);
  assert(u8ident_script_by_name("Copt") == SC_Coptic);
  assert(u8ident_script_by_name("Zinh") == SC_Inherited);
  assert(u8ident_script_by_name("Qaai") == SC_Inherited);
  assert(u8ident_script_by_name("Zyyy") == SC_Common);
  assert(u8ident_script_by_name("Zzzz") == SC_Unknown);
  assert(u8ident_script_by_name(" Old\tNorth-Arabian ") == SC_Old_North_Arabian);
  assert(!strcmp(u8ident_script_name(u8ident_script_by_name("Nkoo")), "Nko"));
  assert(u8ident_script_by_name("Hrkt") == -1); // Katakana_Or_Hiragana
  assert(u8ident_script_name(u8ident_script_by_name("Hrkt")) == NULL);
  assert(u8ident_script_by_name("Gree") == -1);
  assert(u8ident_script_by_name("G") == -1);
  assert(u8ident_script_by_name("Gr\xc3\xa9k") == -1); // non-ASCII
  assert(u8ident_script_by_name("NyiakengPuachueHmongXX") == -1); // too long
  assert(u8ident_script_by_name("") == -1);
  assert(u8ident_script_by_name(NULL) == -1);
  assert(u8ident_add_script_name(NULL) == -1);
}

#if defined(HAVE_CONFUS) && !defined(U8ID_PROFILE_TR39) && U8ID_TR31 != 3
static int compar32(const void *a, const void *b) {
  const uint32_t ai = *(const uint32_t *)a;
  const uint32_t bi = *(const uint32_t *)b;
  return ai < bi ? -1 : ai == bi ? 0 : 1;
}

void test_confus(void) {
  int ret;
#  if defined(HAVE_CROARING) && !defined(U8ID_PROFILE_TR39)
  u8ident_roar_init();
#  endif
  // test for equality of both variants
  for (size_t i = 0; i < ARRAY_SIZE(confusables); i++) {
    const uint32_t cp = confusables[i];
    assert(u8ident_is_confusable(cp));
    uint32_t *x = (uint32_t *)bsearch(&cp, confusables, ARRAY_SIZE(confusables),
                                      4, compar32);
    assert(x);
    assert(*x == cp);
  }
  //
  u8ident_init(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_WARN_CONFUSABLE);
  if (u8ident_tr31() != U8ID_TR31_TR39 && u8ident_tr31() != U8ID_TR31_C23) {
    ret = u8ident_check((const uint8_t *)"Cafe\xcc\x81", NULL);
    assert(!(ret & U8ID_EOK_WARN_CONFUS));
  }

  u8ident_add_script(SC_Coptic);
  ret = u8ident_check((const uint8_t *)"\u01a6", NULL); // Ʀ
#  if !defined ENABLE_CHECK_XID
  if (!(ret & U8ID_EOK_WARN_CONFUS))
    printf("ERROR \"ͮ\" U+1A6 not detected as confusable");
  assert(ret == U8ID_EOK_WARN_CONFUS);
#  endif

  for (size_t i = 0; i < ARRAY_SIZE(confusables); i++) {
    size_t len;
    char buf[8];
    const uint32_t cp = confusables[i];
    if (cp > 0x7C) { // skip the latin confusables: 0 1 I ` |
      ret = u8ident_check((const uint8_t *)enc_utf8(buf, &len, cp), NULL);
      // The normalized identifier is checked: with U8ID_EOK_NORM the
      // confusable is gone, as U+BA to o with NFKC.
      if (ret == U8ID_EOK) {
        printf("ERROR U+%X not detected as confusable, but %s\n", cp,
               u8ident_errstr(ret));
      }
      assert(ret != U8ID_EOK);
    }
  }
#  if defined(HAVE_CROARING) && !defined(U8ID_PROFILE_TR39)
  u8ident_roar_free();
#  endif
}

void test_htable(void) {
  struct htable *htab = new_htab(16);
  assert(!find_htab(htab, "0"));
  add_htab(htab, "0", "1");
  assert(find_htab(htab, "0"));
  assert(!find_htab(htab, "1"));

  for (int i = 1; i < 1000; i++) {
    char s[14];
    snprintf(s, 13, "%u", i);
    add_htab(htab, s, "x");
    assert(find_htab(htab, s));
  }

  free_htab(htab);
  free(htab);
}

void test_confusables(void) {
  // requires generic or NFC
#  if !defined U8ID_NORM || U8ID_NORM == NFC
  int ret = u8ident_check_confusables("check", sizeof("check") - 1);
  assert(ret == 0);
  // Cyrillic c U+441, һ U+4bb, е U+435
  ret = u8ident_check_confusables("сһесk", sizeof("сһесk") - 1);
  assert(ret == U8ID_ERR_CONFUS);
  // Latin c, Cyrillic һ U+4bb, е U+435
  ret = u8ident_check_confusables("cһесk", sizeof("cһесk") - 1);
  assert(ret == U8ID_ERR_CONFUS);
#  endif
}

#endif

int main(int argc, char **argv) {
  int i = 1;
  const int norm = (argc > i && strEQc(argv[i], "norm") && i++);
  const int profile = (argc > i && strEQc(argv[i], "profile") && i++);
#ifndef DISABLE_CHECK_XID
  const int xid = (argc > i && strEQc(argv[i], "xid") && i++);
#endif
  const int scx = (argc > i && strEQc(argv[i], "scx") && i++);
  const int combine = (argc > i && strEQc(argv[i], "combine") && i++);

  if (argc == 1) {
    test_scripts_no_init();
    test_init();
#ifndef U8ID_PROFILE_TR39
    test_gc();
#endif
    test_medial();
    test_tr39();
#if U8ID_TR31 != 3
    test_tr39_nfc_stable();
#endif
    test_greek();
#if U8ID_TR31 != 3
    test_normalize_static();
    test_foldcase();
#endif
    test_script();
  }
  if (combine) {
    test_combine();
    return 0;
  }

#if defined(HAVE_CONFUS) && !defined(U8ID_PROFILE_TR39) && U8ID_TR31 != 3
  if (argc > i && strEQc(argv[i], "htable")) {
    test_htable();
    u8ident_free();
    return 0;
  }
  if (argc > i && strEQc(argv[i], "confusables")) {
    test_confusables();
    u8ident_free();
    return 0;
  }
#endif

  if (norm || argc == 1) {
#if !defined U8ID_NORM || U8ID_NORM == NFKC
    test_norm_nfkc();
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFC
    test_norm_nfc();
#endif
#if !defined U8ID_NORM || U8ID_NORM == FCC
    test_norm_fcc();
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFKD
    test_norm_nfkd();
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFD
    test_norm_nfd();
#endif
#if !defined U8ID_NORM || U8ID_NORM == FCD
    test_norm_fcd();
#endif
    if (norm)
      return 0;
  }
#ifndef ENABLE_CHECK_XID
  if (profile || argc == 1) {
    test_mixed_scripts(0);
  }
#endif
#ifndef DISABLE_CHECK_XID
  if (profile || xid || argc == 1) {
    test_mixed_scripts(U8ID_TR31_DEFAULT);
    test_medial();
  }
#endif

  test_mixed_scripts_with_ctx();
  test_contexts();
  test_order();
  test_combine();

  if (scx || argc == 1) {
    test_scx_singles();
    test_scx_crosscheck();
    test_add_scripts();
  }

#if defined(HAVE_CONFUS) && !defined(U8ID_PROFILE_TR39) && U8ID_TR31 != 3
  test_confus();
  test_htable();
  test_confusables();
#endif

  u8ident_free();
  return 0;
}
