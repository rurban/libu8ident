/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021, 2022 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

  Classify and search for the script property
  https://www.unicode.org/reports/tr24/tr24-32.html Implement
  http://www.unicode.org/reports/tr31/ charsets
  http://www.unicode.org/reports/tr39/#Mixed_Script_Detection

  TODO: U+B7 MIDDLE DOT is allowed, but should only be in median. U+200D
  ZERO WIDTH JOINER* is allowed, but should only be in cont and TR31 2.3
  special-cases. U+200C ZERO WIDTH NON-JOINER* is allowed, but should only be in
  median and TR31 special-cases. They are currently in Inherited. HEBREW U+5F3
  is only allowed in median. KATAKANA U+30A0, U+30FB are only allowed in median.
*/

#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include "u8id_private.h"
#include <u8ident.h>

#ifdef HAVE_CONFUS
#  include "htable.h"
#endif
#include "u8id_gc.h"
#include "scripts.h"
#include "scnames.h"
#ifndef HAVE_CROARING
// optional. default: disabled
#  ifdef HAVE_CONFUS
#    include "confus.h"
#  endif
#else
#  include "u8idroar.h"
#endif
#include "mark.h"
// we are the owner of these lists
#undef EXTERN_SCRIPTS
#include "unic11.h"
#ifndef NO_UNITR39
#  if U8ID_TR31 != 3
#    define NO_TR39_NFC // normalized by u8idnorm.c
#  endif
#  include "unitr39.h"
#endif
#include "medial.h"

#define ARRAY_SIZE(x) sizeof(x) / sizeof(*x)

extern unsigned s_u8id_options;

// not yet thread-safe
// The contexts are a set: every context lives until it is deleted.
static struct ctx_t ctx0[U8ID_CTX_TRESH]; // the first 5 need no allocation
static struct ctx_t *ctxp = ctx0;         // all contexts. With more than 5
                                          // on the heap
static u8id_ctx_t n_ctx = U8ID_CTX_TRESH; // the size of ctxp
static u8id_ctx_t i_ctx = 0; // the current context. 0 is the default context

/* The context i, or NULL if there is none. The default context 0 always
   exists. */
static struct ctx_t *ctx_at(const u8id_ctx_t i) {
  return i < n_ctx && (i == 0 || ctxp[i].is_used) ? &ctxp[i] : NULL;
}

/* Forgets the scripts of the context. */
static void ctx_clear(struct ctx_t *c) {
  if (c->count > U8ID_SCR_TRESH)
    free(c->u8p);
#ifdef HAVE_CONFUS
  if (c->htab) {
    free_htab(c->htab);
    free_htab(c->htab1);
  }
  free(c->htab);
  free(c->htab1);
#endif
  memset(c, 0, sizeof(*c));
}

static void ctx_set_flags(struct ctx_t *c, const uint8_t scr) {
  if (scr == SC_Han)
    c->has_han = 1;
  else if (scr == SC_Bopomofo)
    c->is_chinese = 1;
  else if (scr == SC_Katakana || scr == SC_Hiragana)
    c->is_japanese = 1;
  else if (scr == SC_Hangul)
    c->is_korean = 1;
  else if (scr == SC_Hebrew || scr == SC_Arabic)
    c->is_rtl = 1;
}

/* Before the check of an identifier. Only the scripts of valid identifiers
   are remembered: if the last identifier was rejected, its scripts were
   only kept for `u8ident_existing_scripts`, and are forgotten now. */
U8ID_C_EXTERN void u8ident_begin_ctx(struct ctx_t *c) {
  if (unlikely(c->is_failed)) {
    const uint8_t *u8p;
    if (c->count > U8ID_SCR_TRESH && c->ok_count <= U8ID_SCR_TRESH) {
      uint8_t *p = c->u8p;
      memcpy(c->scr8, p, U8ID_SCR_TRESH);
      free(p);
    }
    c->count = c->ok_count;
    c->has_greek_confus = c->ok_greek_confus;
    c->is_failed = 0;
    c->has_han = c->is_chinese = c->is_japanese = c->is_korean = c->is_rtl = 0;
    u8p = (c->count > U8ID_SCR_TRESH) ? c->u8p : c->scr8;
    for (unsigned i = 0; i < c->count; i++)
      ctx_set_flags(c, u8p[i]);
  }
  c->ok_count = c->count;
  c->ok_greek_confus = c->has_greek_confus;
}

/* Generates a new identifier document/context/directory, which
   initializes a new list of seen scripts, and changes to it. */
U8ID_EXTERN u8id_ctx_t u8ident_new_ctx(void) {
  // thread-safety later
  u8id_ctx_t i = 1;
  while (i < n_ctx && ctxp[i].is_used) // the first deleted one
    i++;
  if (i == n_ctx) {
    const u8id_ctx_t n = n_ctx * 2;
    struct ctx_t *p = (struct ctx_t *)(
        ctxp == ctx0 ? malloc(n * sizeof(*p)) : realloc(ctxp, n * sizeof(*p)));
    if (!p) {
      fprintf(stderr, "u8ident: out of memory\n");
      abort();
    }
    if (ctxp == ctx0)
      memcpy(p, ctx0, sizeof(ctx0));
    memset(&p[n_ctx], 0, (n - n_ctx) * sizeof(*p));
    ctxp = p;
    n_ctx = n;
  }
  ctxp[i].is_used = 1;
  ctxp[i].prev = i_ctx;
  i_ctx = i;
  return i;
}

U8ID_C_EXTERN struct ctx_t *u8ident_ctx(void);

/* Create a deep copy of the current context.  Useful when you need to
   check the same identifier against different profiles without losing
   the accumulated script list.  Returns a new context ID; the caller
   must free it with u8ident_free_ctx when done.

   Example — check one identifier against C23 and C11:

       u8ident_init(TR39_4, NFC, C23);
       enum u8id_errors ret_c23 = u8ident_check(id, NULL);
       u8id_ctx_t saved = u8ident_copy_ctx();
       u8ident_init(TR39_4, NFC, C11);
       enum u8id_errors ret_c11 = u8ident_check(id, NULL);
       u8ident_free_ctx(saved);
*/
U8ID_EXTERN u8id_ctx_t u8ident_copy_ctx(void) {
  const u8id_ctx_t old_i = i_ctx;
  u8ident_begin_ctx(&ctxp[old_i]);
  const u8id_ctx_t new_i = u8ident_new_ctx(); // may move the contexts
  const struct ctx_t *old = &ctxp[old_i];
  struct ctx_t *newc = &ctxp[new_i];
  *newc = *old;
  newc->is_used = 1;
  newc->prev = old_i;
  if (old->count > U8ID_SCR_TRESH) {
    // u8ident_add_script_ctx extends it in steps of 8
    newc->u8p = (uint8_t *)malloc((old->count + 7U) & ~7U);
    memcpy(newc->u8p, old->u8p, old->count);
  }
#ifdef HAVE_CONFUS
  // the seen identifiers are not copied
  newc->htab = NULL;
  newc->htab1 = NULL;
#endif
  return new_i;
}

/* Changes to the context previously generated with `u8ident_new_ctx`,
   or with 0 to the default context. Returns -1 if there is no such context. */
U8ID_EXTERN int u8ident_set_ctx(u8id_ctx_t i) {
  if (!ctx_at(i))
    return -1;
  i_ctx = i;
  return 0;
}

/* The current context */
U8ID_C_EXTERN struct ctx_t *u8ident_ctx(void) { return &ctxp[i_ctx]; }

// search in linear vector of scripts per ctx
U8ID_C_EXTERN bool u8ident_has_script_ctx(const uint8_t scr,
                                          const struct ctx_t *c) {
  if (!c->count)
    return false;
  const uint8_t *u8p = (c->count > 8) ? c->u8p : c->scr8;
  for (int i = 0; i < c->count; i++) {
    if (scr == u8p[i])
      return true;
  }
  return false;
}

U8ID_LOCAL bool u8ident_has_script(const uint8_t scr) {
  return u8ident_has_script_ctx(scr, u8ident_ctx());
}

/* The scripts of the context are a set: adding a script again changes
   nothing. */
U8ID_C_EXTERN int u8ident_add_script_ctx(const uint8_t scr, struct ctx_t *c) {
  if (scr < 2 || scr >= FIRST_LIMITED_USE_SCRIPT)
    return -1;
  if (u8ident_has_script_ctx(scr, c))
    return 0;
  const unsigned i = c->count;
  if (likely(i < U8ID_SCR_TRESH)) {
    c->scr8[i] = scr;
  } else {
    if ((i & 7) == 0) { // full. 8 more
      uint8_t *p = (uint8_t *)(i == U8ID_SCR_TRESH ? malloc(16)
                                                   : realloc(c->u8p, i + 8));
      if (!p)
        return -1;
      if (i == U8ID_SCR_TRESH)
        memcpy(p, c->scr8, U8ID_SCR_TRESH);
      c->u8p = p;
    }
    c->u8p[i] = scr;
  }
  ctx_set_flags(c, scr);
  c->count++;
  return 0;
}

/* May the script SCR be added to the scripts of the context, with the
   TR39#5.2 restriction level PROFILE? Only for the profiles which restrict
   the mix of scripts: 1 - 4 and TR39_4.
   The result only depends on the set of scripts, not on their order. Greek
   with Latin in TR39_4 depends on the Greek letters too, which the caller
   checks. */
U8ID_LOCAL enum u8id_errors u8ident_check_mix(const struct ctx_t *c,
                                              const uint8_t scr,
                                              const enum u8id_profile profile) {
  const uint8_t *u8p = (c->count > U8ID_SCR_TRESH) ? c->u8p : c->scr8;
  bool latin = false, cyrillic = false, greek = false;
  unsigned cjk = 0;   // of Hiragana or Katakana, Bopomofo, Hangul
  unsigned other = 0; // not Latin, nor Han, nor one of the above
  if (!c->count) // a single script
    return U8ID_EOK;
  if (profile <= U8ID_PROFILE_2)
    return U8ID_ERR_SCRIPTS;
  for (unsigned i = 0; i <= c->count; i++) {
    switch (i < c->count ? u8p[i] : scr) {
    case SC_Latin:
      latin = true;
      break;
    case SC_Han:
      break;
    case SC_Hiragana:
    case SC_Katakana:
      cjk |= 1;
      break;
    case SC_Bopomofo:
      cjk |= 2;
      break;
    case SC_Hangul:
      cjk |= 4;
      break;
    case SC_Cyrillic:
      cyrillic = true;
      other++;
      break;
    case SC_Greek:
      greek = true;
      other++;
      break;
    default:
      other++;
    }
  }
  // Highly Restrictive: Latin + Han + Hiragana + Katakana,
  // Latin + Han + Bopomofo, or Latin + Han + Hangul
  if (!other)
    return (cjk & (cjk - 1)) ? U8ID_ERR_SCRIPTS : U8ID_EOK;
  if (profile == U8ID_PROFILE_3)
    return U8ID_ERR_SCRIPTS;
  // Moderately Restrictive: Latin and one other script, but not Cyrillic
  // nor Greek. TR39_4 allows Greek.
  if (other > 1 || !latin || c->count > 1 || cyrillic ||
      (greek && profile != U8ID_PROFILE_TR39_4))
    return U8ID_ERR_SCRIPTS;
  return U8ID_EOK;
}

/* check if the script scr is in the SCX list */
U8ID_LOCAL bool in_SCX(const uint8_t scr, const char *scx) {
  const unsigned char *x = (const unsigned char *)scx;
  while (*x) {
    if (*x == scr)
      return true;
    x++;
  }
  return false;
}

static bool nsm_has_base(const wchar_t *letters, const uint32_t base_cp) {
  if (sizeof(wchar_t) > 2 || base_cp <= UINT16_MAX)
    return wcschr(letters, (wchar_t)base_cp) != NULL;
  if (base_cp > 0x10FFFF)
    return false;

  // Windows wchar_t strings encode supplementary code points as UTF-16.
  const uint32_t supplementary = base_cp - 0x10000;
  const wchar_t high = (wchar_t)(0xD800 + (supplementary >> 10));
  const wchar_t low = (wchar_t)(0xDC00 + (supplementary & 0x3FF));
  const wchar_t *p = letters;
  while ((p = wcschr(p, high))) {
    if (p[1] == low)
      return true;
    p++;
  }
  return false;
}

/* TR39#5.5 "Forbid sequences of base character + nonspacing mark that look the
   same as or confusingly similar to the base character alone", like i + DOT
   ABOVE  */
/* Also forbid non-spacing marks with base chars already including the
   non-spacing mark, like Ä with DIAERESIS.
 */
U8ID_LOCAL bool nsm_check(const uint32_t base_cp, const uint32_t cp) {
  if (cp == 0x307 && (base_cp == 'i' || base_cp == 0x131 // dotless i
                      || base_cp == 0x237                // dotless j
                      || base_cp == 0x25F     // dotless j with stroke
                      || base_cp == 0x284     // dotless j with stroke and hook
                      || base_cp == 0x1DA1    // dotless j with stroke
                      || base_cp == 0x10798   // dotless i
                      || base_cp == 0x1D6A4   // dotless j
                      || base_cp == 0x1D645)) // dotless j
    return false;
  // Todo: check the 10 different STROKE Mn's: SHORT BAR OVERLAY, LONG BAR
  // OVERLAY, LIGHT CENTRALIZATION STROKE BELOW, STRONG CENTRALIZATION STROKE
  // BELOW, ...

  for (unsigned i = 0; i < ARRAY_SIZE(nsm_letters); i++) {
    const struct nsm_ws *l = &nsm_letters[i];
    if (l->nsm > cp)
      break;
    if (l->nsm != cp)
      continue;
    if (nsm_has_base(l->letters, base_cp))
      return false;
  }
  return true;
}

/* May the combining mark CP (Mn, Me or Mc) of the script SCR and with the
   Script_Extensions SCX, or NULL, follow the base character BASE_CP of the
   script BASESC? PREV_CP is the character before, SEQ_MN counts the
   nonspacing marks (Mn, Me) in a row. */
U8ID_LOCAL bool u8ident_check_mark(const uint32_t cp, const bool nonspacing,
                                   const uint8_t scr, const char *scx,
                                   const uint8_t basesc,
                                   const uint32_t base_cp,
                                   const uint32_t prev_cp, int *seq_mn) {
  // Disallow combiners without any base char, which does have a script
  if (basesc == SC_Unknown)
    return false;
  // Check combiners against the script of the base
  if (scx ? !in_SCX(basesc, scx)
          : (scr != SC_Common && scr != SC_Inherited && scr != basesc))
    return false;
  if (!nonspacing)
    return true;
  // TR39#5.4 "Forbid sequences of the same nonspacing mark"
  if (cp == prev_cp)
    return false;
  // TR39#5.4 "Forbid sequences of more than 4 nonspacing marks (gc=Mn or
  // gc=Me)"
  if (++*seq_mn > 4)
    return false;
  // TR39#5.5 "Forbid sequences of base character + nonspacing mark that look
  // the same as or confusingly similar to the base character alone"
  return nsm_check(base_cp, cp);
}

static inline bool linear_search(const uint32_t cp,
                                 const struct range_bool *sc_list,
                                 const int len) {
  struct range_bool *s = (struct range_bool *)sc_list;
  for (int i = 0; i < len; i++) {
    assert(s->from <= s->to);
    if ((cp - s->from) <= (s->to - s->from))
      return true;
    if (cp <= s->to) // s is sorted. not found
      return false;
    s++;
  }
  return false;
}

static inline void *binary_search(const uint32_t cp, const char *list,
                                       const size_t len, const size_t size) {
  int n = (int)len;
  const char *p = list;
  struct sc *pos;
  while (n > 0) {
    pos = (struct sc *)(p + size * (n / 2));
    // hack: with unsigned wrapping max-cp is always higher, so false
    // was: (cp >= pos->from && cp <= pos->to)
    if ((cp - pos->from) <= (pos->to - pos->from))
      return pos;
    else if (cp < pos->from)
      n /= 2;
    else {
      p = (char *)pos + size;
      n -= (n / 2) + 1;
    }
  }
  return NULL;
}

// hybrid search: linear or binary
static inline uint8_t sc_search(const uint32_t cp, const struct sc *sc_list,
                                const size_t len) {
  if (cp < 255) { // 14 ranges a 9 byte (126 byte, i.e cache loads)
    struct sc *s = (struct sc *)sc_list;
    for (size_t i = 0; i < len; i++) {
      if ((cp - s->from) <= (s->to - s->from)) // faster in-between trick
        return s->scr;
      if (cp <= s->to) // s is sorted. not found
        return 255;
      s++;
    }
    return 255;
  } else {
    const struct sc *sc =
        (struct sc *)binary_search(cp, (char *)sc_list, len, sizeof(*sc_list));
    return sc ? sc->scr : 255;
  }
}

static inline bool range_bool_search(const uint32_t cp,
                                     const struct range_bool *list,
                                     const size_t len) {
  return binary_search(cp, (char *)list, len, sizeof(*list)) ? true : false;
}

U8ID_EXTERN uint8_t u8ident_get_script(const uint32_t cp) {
#if defined DISABLE_CHECK_XID || defined ENABLE_CHECK_XID
  // faster check, as we have no NON-xid's
  return sc_search(cp, nonxid_script_list, ARRAY_SIZE(nonxid_script_list));
#else
  if (s_u8id_options & U8ID_TR31_ALLOWED) // we already checked for allowed
    return sc_search(cp, nonxid_script_list, ARRAY_SIZE(nonxid_script_list));
  else
    return sc_search(cp, xid_script_list, ARRAY_SIZE(xid_script_list));
#endif
}

/* Search for list of script indices */
U8ID_LOCAL const struct scx *u8ident_get_scx(const uint32_t cp) {
  return (const struct scx *)binary_search(
      cp, (char *)scx_list, ARRAY_SIZE(scx_list), sizeof(*scx_list));
}
#ifndef NO_UNITR39
/* Search for TR39 XID entry, in start or cont lists */
U8ID_LOCAL const struct sc_tr39 *u8ident_get_tr39(const uint32_t cp) {
  const struct sc_tr39 *sc = (const struct sc_tr39 *)binary_search(
      cp, (char *)tr39_start_list, ARRAY_SIZE(tr39_start_list),
      sizeof(*tr39_start_list));
  if (sc)
    return sc;
  else
    return (const struct sc_tr39 *)binary_search(cp, (char *)tr39_cont_list,
                                                ARRAY_SIZE(tr39_cont_list),
                                                sizeof(*tr39_cont_list));
}
#endif

U8ID_LOCAL bool u8ident_is_MARK(uint32_t cp) {
  return range_bool_search(cp, mark_list, ARRAY_SIZE(mark_list));
}
U8ID_LOCAL bool u8ident_is_MEDIAL(uint32_t cp) {
  return range_bool_search(cp, medial_list, ARRAY_SIZE(medial_list));
}
#ifndef NO_UNITR39
U8ID_LOCAL bool u8ident_is_tr39_MEDIAL(uint32_t cp) {
  return range_bool_search(cp, tr39_medial_list, ARRAY_SIZE(tr39_medial_list));
}
/* The Canonical_Combining_Class of a mark in the TR39 lists, or in the
   canonical decomposition of a TR39 character. Only marks sorted by it are
   in NFC. */
U8ID_LOCAL uint8_t u8ident_tr39_ccc(const uint32_t cp) {
  const struct range_ccc *r = (const struct range_ccc *)binary_search(
      cp, (char *)tr39_ccc_list, ARRAY_SIZE(tr39_ccc_list),
      sizeof(*tr39_ccc_list));
  return r ? r->ccc : 0;
}

#  if U8ID_TR31 == 3
/* ---- NFC of TR39 identifiers ----
   Without the lists of u8idnorm.c: only with the canonical compositions of
   the TR39 characters. No Hangul Jamo, they are not in the TR39 lists. */

/* The first canonical composition of tr39_nfc_list not before b, a */
static const struct nfc_tr39 *tr39_nfc_lower(const uint32_t b,
                                              const uint32_t a) {
  const struct nfc_tr39 *p = tr39_nfc_list;
  size_t n = ARRAY_SIZE(tr39_nfc_list);
  while (n > 0) {
    const struct nfc_tr39 *mid = &p[n / 2];
    if (mid->b < b || (mid->b == b && mid->a < a)) {
      p = mid + 1;
      n -= n / 2 + 1;
    } else
      n /= 2;
  }
  return p;
}

/* May cp be composed with the character before? NFC_Quick_Check=Maybe */
static bool tr39_maybe_composed(const uint32_t cp) {
  const struct nfc_tr39 *p = tr39_nfc_lower(cp, 0);
  return p < tr39_nfc_list + ARRAY_SIZE(tr39_nfc_list) && p->b == cp;
}

/* The canonical composition of a and b, or 0 */
static uint32_t tr39_compose(const uint32_t a, const uint32_t b) {
  const struct nfc_tr39 *p = tr39_nfc_lower(b, a);
  return p < tr39_nfc_list + ARRAY_SIZE(tr39_nfc_list) && p->b == b &&
                 p->a == a
             ? p->c
             : 0;
}

/* Writes the canonical decomposition of cp to out, if not NULL. Returns its
   length. */
static size_t tr39_decompose(const uint32_t cp, uint64_t *out) {
  const uint16_t *p = tr39_nfd_list;
  size_t n = cp < 0xC0 ? 0 : ARRAY_SIZE(tr39_nfd_list);
  while (n > 0) {
    const struct nfc_tr39 *mid = &tr39_nfc_list[p[n / 2]];
    if (mid->c == cp) {
      // only a is decomposed further
      const size_t len = tr39_decompose(mid->a, out);
      if (out)
        out[len] = mid->b;
      return len + 1;
    } else if (mid->c < cp) {
      p += n / 2 + 1;
      n -= n / 2 + 1;
    } else
      n /= 2;
  }
  if (out)
    *out = cp;
  return 1;
}

/* Is the TR39 identifier not in NFC? With a character which may be
   composed with the one before, or with marks which are not sorted by
   their Canonical_Combining_Class. All other TR39 characters are
   NFC_Quick_Check=Yes. */
U8ID_C_EXTERN bool u8ident_tr39_need_normalize(const char *buf,
                                               const int bufsz) {
  char *s = (char *)buf;
  const char *e = &buf[bufsz];
  uint8_t prev_ccc = 0;
  while (s < e && *s) {
    uint32_t cp;
    uint8_t ccc;
    // Below U+300 are no marks, and nothing is composed with the one before
    if ((unsigned char)*s < 0xCC) {
      s++;
      prev_ccc = 0;
      continue;
    }
    if (!u8ident_next_cp(&s, e, &cp))
      return false; // ill-formed, rejected by the check
    if (tr39_maybe_composed(cp))
      return true;
    ccc = u8ident_tr39_ccc(cp);
    if (ccc && ccc < prev_ccc)
      return true;
    prev_ccc = ccc;
  }
  return false;
}

static char *tr39_enc_utf8(char *d, const uint32_t cp) {
  if (cp < 0x80) {
    *d++ = (char)cp;
  } else if (cp < 0x800) {
    *d++ = (char)(0xC0 | cp >> 6);
    *d++ = (char)(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    *d++ = (char)(0xE0 | cp >> 12);
    *d++ = (char)(0x80 | (cp >> 6 & 0x3F));
    *d++ = (char)(0x80 | (cp & 0x3F));
  } else {
    *d++ = (char)(0xF0 | cp >> 18);
    *d++ = (char)(0x80 | (cp >> 12 & 0x3F));
    *d++ = (char)(0x80 | (cp >> 6 & 0x3F));
    *d++ = (char)(0x80 | (cp & 0x3F));
  }
  return d;
}

/* The characters are stored with their Canonical_Combining_Class and their
   position, to sort the marks by them. */
#    define TR39_CP(x) (uint32_t)((x)&0x1FFFFF)
#    define TR39_CCC(x) (uint8_t)((x) >> 53)

static int tr39_cmp_ccc(const void *a, const void *b) {
  const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}

/* The NFC of a TR39 identifier, as fresh string: only the TR39 characters
   are decomposed, sorted and composed. NULL if ill-formed, or without
   memory. SRC ends at SRCSZ bytes, or at its NUL. */
U8ID_EXTERN char *u8ident_normalize(const char *src, int srcsz) {
  char *s = (char *)src;
  const char *e = &src[srcsz];
  uint64_t *cps;
  char *dest, *d;
  uint32_t cp;
  size_t n = 0, len = 0, starter = 0;
  bool has_starter = false;
  uint8_t last_ccc = 0;

  while (s < e && *s) {
    if (!u8ident_next_cp(&s, e, &cp))
      return NULL;
    n += tr39_decompose(cp, NULL);
  }
  cps = (uint64_t *)malloc((n + 1) * sizeof(*cps));
  dest = (char *)malloc(4 * n + 1);
  if (!cps || !dest) {
    free(cps);
    free(dest);
    return NULL;
  }
  // the canonical decomposition
  n = 0;
  s = (char *)src;
  while (s < e && *s && u8ident_next_cp(&s, e, &cp))
    n += tr39_decompose(cp, &cps[n]);
  // the canonical ordering of the marks
  for (size_t i = 0; i < n; i++) {
    if (cps[i] >= 0x300)
      cps[i] |= (uint64_t)u8ident_tr39_ccc((uint32_t)cps[i]) << 53 |
                (uint64_t)i << 21;
  }
  for (size_t i = 0, j; i < n; i = j) {
    bool sorted = true;
    j = i + 1;
    if (!TR39_CCC(cps[i]))
      continue;
    for (; j < n && TR39_CCC(cps[j]); j++) {
      if (TR39_CCC(cps[j]) < TR39_CCC(cps[j - 1]))
        sorted = false;
    }
    if (!sorted)
      qsort(&cps[i], j - i, sizeof(*cps), tr39_cmp_ccc);
  }
  // the canonical composition with the last starter, if not blocked by a
  // mark between them
  for (size_t i = 0; i < n; i++) {
    const uint8_t ccc = TR39_CCC(cps[i]);
    cp = TR39_CP(cps[i]);
    if (has_starter && (len == starter + 1 || last_ccc < ccc)) {
      const uint32_t c = tr39_compose((uint32_t)cps[starter], cp);
      if (c) {
        cps[starter] = c;
        continue;
      }
    }
    if (!ccc) {
      starter = len;
      has_starter = true;
    }
    last_ccc = ccc;
    cps[len++] = cp;
  }
  d = dest;
  for (size_t i = 0; i < len; i++)
    d = tr39_enc_utf8(d, (uint32_t)cps[i]);
  *d = '\0';
  free(cps);
  return dest;
}
#  endif
#endif
U8ID_LOCAL bool u8ident_is_bidi(const uint32_t cp) {
  return linear_search(cp, bidi_list, ARRAY_SIZE(bidi_list));
}

#ifndef DISABLE_CHECK_XID

static const struct range_bool ascii_start_list[] = {
    {'$', '$'}, {'A', 'Z'}, {'_', '_'}, {'a', 'z'}};
static const struct range_bool ascii_cont_list[] = {
    {'$', '$'},
    {'0', '9'},
};
U8ID_LOCAL bool isASCII_start(const uint32_t cp) {
  return range_bool_search(cp, ascii_start_list, ARRAY_SIZE(ascii_start_list));
}
U8ID_LOCAL bool isASCII_cont(const uint32_t cp) {
  return range_bool_search(cp, ascii_cont_list, ARRAY_SIZE(ascii_cont_list));
}
// Note: This includes 0..9 already
U8ID_LOCAL bool isALLOWED_start(const uint32_t cp) {
  return range_bool_search(cp, allowed_id_list, ARRAY_SIZE(allowed_id_list)) &&
         !(cp >= '0' && cp <= '9');
}
U8ID_LOCAL bool isALLOWED_cont(const uint32_t cp) {
  return range_bool_search(cp, allowed_id_list, ARRAY_SIZE(allowed_id_list));
}
#ifndef NO_UNITR39
U8ID_C_EXTERN bool isTR39_start(const uint32_t cp) {
  return binary_search(cp, (char *)tr39_start_list, ARRAY_SIZE(tr39_start_list),
                       sizeof(*tr39_start_list))
             ? true
             : false;
}
U8ID_C_EXTERN bool isTR39_cont(const uint32_t cp) {
  return binary_search(cp, (char *)tr39_cont_list, ARRAY_SIZE(tr39_cont_list),
                       sizeof(*tr39_cont_list))
             ? true
             : false;
}
#else
U8ID_C_EXTERN bool isTR39_start(const uint32_t cp) { (void)cp; return false; }
U8ID_C_EXTERN bool isTR39_cont(const uint32_t cp) { (void)cp; return false; }
#endif
U8ID_LOCAL bool isID_start(const uint32_t cp) {
  return range_bool_search(cp, id_start_list, ARRAY_SIZE(id_start_list));
}
U8ID_LOCAL bool isID_cont(const uint32_t cp) {
  return range_bool_search(cp, id_cont_list, ARRAY_SIZE(id_cont_list));
}
U8ID_LOCAL bool isXID_start(const uint32_t cp) {
  return range_bool_search(cp, xid_start_list, ARRAY_SIZE(xid_start_list));
}
U8ID_LOCAL bool isXID_cont(const uint32_t cp) {
  return range_bool_search(cp, xid_cont_list, ARRAY_SIZE(xid_cont_list));
}
U8ID_LOCAL bool isC11_start(const uint32_t cp) {
  return range_bool_search(cp, c11_start_list, ARRAY_SIZE(c11_start_list));
}
U8ID_LOCAL bool isC11_cont(const uint32_t cp) {
  return range_bool_search(cp, c11_cont_list, ARRAY_SIZE(c11_cont_list));
}
U8ID_LOCAL bool isALLUTF8_start(const uint32_t cp) {
  return isASCII_start(cp) || cp > 127;
}
U8ID_LOCAL bool isALLUTF8_cont(const uint32_t cp) {
  return isASCII_cont(cp) || cp > 127;
}

U8ID_LOCAL enum u8id_gc u8ident_get_gc(const uint32_t cp) {
  const struct gc *gc = (const struct gc *)binary_search(
      cp, (char *)gc_list, ARRAY_SIZE(gc_list), sizeof(*gc_list));
  if (gc)
    return gc->gc;
  else
    return GC_INVALID;
}
U8ID_LOCAL const char *u8ident_gc_name(const enum u8id_gc gc) {
  if (gc >= GC_INVALID)
    return NULL;
  assert(gc < GC_INVALID);
  return u8id_gc_names[gc];
}

// bitmask of u8id_idtypes
U8ID_LOCAL uint16_t u8ident_get_idtypes(const uint32_t cp) {
  const struct range_short *id = (struct range_short *)binary_search(
      cp, (char *)idtype_list, ARRAY_SIZE(idtype_list), sizeof(*idtype_list));
  return id ? id->types : 0;
}
#endif // DISABLE_CHECK_XID

static inline int compar32(const void *a, const void *b) {
  const uint32_t ai = *(const uint32_t *)a;
  const uint32_t bi = *(const uint32_t *)b;
  return ai < bi ? -1 : ai == bi ? 0 : 1;
}

U8ID_EXTERN bool u8ident_is_greek_latin_confus(const uint32_t cp) {
  return bsearch(&cp, greek_confus_list, ARRAY_SIZE(greek_confus_list),
                 sizeof(*greek_confus_list), compar32) != NULL;
}

/* A letter of the Greek alphabet without a Latin look-alike. An identifier
   with one, and without a Latin letter, cannot be read as Latin: λόγος with
   its ς. Not the letters with tonos or dialytika, nor the polytonic ones:
   their base letter may have a Latin look-alike. */
U8ID_LOCAL bool u8ident_is_greek_distinct(const uint32_t cp) {
  return ((cp >= 0x391 && cp <= 0x3A9) || (cp >= 0x3B1 && cp <= 0x3C9)) &&
         !u8ident_is_greek_latin_confus(cp);
}

/* A Latin letter which looks like an allowed Greek one, as o and the Greek
   ο. Confusable in an identifier with Greek letters: Δo. */
U8ID_LOCAL bool u8ident_is_latin_greek_confus(const uint32_t cp) {
  return bsearch(&cp, latin_greek_confus_list,
                 ARRAY_SIZE(latin_greek_confus_list),
                 sizeof(*latin_greek_confus_list), compar32) != NULL;
}

#if defined HAVE_CONFUS
#if !defined HAVE_CROARING
U8ID_EXTERN bool u8ident_is_confusable(const uint32_t cp) {
  return bsearch(&cp, confusables, ARRAY_SIZE(confusables),
                 sizeof(*confusables), compar32) != NULL;
}
#endif
#endif

U8ID_EXTERN const char *u8ident_script_name(const int scr) {
  if (scr < 0 || scr > LAST_SCRIPT)
    return NULL;
  assert(scr >= 0 && scr <= LAST_SCRIPT);
  return all_scripts[scr];
}

/* returns the failing codepoint, which failed in the last check. */
U8ID_EXTERN uint32_t u8ident_failed_char(const u8id_ctx_t i) {
  const struct ctx_t *c = ctx_at(i);
  return c ? c->last_cp : 0;
}
/* returns the constant script name, which failed in the last check. */
U8ID_EXTERN const char *u8ident_failed_script_name(const u8id_ctx_t i) {
  const struct ctx_t *c = ctx_at(i);
  if (c && c->last_cp > 0)
    return u8ident_script_name(u8ident_get_script(c->last_cp));
  return NULL;
}

/* Optionally adds a script to the context, if it's known or declared
   beforehand. Such as `use utf8 "Greek";` in cperl.
   0, 1, 2 are always included by default.
*/
U8ID_EXTERN int u8ident_add_script(uint8_t scr) {
  struct ctx_t *c = u8ident_ctx();
  u8ident_begin_ctx(c);
  return u8ident_add_script_ctx(scr, c);
}

/* The script of the long or short Unicode script name or alias, as
   "Old_Italic", "Ital", or "Qaac" for Coptic. UAX44-LM3 loose matching:
   case, whitespace, '_' and '-' are ignored. -1 if unknown or NULL. A
   gperf lookup in scnames.h. */
U8ID_EXTERN int u8ident_script_by_name(const char *name) {
  char key[U8ID_SC_MAX_WORD_LENGTH];
  size_t len = 0;
  if (!name)
    return -1;
  for (; *name; name++) {
    char c = *name;
    if (c == ' ' || c == '_' || c == '-' || (c >= '\t' && c <= '\r'))
      continue;
    // the gperf tables are 7-bit only
    if (len == sizeof(key) || (unsigned char)c >= 0x80)
      return -1;
    key[len++] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
  }
  const struct u8id_sc_name *sc = u8id_sc_lookup(key, len);
  return sc ? sc->sc : -1;
}

/* Adds the script by its long or short Unicode name to the current
   context, as u8ident_add_script. See u8ident_script_by_name. -1 if the
   name is unknown, or the script cannot be added. */
U8ID_EXTERN int u8ident_add_script_name(const char *name) {
  const int scr = u8ident_script_by_name(name);
  return scr < 0 ? -1 : u8ident_add_script((uint8_t)scr);
}

/* Deletes the context generated with `u8ident_new_ctx`, and only this one.
   Deleting the default context 0 forgets its scripts. Returns -1 if there
   is no such context. If it was the current context, changes to the context
   in which it was generated, or to the default context if that is deleted.
   This is optional, all remaining contexts are deleted by `u8ident_free` */
U8ID_EXTERN int u8ident_free_ctx(u8id_ctx_t i) {
  struct ctx_t *c = ctx_at(i);
  if (!c)
    return -1;
  const u8id_ctx_t prev = c->prev;
  ctx_clear(c);
  if (i == i_ctx)
    i_ctx = ctx_at(prev) ? prev : 0;
  return 0;
}

/* End this library, cleaning up all internal structures. */
U8ID_EXTERN void u8ident_free(void) {
  for (u8id_ctx_t i = 0; i < n_ctx; i++)
    ctx_clear(&ctxp[i]);
  if (ctxp != ctx0) {
    free(ctxp);
    ctxp = ctx0;
    n_ctx = U8ID_CTX_TRESH;
    memset(ctx0, 0, sizeof(ctx0));
  }
  i_ctx = 0;
#ifdef HAVE_CROARING
  u8ident_roar_free();
#endif
}

/* Returns a fresh string of the list of the seen scripts in this
   context whenever a mixed script error occurs. Needed for the error message
   "Invalid script %s, already have %s", where the 2nd %s is returned by this
   function. The returned string needs to be freed by the user.

   Usage:

   if (u8id_check("wrongᴧᴫ") == U8ID_ERR_SCRIPTS) {
       const char *errstr = u8ident_existing_scripts(ctx);
       fprintf(stdout, "Invalid script %s, already have %s\n",
           u8ident_failed_script_name(ctx),
           u8ident_existing_scripts(ctx));
     free(errstr);
   }
*/
U8ID_EXTERN const char *u8ident_existing_scripts(const u8id_ctx_t i) {
  const struct ctx_t *c = ctx_at(i);
  if (unlikely(!c))
    return NULL;
  const uint8_t *u8p = (c->count > 8) ? c->u8p : c->scr8;
  /* First pass: compute exact allocation size. */
  size_t len = 1; /* NUL terminator */
  for (int j = 0; j < c->count; j++) {
    const char *str = u8ident_script_name(u8p[j]);
    if (!str)
      return NULL;
    if (j > 0)
      len += 2; /* ", " separator */
    len += strlen(str);
  }
  char *res = malloc(len);
  if (!res)
    return NULL;
  /* Second pass: write into the exact-sized buffer. */
  char *p = res;
  for (int j = 0; j < c->count; j++) {
    const char *str = u8ident_script_name(u8p[j]);
    if (j > 0) {
      memcpy(p, ", ", 2);
      p += 2;
    }
    const size_t l = strlen(str);
    memcpy(p, str, l);
    p += l;
  }
  *p = '\0';
  return res;
}

/* quickcheck these lists
  NFD_QC_N
  NFC_QC_N
  NFC_QC_M
  NFKD_QC_N
  NFKC_QC_N
  NFKC_QC_M
 */
U8ID_LOCAL bool u8ident_maybe_normalized(const uint32_t cp) {

#if U8ID_NORM == FCC || U8ID_NORM == FCD
  (void)cp;
#endif

#if !defined U8ID_NORM
  if (u8ident_norm() == U8ID_NFC)
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFC
  {
#  if defined HAVE_CROARING && defined USE_NORM_CROAR
    return u8ident_roar_maybe_nfc(cp);
#  else
    if (range_bool_search(cp, NFC_N_list, ARRAY_SIZE(NFC_N_list)))
      return true;
    return range_bool_search(cp, NFC_M_list, ARRAY_SIZE(NFC_M_list));
#  endif
  }
#endif

#if !defined U8ID_NORM
  if (u8ident_norm() == U8ID_NFKC)
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFKC
  {
#  if defined HAVE_CROARING && defined USE_NORM_CROAR
    return u8ident_roar_maybe_nfkc(cp);
#  else
    if (range_bool_search(cp, NFKC_N_list, ARRAY_SIZE(NFKC_N_list)))
      return true;
    return range_bool_search(cp, NFKC_M_list, ARRAY_SIZE(NFKC_M_list));
#  endif
  }
#endif

#if !defined U8ID_NORM
  if (u8ident_norm() == U8ID_NFD)
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFD
  {
#  if defined HAVE_CROARING && defined USE_NORM_CROAR
    return u8ident_roar_maybe_nfd(cp);
#  else
    return range_bool_search(cp, NFD_N_list, ARRAY_SIZE(NFD_N_list));
#  endif
  }
#endif

#if !defined U8ID_NORM
  if (u8ident_norm() == U8ID_NFKD)
#endif
#if !defined U8ID_NORM || U8ID_NORM == NFKD
  {
#  if defined HAVE_CROARING && defined USE_NORM_CROAR
    return u8ident_roar_maybe_nfkd(cp);
#  else
    return range_bool_search(cp, NFKD_N_list, ARRAY_SIZE(NFKD_N_list));
#  endif
  }
#endif
  return true;
}

#ifndef DISABLE_CHECK_XID

bool isC23_start(const uint32_t cp) {
  bool ret = range_bool_search(cp, xid_start_list, ARRAY_SIZE(xid_start_list));
  if (!ret) {
    return cp == '_' ? true : false;
  }
#  if !defined U8ID_NORM || U8ID_NORM == NFC
  // if member of NFC_N it's not
  if (range_bool_search(cp, NFC_N_list, ARRAY_SIZE(NFC_N_list)))
    return false;
#  endif
  // if member of NFC_M we need to check further. if not a member it is.
  return true;
}

bool isC23_cont(const uint32_t cp) {
  bool ret = range_bool_search(cp, xid_cont_list, ARRAY_SIZE(xid_cont_list));
  if (!ret)
    return false;
#  if !defined U8ID_NORM || U8ID_NORM == NFC
  // if member of NFC_N it's not
  if (range_bool_search(cp, NFC_N_list, ARRAY_SIZE(NFC_N_list)))
    return false;
#  endif
  // if member of NFC_M we need to check further (in u8ident_check_buf). if not
  // a member it is.
  return true;
}

#endif

// See also the Table 3. Unicode Script Property Values and ISO 15924 Codes
// https://www.unicode.org/reports/tr24/tr24-32.html#Relation_To_ISO15924

/*
The unicode standard 13 defines 157 scripts, i.e. written language
families.

    perl -alne'/; (\w+) #/ && print $1' lib/unicore/Scripts.txt | \
        sort -u

We add some aliases for languages using multiple scripts:

   :Japanese => Katakana Hiragana Han
   :Korean   => Hangul Han
   :Hanb     => Han Bopomofo

These three aliases need not to be declared. They are allowed scripts
in the [Highly Restriction
Level](http://www.unicode.org/reports/tr39/#Restriction_Level_Detection) for
identifiers.

Certain scripts don't need to be declared.

We follow by default the **Moderately Restrictive Level** for identifiers.
I.e. All characters in each identifier must be from a single script,
or from any of the following combinations:

Latin + Han + Hiragana + Katakana; or equivalently: Latn + Jpan

Latin + Han + Bopomofo; or equivalently: Latn + Hanb

Latin + Han + Hangul; or equivalently: Latn + Kore

Allow Latin with other Recommended scripts except
Cyrillic and Greek. Cyrillic and Greek may not be used together for
identifiers in the same file.

http://www.unicode.org/reports/tr31/#Table_Recommended_Scripts

   Common Inherited Arabic Armenian Bengali Bopomofo Cyrillic
   Devanagari Ethiopic Georgian Greek Gujarati Gurmukhi Hangul Han Hebrew
   Hiragana Katakana Kannada Khmer Lao Latin Malayalam Myanmar Oriya
   Sinhala Tamil Telugu Thaana Thai Tibetan

So these scripts need always to be declared explicitly:

   Ahom Anatolian_Hieroglyphs Avestan Bassa_Vah Bhaiksuki
   Brahmi Buginese Buhid Carian Caucasian_Albanian Coptic Cuneiform
   Cypriot Deseret Dogra Duployan Egyptian_Hieroglyphs Elbasan Elymaic
   Glagolitic Gothic Grantha Gunjala_Gondi Hanunoo Hatran
   Imperial_Aramaic Inscriptional_Pahlavi Inscriptional_Parthian Kaithi
   Kharoshthi Khojki Khudawadi Linear_A Linear_B Lycian Lydian Mahajani
   Makasar Manichaean Marchen Masaram_Gondi Medefaidrin Mende_Kikakui
   Meroitic_Cursive Meroitic_Hieroglyphs Modi Mongolian Mro Multani
   Nabataean Nandinagari Nushu Ogham Old_Hungarian Old_Italic
   Old_North_Arabian Old_Permic Old_Persian Old_Sogdian
   Old_South_Arabian Old_Turkic Osmanya Pahawh_Hmong Palmyrene
   Pau_Cin_Hau Phags_Pa Phoenician Psalter_Pahlavi Rejang Runic
   Samaritan Sharada Shavian Siddham SignWriting Sogdian Sora_Sompeng
   Soyombo Tagalog Tagbanwa Takri Tangut Tirhuta Ugaritic Warang_Citi
   Zanabazar_Square

All Limited Use Scripts are disallowed:
http://www.unicode.org/reports/tr31/#Table_Limited_Use_Scripts

   Adlam Balinese Bamum Batak Canadian_Aboriginal Chakma Cham Cherokee
   Hanifi_Rohingya Javanese Kayah_Li Lepcha Limbu Lisu Mandaic
   Meetei_Mayek Miao New_Tai_Lue Newa Nko Nyiakeng_Puachue_Hmong Ol_Chiki
   Osage Saurashtra Sundanese Syloti_Nagri Syriac Tai_Le Tai_Tham
   Tai_Viet Tifinagh Vai Wancho Yi Unknown

Scripts: ignore Latin, Common and Inherited.

Multiple SCX list entries can resolved when the previous scripts in the
identifier context are already resolved to one or the other possibility. Thus
for SCX=(Arab Syrc) we need to check if Arabic or Syriac was already seen. If
not, the new character with that SCX is illegal, violating our Mixed Script
profile.

Beware that some Common codes need the scx also.
Using the Script property alone, for example, will not detect that the
U+30FC ( ー ) KATAKANA-HIRAGANA PROLONGED SOUND MARK (Script=Common)
should not be mixed with Latin. See [UTS39] and [UTS46].

U+30FC ( ー ) KATAKANA-HIRAGANA PROLONGED SOUND MARK should not continue a Latin
script run, but instead should only continue runs of Hiragana and Katakana
scripts, observing the Lm property (Modifier_Letter) and SCX=Hira Kana.

Check for unlikely sequences of **combining marks**:

- Forbid sequences of the same nonspacing mark.
- Forbid sequences of more than 4 nonspacing marks (gc=Mn or gc=Me).
- Forbid sequences of base character + nonspacing mark that look the
  same as or confusingly similar to the base character alone (because
  the nonspacing mark overlays a portion of the base character). An
  example is U+0069 LOWERCASE LETTER I + U+0307 COMBINING DOT ABOVE.

*/
