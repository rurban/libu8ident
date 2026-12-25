/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021, 2022 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
*/
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <assert.h>
#include "u8id_private.h"
#include <u8ident.h>
#include "u8idscr.h"
#ifdef HAVE_CROARING
#  include "u8idroar.h"
#endif
#ifdef HAVE_CONFUS
#  include "gconfus.h"
#endif

// defaults to U8ID_PROFILE_4, U8ID_NFC, U8ID_TR31_XID
unsigned s_u8id_options = U8ID_TR31_DEFAULT;
enum u8id_norm s_u8id_norm = U8ID_NORM_DEFAULT;
enum u8id_profile s_u8id_profile = U8ID_PROFILE_DEFAULT;
unsigned s_maxlen = 1024;
#ifdef HAVE_CONFUS
int u8id_decompose_s(char *restrict dest, long dmax, char *restrict src,
                     size_t *restrict lenp, const bool iscompat);
#endif

U8ID_LOCAL const char *u8ident_errstr(int errcode) {
  static const char *const _str[] = {
      "ERR_CONFUS",           // -6
      "ERR_COMBINE",          // -5
      "ERR_ENCODING",         // -4
      "ERR_SCRIPTS",          //-3
      "ERR_SCRIPT",           //-2
      "ERR_XID",              // -1
      "EOK",                  // 0
      "EOK_NORM",             // 1
      "EOK_WARN_CONFUS",      // 2
      "EOK_NORM_WARN_CONFUS", // 3
  };
  assert(errcode >= -6 && errcode <= 3);
  return _str[errcode + 6];
}

/* tr31 options:

    XID      - ID minus NFKC quirks.
    ID       - all letters, plus numbers, punctuation and marks. With exotic
               scripts.
    ALLOWED  - TR31 ID with only recommended scripts. Allowed
               IdentifierStatus.
    TR39     - see P2528R1. XID minus exotic scripts, filtered by NFC and
               IdentifierType. Previously wrongly called SAFEC26. There is no
   safe C26. C23      - XID plus NFC requirement.
   http://www.open-std.org/jtc1/sc22/wg21/docs/papers/2021/p1949r7.html C11 -
   the AltId ranges from the C11 standard ALLUTF8  - all > 128, e.g. D, php,
   nim, crystal. ASCII    - only ASCII letters

*/
#ifndef DISABLE_CHECK_XID
static struct func_tr31_s tr31_funcs[] = {
    {isXID_start, isXID_cont},         {isID_start, isID_cont},
    {isALLOWED_start, isALLOWED_cont}, {isTR39_start, isTR39_cont},
    {isC23_start, isC23_cont},         {isC11_start, isC11_cont},
    {isALLUTF8_start, isALLUTF8_cont}, {isASCII_start, isASCII_cont},
};
#endif

/* Initialize the library with a profile, normalization and a bitmask of
   enum u8id_options, which define the performed checks. Recommended is
   `(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0)`.
*/
U8ID_EXTERN int u8ident_init(enum u8id_profile profile, enum u8id_norm norm,
                        unsigned options) {
  if (options > 1023)
    return -1;
  if (profile < U8ID_PROFILE_1 || profile > U8ID_PROFILE_TR39_4)
    return -1;
  if (norm > U8ID_FCC)
    return -1;
#if defined U8ID_NORM
    // only one is allowed, else fail
#  if U8ID_NORM == NFD
  if (norm != U8ID_NFD)
    return -1;
#  endif
#  if U8ID_NORM == NFC
  if (norm != U8ID_NFC)
    return -1;
#  endif
#  if U8ID_NORM == NFKC
  if (norm != U8ID_NFKC)
    return -1;
#  endif
#  if U8ID_NORM == NFKD
  if (norm != U8ID_NFKD)
    return -1;
#  endif
#  if U8ID_NORM == FCD
  if (norm != U8ID_FCD)
    return -1;
#  endif
#  if U8ID_NORM == FCC
  if (norm != U8ID_FCC)
    return -1;
#  endif
#endif
  u8ident_free(); // delete all contexts
  s_u8id_norm = norm;

#if defined U8ID_PROFILE_TR39
  s_u8id_profile = U8ID_PROFILE_TR39_4;
#elif defined U8ID_PROFILE_C11STD
  s_u8id_profile = U8ID_PROFILE_C11_6;
#else
  s_u8id_profile = profile;
#endif

#ifdef ENABLE_CHECK_XID
  s_u8id_options = (options & ~U8ID_TR31_MASK) | U8ID_TR31_DEFAULT;
#else
  if (unlikely(s_u8id_profile == U8ID_PROFILE_1))
    s_u8id_options = (options & ~U8ID_TR31_MASK) | U8ID_TR31_ASCII;
  else
    s_u8id_options = options;
#endif

#ifdef HAVE_CROARING
  if (u8ident_roar_init())
    return -1;
#endif
  return 0;
}

enum u8id_norm u8ident_norm(void) { return s_u8id_norm; }
enum u8id_profile u8ident_profile(void) { return s_u8id_profile; }
enum u8id_options u8ident_tr31(void) {
  return (enum u8id_options)(s_u8id_options & 127);
}
unsigned u8ident_options(void) { return s_u8id_options; }

/* maxlength of an identifier. Default: 1024. Beware that such long identiers
   are not really identifiable anymore, and keep them under 80 or even less.
   Some filesystems do allow now 32K identifiers, which is a glaring security
   hole, waiting to be exploited. */
U8ID_EXTERN void u8ident_set_maxlength(unsigned maxlen) {
  if (maxlen > 1)
    s_maxlen = maxlen;
}

unsigned u8ident_maxlength(void) { return s_maxlen; }

#if U8ID_TR31 == 3 /* TR39: provide dec_utf8 inline */
#include <errno.h>

typedef struct {
  uint8_t mask;
  uint8_t lead;
  uint32_t beg;
  uint32_t end;
  int bits_stored;
} _utf_t;

static const _utf_t *utf[] = {
    // clang-format off
  [0] = &(_utf_t){0x3f/*0b00111111*/, 0x80/*0b10000000*/, 0,       0,        6},
  [1] = &(_utf_t){0x7f/*0b01111111*/, 0x00/*0b00000000*/, 0000,    0177,     7},
  [2] = &(_utf_t){0x1f/*0b00011111*/, 0xc0/*0b11000000*/, 0200,    03777,    5},
  [3] = &(_utf_t){0x0f/*0b00001111*/, 0xe0/*0b11100000*/, 04000,   0177777,  4},
  [4] = &(_utf_t){0x07/*0b00000111*/, 0xf0/*0b11110000*/, 0200000, 04177777, 3},
  &(_utf_t){0},
    // clang-format on
};

static int utf8_len(const unsigned char ch) {
  int len = 0;
  for (_utf_t **u = (_utf_t **)utf; *u; ++u) {
    if ((ch & ~(*u)->mask) == (*u)->lead) {
      break;
    }
    ++len;
  }
  return len;
}

U8ID_LOCAL uint32_t dec_utf8(char **strp) {
  const unsigned char *str = (const unsigned char *)*strp;
  int bytes = utf8_len(*str);
  int shift;
  uint32_t cp;

  if (bytes > 4) {
    errno = EILSEQ;
    return 0;
  }
  shift = utf[0]->bits_stored * (bytes - 1);
  assert(shift >= 0);
  cp = (*str++ & utf[bytes]->mask) << shift;
  for (int i = 1; i < bytes; ++i, ++str) {
    shift -= utf[0]->bits_stored;
    assert(shift >= 0);
    cp |= (*str & utf[0]->mask) << shift;
  }
  *strp = (char *)str;
  return cp;
}

#  ifdef NO_UNITR39
/* Without the TR39 lists there is no normalization: in u8idscr.c */
U8ID_EXTERN char *u8ident_normalize(const char *src, int srcsz) {
  char *dest = malloc(srcsz + 1);
  if (dest) {
    memcpy(dest, src, srcsz);
    dest[srcsz] = '\0';
  }
  return dest;
}
#  endif
#endif /* U8ID_TR31 == 3 */

/* The profile of the script checks.
   A compile-time U8ID_PROFILE overrides the runtime profile. */
#ifdef U8ID_PROFILE
#  define PROFILE ((enum u8id_profile)U8ID_PROFILE)
#else
#  define PROFILE s_u8id_profile
#endif

/* The TR31 set of identifier characters. Defaults to XID (0) */
static inline enum xid_e u8ident_xid(void) {
  const unsigned xid_mask = s_u8id_options & U8ID_TR31_MASK;
  return xid_mask > 64 ? (enum xid_e)(xid_mask - 64) : XID;
}

/* The profiles which restrict the scripts and the marks */
static inline bool u8ident_is_restricted(const enum u8id_profile profile) {
  return profile < U8ID_PROFILE_5 || profile == U8ID_PROFILE_TR39_4;
}

#ifndef DISABLE_CHECK_XID
/* CP is not in the TR31 set of identifier characters. If this set has only
   the Recommended scripts, the reason may be its script. */
static enum u8id_errors u8ident_err_xid(const uint32_t cp, const enum xid_e xid,
                                        const bool restricted) {
  if (restricted && (xid == ALLOWED || xid == TR39)) {
    const uint8_t scr = u8ident_get_script(cp);
    if (scr >= FIRST_EXCLUDED_SCRIPT && scr < SC_Unknown)
      return U8ID_ERR_SCRIPT;
  }
  return U8ID_ERR_XID;
}

/* May CP start an identifier? With hardcoded TR31 funcs via static functions
   (inlinable) */
static inline bool u8ident_is_start(const uint32_t cp, func_tr31 *id_start) {
#  if !defined U8ID_TR31
  return (*id_start)(cp);
#  else
  (void)id_start;
#    if U8ID_TR31 == ALLOWED
  return isALLOWED_start(cp);
#    elif U8ID_TR31 == ASCII
  return isASCII_start(cp);
#    elif U8ID_TR31 == TR39
  return isTR39_start(cp);
#    elif U8ID_TR31 == C23
  return isC23_start(cp);
#    elif U8ID_TR31 == C11
  return isC11_start(cp);
#    elif U8ID_TR31 == XID
  return isXID_start(cp);
#    elif U8ID_TR31 == ID
  return isID_start(cp);
#    elif U8ID_TR31 == ALLUTF8
  return isALLUTF8_start(cp);
#    else
  return (*id_start)(cp);
#    endif
#  endif
}

/* Checks only the characters of the identifier, which is not normalized:
   they must be in the TR31 set, as the characters of its normalized form. */
static enum u8id_errors u8ident_check_xid(const char *buf, const int bufsz) {
  struct ctx_t *ctx = u8ident_ctx();
  char *s = (char *)buf;
  const char *e = &buf[bufsz];
  const enum u8id_profile profile = PROFILE;
  const enum xid_e xid = u8ident_xid();
  func_tr31 *id_start = tr31_funcs[xid].start;
  func_tr31 *id_cont = tr31_funcs[xid].cont;
  bool is_first = true;
  uint32_t cp = 0;
  while (s < e && *s) {
    if (unlikely(!u8ident_next_cp(&s, e, &cp))) {
      ctx->last_cp = 0;
      return U8ID_ERR_ENCODING;
    }
    if (unlikely(is_first ? !u8ident_is_start(cp, id_start)
                          : !(*id_cont)(cp) && !(*id_start)(cp))) {
      ctx->last_cp = cp;
      return u8ident_err_xid(cp, xid, u8ident_is_restricted(profile));
    }
    // as in u8ident_check_buf_impl
    if ((profile == U8ID_PROFILE_6 || profile == U8ID_PROFILE_C11_6) &&
        xid != ALLOWED)
      return U8ID_EOK;
    is_first = false;
  }
  // The normalization may change a medial form
  if (!is_first && u8ident_is_MEDIAL(cp)) {
    ctx->last_cp = cp;
    return U8ID_ERR_XID;
  }
  return U8ID_EOK;
}
#endif

/* Checks the characters, marks and scripts of the identifier, which is
   normalized, and adds its scripts to the context.
   Without CHECK_TR31 the characters were already checked before a
   decomposition, and need not be in the TR31 set. */
static enum u8id_errors u8ident_check_buf_impl(struct ctx_t *ctx,
                                               const char *buf,
                                               const int bufsz,
                                               const bool check_tr31) {
  int ret = U8ID_EOK;
  char *s = (char *)buf;
  const char *e = (char *)&buf[bufsz];
  const enum u8id_profile profile = PROFILE;
  const bool restricted = u8ident_is_restricted(profile);
  const enum xid_e xid = u8ident_xid();
  enum u8id_sc scr;
  enum u8id_sc basesc = SC_Unknown; // of the last character with a script
  uint32_t cp = 0, prev_cp = 0, base_cp = 0;
  int seq_mn = 0;
#ifdef HAVE_CONFUS
  uint32_t greek_confus_cp = 0;
  bool id_latin = false, id_greek = false, greek_distinct = false;
  uint32_t latin_confus_cp = 0;
#endif
  assert(xid >= 0 && xid <= LAST_XID_E);
#ifndef DISABLE_CHECK_XID
#  if (defined(__GNUC__) && ((__GNUC__ * 100) + __GNUC_MINOR__) >= 460)
  _Static_assert(ARRAY_SIZE(tr31_funcs) == LAST_XID_E + 1,
                 "Invalid tr31_funcs[] size");
#  endif
  func_tr31 *id_start = tr31_funcs[xid].start;
  func_tr31 *id_cont = tr31_funcs[xid].cont;
#endif

  if (unlikely(bufsz <= 0)) {
    ctx->last_cp = 0;
    return U8ID_ERR_XID;
  }
  if (unlikely(!u8ident_next_cp(&s, e, &cp))) {
    ctx->last_cp = 0;
    return U8ID_ERR_ENCODING;
  }

#ifndef DISABLE_CHECK_XID
  if (unlikely(check_tr31 && !u8ident_is_start(cp, id_start))) {
    ctx->last_cp = cp;
    return u8ident_err_xid(cp, xid, restricted);
  }
  // The Allowed set has the combining marks, but without a base they cannot
  // start an identifier. In no profile.
  if (unlikely(xid == ALLOWED && cp >= 0x300 && u8ident_is_MARK(cp))) {
    ctx->last_cp = cp;
    return U8ID_ERR_COMBINE;
  }
#else
  (void)check_tr31;
#endif
  bool has_latin = u8ident_has_script_ctx(SC_Latin, ctx);

  for (;;) {
    const char *scx = NULL; // the Script_Extensions
    bool has_sc, is_mark = false, nonspacing = false;
    // profile 5 only checks the marks with Script_Extensions
    bool mark_rules = restricted;

#ifdef HAVE_CONFUS
    /* allow some latin confusables: 0 1 I ` | U+30, U+31, U+49, U+60, U+7C */
    /* what about: 0x00A0, 0x00AF, 0x00B4, 0x00B5, 0x00B8, 0x00D7, 0x00F6,
     * 0x03BB (λ) */
    if (unlikely(s_u8id_options &
                     (U8ID_WARN_CONFUSABLE | U8ID_ERROR_CONFUSABLE) &&
                 cp > 0x7C)) {
      bool yes = u8ident_is_confusable(cp);
      if (yes) {
        if (s_u8id_options & U8ID_ERROR_CONFUSABLE)
          return U8ID_ERR_CONFUS;
        else if (s_u8id_options & U8ID_WARN_CONFUSABLE)
          ret = U8ID_EOK_WARN_CONFUS;
      }
    }
#endif

    // profile 6 shortcuts: skip all script checks.
    if (profile == U8ID_PROFILE_6 || profile == U8ID_PROFILE_C11_6) {
      if (xid != ALLOWED)
        break;
      scr = (enum u8id_sc)u8ident_get_script(cp);
      goto add;
    }

    scr = (enum u8id_sc)u8ident_get_script(cp);
    // disallow Limited Use scripts
    if (unlikely(scr >= FIRST_LIMITED_USE_SCRIPT)) {
      ctx->last_cp = cp;
      return U8ID_ERR_SCRIPT;
    }
    // disallow bidi formatting
    if (unlikely(!ctx->is_rtl && u8ident_is_bidi(cp))) {
      ctx->last_cp = cp;
      return U8ID_ERR_SCRIPT;
    }

    has_sc = scr != SC_Common && scr != SC_Inherited;
    // check scx on Common or Inherited. ASCII has none.
    // TODO Keep list of possible scripts and reduce them.
    if (!has_sc && cp > 0x7F) {
      const struct scx *this_scx = u8ident_get_scx(cp);
      if (this_scx) {
        // We have 2 Mc cases, and 30 Mn in SCX. No Me. More of them are in SC
        // though.
        const enum u8id_gc gc = (enum u8id_gc)this_scx->gc;
        scx = this_scx->scx;
        nonspacing = gc == GC_Mn || gc == GC_Me;
        is_mark = nonspacing || gc == GC_Mc;
        mark_rules = true;
      }
    }
    // All other marks. There are none below U+300, and none are Latin.
    if (!scx && restricted && cp >= 0x300 && scr != SC_Latin &&
        u8ident_is_MARK(cp)) {
      is_mark = true;
#ifndef DISABLE_CHECK_XID
      nonspacing = u8ident_get_gc(cp) != GC_Mc;
#endif
      if (has_sc) {
        const struct scx *this_scx = u8ident_get_scx(cp);
        if (this_scx)
          scx = this_scx->scx;
      }
    }

    if (is_mark) {
      if (unlikely(mark_rules &&
                   !u8ident_check_mark(cp, nonspacing, scr, scx, basesc,
                                       base_cp, prev_cp, &seq_mn))) {
        ctx->last_cp = cp;
        return U8ID_ERR_COMBINE;
      }
    } else {
      seq_mn = 0;
      base_cp = cp;
    }

    if (!has_sc) {
      // U+30FC KATAKANA-HIRAGANA PROLONGED SOUND MARK, and its halfwidth
      // form, only continue a kana run, not a Latin one.
      // This is the only context dependent Lm case. All others are
      // Combining Marks.
      if (unlikely((cp == 0x30FC || cp == 0xFF70) && restricted &&
                   basesc != SC_Hiragana && basesc != SC_Katakana)) {
        ctx->last_cp = cp;
        return U8ID_ERR_SCRIPTS;
      }
      // Single Script: one of its Script_Extensions must be this script
      if (unlikely(scx && profile == U8ID_PROFILE_2 && ctx->count)) {
        const char *x = scx;
        while (*x && !u8ident_has_script_ctx((uint8_t)*x, ctx))
          x++;
        if (!*x) {
          ctx->last_cp = cp;
          return U8ID_ERR_SCRIPTS;
        }
      }
      goto next; // Common and Inherited mix with all scripts
    }
    if (!restricted) // profile 5
      goto add;

    // A new script: may it be mixed with the scripts seen before? Latin is
    // compatible with most.
    if (scr == SC_Latin ? !has_latin : !u8ident_has_script_ctx(scr, ctx)) {
      enum u8id_errors err = u8ident_check_mix(ctx, scr, profile);
#ifdef HAVE_CONFUS
      if (err == U8ID_EOK && scr == SC_Latin && ctx->has_greek_confus)
        err = U8ID_ERR_CONFUS;
#endif
      if (unlikely(err != U8ID_EOK)) {
        ctx->last_cp = cp;
#ifdef HAVE_CONFUS
        if (err == U8ID_ERR_CONFUS && greek_confus_cp)
          ctx->last_cp = greek_confus_cp;
#endif
        return err;
      }
      u8ident_add_script_ctx(scr, ctx);
      if (scr == SC_Latin)
        has_latin = true;
    }
#ifdef HAVE_CONFUS
    // TR39_4: some Greek may mix with Latin, only not the confusables. They
    // are judged at the end of the identifier.
    if (profile == U8ID_PROFILE_TR39_4) {
      if (scr == SC_Greek) {
        id_greek = true;
        if (u8ident_is_greek_latin_confus(cp)) {
          if (!greek_confus_cp)
            greek_confus_cp = cp;
        } else if (u8ident_is_greek_distinct(cp))
          greek_distinct = true;
      } else if (scr == SC_Latin) {
        id_latin = true;
        if (!latin_confus_cp && u8ident_is_latin_greek_confus(cp))
          latin_confus_cp = cp;
      }
    }
#endif
    if (!is_mark)
      basesc = scr;
    goto next;

  add: // all scripts are allowed
    if (!u8ident_has_script_ctx(scr, ctx))
      u8ident_add_script_ctx(scr, ctx);
    if (!is_mark)
      basesc = scr;

  next:
    prev_cp = cp;
    if (s >= e || !*s)
      break;
    if (unlikely(!u8ident_next_cp(&s, e, &cp))) {
      ctx->last_cp = 0;
      return U8ID_ERR_ENCODING;
    }
#ifndef DISABLE_CHECK_XID
    // hardcode cont also? not yet
    if (unlikely(check_tr31 && !(*id_cont)(cp) && !(*id_start)(cp))) {
      ctx->last_cp = cp;
      return u8ident_err_xid(cp, xid, restricted);
    }
    if ((s >= e || !*s) && u8ident_is_MEDIAL(cp)) {
      ctx->last_cp = cp;
      return U8ID_ERR_XID;
    }
#endif
  }
#ifdef HAVE_CONFUS
  // A Greek letter which looks like a Latin one is confusable, if its
  // identifier has a Latin letter, or no Greek letter without a Latin
  // look-alike: ο and xο, but not λόγος.
  if (greek_confus_cp && (id_latin || !greek_distinct)) {
    if (has_latin) {
      ctx->last_cp = greek_confus_cp;
      return U8ID_ERR_CONFUS;
    }
    ctx->has_greek_confus = 1; // for a later Latin
  }
  // And a Latin letter which looks like a Greek one, in an identifier with
  // Greek letters: Δo
  if (latin_confus_cp && id_greek) {
    ctx->last_cp = latin_confus_cp;
    return U8ID_ERR_CONFUS;
  }
#endif
  return ret;
}

/* Checks the normalized identifier. Only the scripts of a valid identifier
   are remembered in the context: the scripts of a rejected one are kept for
   `u8ident_existing_scripts` only, until the next check. */
static enum u8id_errors u8ident_check_ctx(const char *buf, const int bufsz,
                                          const bool check_tr31) {
  struct ctx_t *ctx = u8ident_ctx();
  enum u8id_errors ret;
  u8ident_begin_ctx(ctx);
  ret = u8ident_check_buf_impl(ctx, buf, bufsz, check_tr31);
  if (ret < 0)
    ctx->is_failed = 1;
  return ret;
}

#if U8ID_TR31 == 3 && defined NO_UNITR39
/* Without the TR39 lists there is no normalization */
static bool u8ident_need_normalize(const char *buf, const int bufsz) {
  (void)buf;
  (void)bufsz;
  return false;
}
#elif U8ID_TR31 == 3 /* TR39: normalized with its lists, in u8idscr.c */
#  define u8ident_need_normalize u8ident_tr39_need_normalize
#else
/* Has the identifier characters which are not, or maybe not normalized?
   Or marks which are not sorted by their Canonical_Combining_Class: they
   are reordered in all forms, also if they do not compose. */
static bool u8ident_need_normalize(const char *buf, const int bufsz) {
  char *s = (char *)buf;
  const char *e = &buf[bufsz];
  uint32_t cp;
  uint8_t prev_ccc = 0;
  while (s < e && *s) {
    uint8_t ccc;
    if ((unsigned char)*s < 0x80) {
      s++; // ASCII is normalized in all forms
      prev_ccc = 0;
      continue;
    }
    if (!u8ident_next_cp(&s, e, &cp))
      return false; // ill-formed, rejected by the check
    if (u8ident_maybe_normalized(cp))
      return true;
    ccc = cp < 0x300 ? 0 : u8ident_ccc(cp);
    if (ccc && ccc < prev_ccc)
      return true;
    prev_ccc = ccc;
  }
  return false;
}
#endif

/* Canonically equivalent identifiers are the same identifier: all checks
   are done with the normalized form. Only its characters must be in the
   TR31 set before the normalization too. And after it, if the normalization
   composes characters: not their decompositions with NFD, NFKD and FCD. */
static enum u8id_errors u8ident_check_norm(const char *buf, const int bufsz,
                                           char **outnorm) {
  if (unlikely(u8ident_need_normalize(buf, bufsz))) {
    enum u8id_errors ret;
    const unsigned maxlen = s_maxlen;
    char stack[128];
    char *src, *heap = NULL;
    const char *norm = NULL;
    size_t srclen = 0;
#  ifndef DISABLE_CHECK_XID
    ret = u8ident_check_xid(buf, bufsz);
    if (ret < 0)
      return ret;
#  endif
    // the normalization needs a NUL-terminated string
    src = (size_t)bufsz < sizeof(stack) ? stack : (char *)malloc(bufsz + 1);
    if (src) {
      memcpy(src, buf, bufsz);
      src[bufsz] = '\0';
      srclen = strlen(src);
#if U8ID_TR31 != 3 /* != TR39 */
      // No caller-visible normalized string needed: avoid the heap
      // allocation via the static-buffer variant.
      if (!outnorm)
        norm = u8ident_normalize_static(src, (int)srclen);
#endif
      if (!norm) {
        s_maxlen = UINT_MAX; // also if longer than the maxlength
        norm = heap = u8ident_normalize(src, (int)srclen);
        s_maxlen = maxlen;
      }
      if (src != stack)
        free(src);
    }
    if (norm) {
      const size_t len = strlen(norm);
      const bool changed = len != srclen || memcmp(norm, buf, len) != 0;
      const bool composed = s_u8id_norm == U8ID_NFC ||
                            s_u8id_norm == U8ID_NFKC || s_u8id_norm == U8ID_FCC;
      ret = u8ident_check_ctx(norm, (int)len, composed);
      if (ret >= 0) {
        if (changed) {
          u8ident_ctx()->last_cp = 0;
          ret = (enum u8id_errors)(ret | U8ID_EOK_NORM);
        }
        if (outnorm) {
          *outnorm = heap;
          heap = NULL;
        }
      }
      free(heap);
      return ret;
    }
    // cannot be normalized
    if (outnorm)
      *outnorm = NULL;
    ret = u8ident_check_ctx(buf, bufsz, true);
    return ret < 0 ? ret : (enum u8id_errors)(ret | U8ID_EOK_NORM);
  }
  return u8ident_check_ctx(buf, bufsz, true);
}

/* Two variants to check if this identifier is valid. The second avoids
   a strlen call.
*/
U8ID_EXTERN enum u8id_errors u8ident_check_buf(const char *buf, const int bufsz,
                                          char **outnorm) {
#if U8ID_TR31 != 3 /* != TR39: FOLDCASE not supported in the TR39 amalgam */
  if (unlikely(s_u8id_options & U8ID_FOLDCASE)) {
    char *folded = u8ident_casefold(buf, bufsz);
    if (!folded)
      return U8ID_ERR_ENCODING;
    const int flen = (int)strlen(folded);
    const bool changed =
        flen != bufsz || memcmp(folded, buf, (size_t)bufsz) != 0;
    enum u8id_errors ret = u8ident_check_norm(folded, flen, outnorm);
    if (ret >= 0 && changed) {
      ret = (enum u8id_errors)(ret | U8ID_EOK_NORM);
      if (outnorm && !*outnorm) {
        // impl's own normalization was a no-op (folded was already in
        // the target normal form): the case-folded string itself is
        // the normalized result, transfer ownership to the caller.
        *outnorm = folded;
        return ret;
      }
    }
    free(folded);
    return ret;
  }
#endif
  return u8ident_check_norm(buf, bufsz, outnorm);
}

U8ID_EXTERN enum u8id_errors u8ident_check(const uint8_t *string, char **outnorm) {
  return u8ident_check_buf((char *)string, strlen((char *)string), outnorm);
}

#define ERR_NOSPACE -2

/* The other primitive variant without mixed-sripts checks. */
U8ID_EXTERN enum u8id_errors u8ident_check_confusables(const char *buf,
                                                  const int bufsz) {
#ifndef HAVE_CONFUS
  (void)buf;
  (void)bufsz;
  fprintf(stderr,
          "Unsupported u8ident_check_confusables(), need --enable-confus\n");
  return -1;
#else
  int ret = U8ID_EOK;
  struct ctx_t *ctx = u8ident_ctx();
  char *nfc = NULL;
  char *found;

  if (!bufsz)
    return U8ID_EOK;
  if (!ctx->htab) {
    ctx->htab = new_htab(16);
    ctx->htab1 = new_htab(16);
  } else {
    if (find_htab(ctx->htab, buf)) { // already handled
      // fprintf(stderr, "already seen %s\n", buf);
      return U8ID_EOK;
    }
  }

  // convert to NFC
  enum u8id_norm norm = s_u8id_norm;
  s_u8id_norm = U8ID_NFC;
  nfc = u8ident_normalize(buf, bufsz);
  if (!nfc)
    return U8ID_EOK_NORM;
  {
    char *s = (char *)buf;
    const char *e = &buf[bufsz];
    // lookup the codepoints in confusables
    bool found_gperf = false;
    size_t nfcsz = bufsz * 2;
    char *confus = calloc(nfcsz, 1);
    do {
      char *os = s;
      uint32_t cp = dec_utf8(&s);
      char tostr[6];
      snprintf(tostr, 6, "%05X", cp);
      const struct confus_gperf *gperf = in_word_set(tostr, 5);
      if (gperf) {
        size_t l = strlen(confus) + strlen(gperf->u8nfc);
        if (l > nfcsz) {
          confus = realloc(confus, l);
          nfcsz = l;
        }
        strcat(confus, gperf->u8nfc);
        found_gperf = true;
      } else {
        strncat(confus, os, s - os);
      }
    } while (s <= e);
    if (found_gperf) {
      free(nfc);
      nfc = u8ident_normalize(confus, strlen(confus));
      // fprintf(stderr, "confus: nfc %s (%s) -> %s\n", buf, confus, nfc);
    }
    free(confus);
  }
  s_u8id_norm = norm;

  add_htab(ctx->htab, buf, nfc);
  if ((found = find_htab(ctx->htab1, nfc))) {
    // fprintf(stderr, "found confus %s -> %s\n", buf, found);
    //  add the result for diagnostics
    int diff = strcmp(found, buf);
    if (diff < 0 && -diff < bufsz)
      ctx->last_cp = nfc[-diff];
    else if (diff < bufsz)
      ctx->last_cp = nfc[diff];
    free(nfc);
    return U8ID_ERR_CONFUS;
  } else {
    // fprintf(stderr, "first use of %s -> %s\n", nfc, buf);
    add_htab(ctx->htab1, nfc, buf); // first use
  }
  free(nfc);
  return ret;
#endif
}
