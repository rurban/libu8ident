/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021, 2022 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
*/
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include "u8id_private.h"
#include <u8ident.h>
#include "u8idscr.h"
#include "mark.h"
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
  u8ident_free(); // clear and reset the ctx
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

/* check if the script sc is in the SCX list */
bool in_SCX(const enum u8id_sc scr, const char *scx) {
  unsigned char *x = (unsigned char *)scx;
  while (*x) {
    if (*x == (unsigned char)scr)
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
bool nsm_check(const uint32_t base_cp, const uint32_t cp) {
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

#if U8ID_TR31 == 3 /* TR39: provide dec_utf8 and u8ident_normalize inline */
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

U8ID_EXTERN char *u8ident_normalize(const char *src, int srcsz) {
  char *dest = malloc(srcsz + 1);
  if (dest) {
    memcpy(dest, src, srcsz);
    dest[srcsz] = '\0';
  }
  return dest;
}
#endif /* U8ID_TR31 == 3 */

/* Latin is about to be added to a context which already has other scripts.
   Apply the same mixed-script rules as when adding those scripts after
   Latin, so that the result does not depend on the order of the scripts
   ("xаbc" vs "аbcx"). Only reached with profiles 2, 3, 4 and TR39_4.
   GREEK_CONFUS_CP is a Greek codepoint confusable with Latin seen before. */
static enum u8id_errors u8ident_check_latin_after(const struct ctx_t *ctx,
                                                  uint32_t greek_confus_cp) {
  const uint8_t *u8p = (ctx->count > 8) ? ctx->u8p : ctx->scr8;
  int other = 0;
  // A compile-time U8ID_PROFILE overrides the runtime profile.
#ifdef U8ID_PROFILE
  const enum u8id_profile s_u8id_profile = (enum u8id_profile)U8ID_PROFILE;
#endif
  if (s_u8id_profile >= U8ID_PROFILE_5 &&
      s_u8id_profile != U8ID_PROFILE_TR39_4)
    return U8ID_EOK;
  for (int i = 0; i < ctx->count; i++) {
    switch (u8p[i]) {
    case SC_Bopomofo:
    case SC_Han:
    case SC_Hiragana:
    case SC_Katakana:
      // allowed CJK combinations with Latin
      if (s_u8id_profile == U8ID_PROFILE_2)
        return U8ID_ERR_SCRIPTS;
      break;
    case SC_Cyrillic:
      return U8ID_ERR_SCRIPTS;
    case SC_Greek:
      if (s_u8id_profile != U8ID_PROFILE_TR39_4)
        return U8ID_ERR_SCRIPTS;
      if (greek_confus_cp)
        return U8ID_ERR_CONFUS;
      other++;
      break;
    default:
      if (s_u8id_profile == U8ID_PROFILE_2 ||
          s_u8id_profile == U8ID_PROFILE_3)
        return U8ID_ERR_SCRIPTS;
      other++;
    }
  }
  // Latin with not more than one other
  return other > 1 ? U8ID_ERR_SCRIPTS : U8ID_EOK;
}

/* Two variants to check if this identifier is valid. The second avoids
   a strlen call.
*/
static enum u8id_errors u8ident_check_buf_impl(const char *buf, const int bufsz,
                                          char **outnorm) {
  int ret = U8ID_EOK;
  char *s = (char *)buf;
  const char *e = (char *)&buf[bufsz];
#if U8ID_TR31 != 3 /* != TR39 */
  bool need_normalize = false;
#endif
  struct ctx_t *ctx = u8ident_ctx();
  enum u8id_sc scr;
  enum u8id_sc basesc = SC_Unknown;
  const unsigned xid_mask = s_u8id_options & U8ID_TR31_MASK;
  // default to XID (0)
  const enum xid_e xid = xid_mask > 64 ? xid_mask - 64 : XID;
#if U8ID_TR31 == 3 /* TR39 */
  (void)outnorm;
#endif
  char *scx = NULL;
  assert(xid >= 0 && xid <= LAST_XID_E);
#ifndef DISABLE_CHECK_XID
#  if (defined(__GNUC__) && ((__GNUC__ * 100) + __GNUC_MINOR__) >= 460)
  _Static_assert(ARRAY_SIZE(tr31_funcs) == LAST_XID_E + 1,
                 "Invalid tr31_funcs[] size");
#  endif
#endif
  uint32_t prev_cp = 0, base_cp = 0, greek_confus_cp = 0;
  int seq_mn = 0;
  uint32_t cp = dec_utf8(&s);

#ifndef DISABLE_CHECK_XID
  func_tr31 *id_start = tr31_funcs[xid].start;
  func_tr31 *id_cont = tr31_funcs[xid].cont;
  // hardcoded TR31 funcs via static functions (inlinable)
  if
#  if !defined U8ID_TR31
      (unlikely(!(*id_start)(cp)))
#  elif U8ID_TR31 == ALLOWED
      (unlikely(!isALLOWED_start(cp)))
#  elif U8ID_TR31 == ASCII
      (unlikely(!isASCII_start(cp)))
#  elif U8ID_TR31 == TR39
      (unlikely(!isTR39_start(cp)))
#  elif U8ID_TR31 == C23
      (unlikely(!isC23_start(cp)))
#  elif U8ID_TR31 == C11
      (unlikely(!isC11_start(cp)))
#  elif U8ID_TR31 == XID
      (unlikely(!isXID_start(cp)))
#  elif U8ID_TR31 == ID
      (unlikely(!isID_start(cp)))
#  elif U8ID_TR31 == ALLUTF8
      (unlikely(!isALLUTF8_start(cp)))
#  else
      (unlikely(!(*id_start)(cp)))
#  endif
  {
    ctx->last_cp = cp;
    return U8ID_ERR_XID;
  }
#endif
  bool has_latin = u8ident_has_script_ctx(SC_Latin, ctx);

  do {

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
    // when we need TR31 checks.
    // advance to normalize checks
#if defined U8ID_PROFILE && (U8ID_PROFILE == 6 || U8ID_PROFILE == C11_6) &&    \
    defined(DISABLE_CHECK_XID)
#if U8ID_TR31 != 3 /* != TR39 */
    need_normalize = true;
#endif
    // if (scr != SC_Common && scr != SC_Inherited)
    //   basesc = scr;
    goto norm;
#elif defined U8ID_PROFILE && U8ID_PROFILE != 6 && U8ID_PROFILE != C11_6
#else
    if (s_u8id_profile == U8ID_PROFILE_6 ||
        s_u8id_profile == U8ID_PROFILE_C11_6) {
#if U8ID_TR31 != 3 /* != TR39 */
      need_normalize = true;
#endif
      if (!((s_u8id_options & U8ID_TR31_MASK) == U8ID_TR31_ALLOWED))
        goto norm;
      else {
        scr = (enum u8id_sc)u8ident_get_script(cp);
        goto ok;
      }
    }
#endif

    scr = (enum u8id_sc)u8ident_get_script(cp);
    // disallow Limited Use scripts
    if (unlikely(scr >= FIRST_LIMITED_USE_SCRIPT &&
                 s_u8id_profile != U8ID_PROFILE_6 &&
                 s_u8id_profile != U8ID_PROFILE_C11_6)) {
      ctx->last_cp = cp;
      return U8ID_ERR_SCRIPT;
    }
    // disallow bidi formatting
    if (unlikely(!ctx->is_rtl && u8ident_is_bidi(cp))) {
      ctx->last_cp = cp;
      return U8ID_ERR_SCRIPT;
    }
#if U8ID_TR31 != 3 /* != TR39 */
    if (!need_normalize) {
      need_normalize = u8ident_maybe_normalized(cp);
    }
#endif

    bool is_new = false;
    // check scx on Common or Inherited.
    // TODO Keep list of possible scripts and reduce them.
    if (scr == SC_Common || scr == SC_Inherited) {
      // Almost everybody may mix with latin
      const struct scx *this_scx = u8ident_get_scx(cp);
      if (this_scx) {
        scx = (char *)this_scx->scx;
        const enum u8id_gc gc = (const enum u8id_gc)this_scx->gc;
        int n = 0;
        if (ctx->count && (s_u8id_profile < 5 || s_u8id_profile == TR39_4)) {
          // Special-case for runs: only after japanese.
          // This is the only context dependent Lm case.
          // All others are Combining Marks.
          if (!ctx->is_japanese &&
              ((cp >= 0x30FC && cp <= 0x30FE) || cp == 0xFF70)) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          }
          if (!has_latin) { // 6 cases for Hira Kana
            if (strEQc(scx, "\x11\x12") && !ctx->is_japanese) {
              ctx->last_cp = cp;
              return U8ID_ERR_SCRIPTS;
            }
            // any cfk, also 6 cases for Bopo Hang Hani Hira Kana
            if (strEQc(scx, "\x06\x0e\x0f\x11\x12") && !ctx->is_japanese &&
                !ctx->has_han && !ctx->is_korean) {
              ctx->last_cp = cp;
              return U8ID_ERR_SCRIPTS;
            }
          }
        }
        // We have 2 Mc cases, and 30 Mn in SCX. No Me. More of them are in SC
        // though.
        if (gc == GC_Mn || gc == GC_Mc) {
          if (!ctx->count || basesc == SC_Unknown) {
            // Disallow combiners without any base char (which does have a
            // script) This catches only a mark as very first char. We check the
            // base char for runs at ok:
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (!in_SCX(basesc, this_scx->scx)) {
            // Check combiners against basesc
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (cp == prev_cp) {
            // TR39#5.4 "Forbid sequences of the same nonspacing mark"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (gc == GC_Mn && ++seq_mn > 4) {
            // TR39#5.4 "Forbid sequences of more than 4 nonspacing marks (gc=Mn
            // or gc=Me)"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (!nsm_check(base_cp, cp)) {
            // TR39#5.5 "Forbid sequences of base character + nonspacing mark
            // that look the same as or confusingly similar to the base
            // character alone"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          }
        } else { // not Mn|Mc
          seq_mn = 0;
        }
        char *x = scx;
        while (*x) {
          bool has = u8ident_has_script_ctx(*x, ctx);
          n += has ? 1 : 0;
          x++;
        }
        /* We have SCX and none of the SCX occured yet.
           So we have a new one.
           We dont know which yet, but we can set is_new. */
        if (!n) {
          is_new = true;
          // scx = (char *)this_scx->scx; // for errors
        }
      }
    } else {
      base_cp = cp;
    }

#if defined U8ID_PROFILE && U8ID_PROFILE == 5
    goto ok;
#elif defined U8ID_PROFILE && U8ID_PROFILE != 5
#else
    if (s_u8id_profile == U8ID_PROFILE_5)
      goto ok;
#endif

    // Latin is compatible with most, but check the scripts seen before.
    if (likely(scr == SC_Latin)) {
      if (!u8ident_has_script_ctx(scr, ctx)) {
        if (ctx->count) {
          const enum u8id_errors err =
              u8ident_check_latin_after(ctx, greek_confus_cp);
          if (unlikely(err != U8ID_EOK)) {
            ctx->last_cp = err == U8ID_ERR_CONFUS ? greek_confus_cp : cp;
            return err;
          }
        }
        has_latin = true;
        u8ident_add_script_ctx(scr, ctx);
      }
      basesc = scr;
      goto next;
    }

#ifdef HAVE_CONFUS
    // remember a Latin confusable Greek for a later Latin
    if (scr == SC_Greek && !has_latin && !greek_confus_cp &&
        s_u8id_profile == U8ID_PROFILE_TR39_4 &&
        u8ident_is_greek_latin_confus(cp))
      greek_confus_cp = cp;
#endif
    // if not already have it, add it. EXCLUDED_SCRIPT must already exist
    if (!is_new && !(scr == SC_Common || scr == SC_Inherited))
      is_new = !u8ident_has_script_ctx(scr, ctx);
    if (is_new) {
      // if Limited Use it must have been already manually added
      if (unlikely(scr >= FIRST_LIMITED_USE_SCRIPT &&
                   (s_u8id_profile < U8ID_PROFILE_5 ||
                    s_u8id_profile == U8ID_PROFILE_TR39_4))) {
        ctx->last_cp = cp;
        return U8ID_ERR_SCRIPT;
      }
      // allowed is only one, unless it is an allowed combination
      if (ctx->count) {
#if !defined U8ID_PROFILE || U8ID_PROFILE != 2
        if (s_u8id_profile == U8ID_PROFILE_2)
#endif
        { // single script only
          ctx->last_cp = cp;
          return U8ID_ERR_SCRIPTS;
        }
        // check allowed CJK combinations
        if (scr == SC_Bopomofo) {
          if (unlikely(!ctx->has_han && !has_latin)) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          } else
            goto ok;
        } else if (scr == SC_Han) {
          if (unlikely(!(ctx->is_chinese || ctx->is_japanese ||
                         ctx->is_korean || has_latin))) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          } else
            goto ok;
        } else if (scr == SC_Katakana || scr == SC_Hiragana) {
          if (unlikely(!(ctx->is_japanese || ctx->has_han || has_latin))) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          } else
            goto ok;
        } else if (scr == SC_Common || scr == SC_Inherited) {
          // may we now collapse it?
          goto ok;
        }
        // and disallow all other combinations
#if !defined U8ID_PROFILE || U8ID_PROFILE == 3
        else if (s_u8id_profile == U8ID_PROFILE_3) {
          ctx->last_cp = cp;
          return U8ID_ERR_SCRIPTS;
        }
#endif
#if !defined U8ID_PROFILE || U8ID_PROFILE == TR39_4
        else if (s_u8id_profile == U8ID_PROFILE_TR39_4) {
          if (ctx->count >= 2 || scr == SC_Cyrillic) { // not more than 2
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          }
          // some Greek may mix with Latin
          if (scr == SC_Greek && has_latin) {
            assert(s_u8id_profile == U8ID_PROFILE_TR39_4);
            // only not confusables
#ifdef HAVE_CONFUS
            if (u8ident_is_greek_latin_confus(cp)) {
              ctx->last_cp = cp;
              return U8ID_ERR_CONFUS;
            }
#endif
            goto ok;
          }
          // any other Recommended script only together with Latin
          if (!has_latin) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          }
        }
#endif
        // PROFILE_4: allow adding any Recommended to Latin,
        // but not Greek nor Cyrillic.
        // the only remaining profile
#if !defined U8ID_PROFILE || U8ID_PROFILE == 4
        else if (!has_latin || scr == SC_Greek || scr == SC_Cyrillic) {
          assert(s_u8id_profile == U8ID_PROFILE_4);
          ctx->last_cp = cp;
          return U8ID_ERR_SCRIPTS;
        } else {
          assert(s_u8id_profile == U8ID_PROFILE_4);
          // but not Latin with more than 2
          if (ctx->count >= 2) {
            ctx->last_cp = cp;
            return U8ID_ERR_SCRIPTS;
          }
        }
#endif
      }
    ok:
      basesc = scr;
      if (!u8ident_has_script_ctx(scr, ctx))
        u8ident_add_script_ctx(scr, ctx);
      // not is new, but still a possible greek confusable
#ifdef HAVE_CONFUS
    } else if (s_u8id_profile == U8ID_PROFILE_TR39_4 && scr == SC_Greek &&
               has_latin && u8ident_is_greek_latin_confus(cp)) {
      ctx->last_cp = cp;
      return U8ID_ERR_CONFUS;
#endif
    } else if (scr != SC_Common && scr != SC_Inherited) {
      basesc = scr;
      base_cp = cp;
    } else {
      // Check illegal runs.
      // is_MARK(cp) is too slow, and we need the full GC for all cases
#ifndef DISABLE_CHECK_XID
#  if !defined U8ID_PROFILE
      if (s_u8id_profile < 5 || s_u8id_profile == U8ID_PROFILE_TR39_4)
#  elif (U8ID_PROFILE < 5 || U8ID_PROFILE == TR39_4)
      if (1)
#  else
      if (0)
#  endif
      {
        const enum u8id_gc gc = u8ident_get_gc(cp);
        if (gc == GC_Mn || gc == GC_Me) {
          if (cp == prev_cp) {
            // TR39#5.4 "Forbid sequences of the same nonspacing mark"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (++seq_mn > 4) {
            // TR39#5.4 "Forbid sequences of more than 4 nonspacing marks (gc=Mn
            // or gc=Me)"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          } else if (!nsm_check(base_cp, cp)) {
            // TR39#5.5 "Forbid sequences of base character + nonspacing mark
            // that look the same as or confusingly similar to the base
            // character alone"
            ctx->last_cp = cp;
            return U8ID_ERR_COMBINE;
          }
        }
        // Allow Sm as first
        if (basesc == SC_Unknown &&
            (gc == GC_Mn || gc == GC_Me || gc == GC_Mc)) {
          // Disallow combiners without any base char (which do have a script)
          ctx->last_cp = cp;
          return U8ID_ERR_COMBINE;
        }
      }
#endif
    }

  next:
    prev_cp = cp;
    cp = dec_utf8(&s);
#ifndef DISABLE_CHECK_XID
    if (likely(s <= e && cp != 0)) {
      // hardcode cont also? not yet
      if (unlikely(!(*id_cont)(cp) && !(*id_start)(cp))) {
        ctx->last_cp = cp;
        return U8ID_ERR_XID;
      }
      if (s == e && u8ident_is_MEDIAL(cp)) {
        ctx->last_cp = cp;
        return U8ID_ERR_XID;
      }
    }
#endif
  } while (s <= e);

#if !defined U8ID_PROFILE || U8ID_PROFILE == 6 || U8ID_PROFILE == C11_6
norm:
#endif
#if U8ID_TR31 != 3 /* != TR39 */
  if (need_normalize) {
    if (outnorm) {
      char *norm = u8ident_normalize((char *)buf, bufsz);
      if (!norm || strcmp(norm, buf)) {
        ctx->last_cp = 0;
        ret = U8ID_EOK_NORM | ret;
      }
      *outnorm = norm;
    } else {
      // No caller-visible normalized string needed: avoid heap
      // allocation entirely via the static-buffer variant, falling
      // back to the heap-allocating path only if the input doesn't
      // fit the static buffer.
      const char *norm = u8ident_normalize_static((char *)buf, bufsz);
      if (norm) {
        if (strcmp(norm, buf)) {
          ctx->last_cp = 0;
          ret = U8ID_EOK_NORM | ret;
        }
      } else {
        char *heap_norm = u8ident_normalize((char *)buf, bufsz);
        if (!heap_norm || strcmp(heap_norm, buf)) {
          ctx->last_cp = 0;
          ret = U8ID_EOK_NORM | ret;
        }
        free(heap_norm);
      }
    }
  }
#endif
  return ret;
}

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
    enum u8id_errors ret = u8ident_check_buf_impl(folded, flen, outnorm);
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
  return u8ident_check_buf_impl(buf, bufsz, outnorm);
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
