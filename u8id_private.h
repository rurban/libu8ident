#ifndef _U8ID_PRIVATE_H
#define _U8ID_PRIVATE_H

#ifdef HAVE_CONFIG_H
#  include "config.h"
#endif
#include <stddef.h>
#include <stdint.h>
#include <inttypes.h>

#ifndef PERF_TEST
// they are all too slow
#  undef USE_ALLOWED_CROAR
#  undef USE_MARK_CROAR
#  undef USE_NORM_CROAR
#else
#  define USE_ALLOWED_CROAR
#  define USE_MARK_CROAR
#  define USE_NORM_CROAR
#endif

#if __GNUC__ >= 3
#  define _expect(expr, value) __builtin_expect((expr), (value))
#  define INLINE static inline
#else
#  define _expect(expr, value) (expr)
#  define INLINE static
#endif
#ifndef likely
#  define likely(expr) _expect((long)((expr) != 0), 1)
#  define unlikely(expr) _expect((long)((expr) != 0), 0)
#endif

#define ARRAY_SIZE(x) sizeof(x) / sizeof(*x)
#define strEQ(s1, s2) !strcmp((s1), (s2))
#define strEQc(s1, s2) !strcmp((s1), s2 "")

#define NFC 0
#define NFD 1
#define NFKC 2
#define NFKD 3
#define FCD 4
#define FCC 5
#define C11_6 7
#define TR39_4 8

// allowed set of identifiers. TR31 --xid tokenizer options
// we need XID, the default, as first for uninitialized options.
enum xid_e {
  XID, // ID minus NFKC quirks, labelled stable, the default.
  ID,  // all letters, plus numbers, punctuation and marks. With exotic scripts.
  ALLOWED, // TR39 ID with only recommended scripts. Allowed IdentifierStatus.
  TR39,    // practical XID with TR39 security measures, see P2528R1.
  C23,     // XID with NFC requirement from C23 (P1949, N2828).
  C11,     // the stable insecure AltId ranges from the C11 standard, Annex D.
  ALLUTF8, // all > 128, e.g. D, php, nim, crystal.
  ASCII,   // only ASCII letters.
};
#define XID 0
#define ID 1
#define ALLOWED 2
#define TR39 3
#define C23 4
#define C11 5
#define ALLUTF8 6
#define ASCII 7
#define NONE 8
#define FIRST_XID_E XID
#define LAST_XID_E ASCII

#define _XSTR(s) _STR(s)
#define _STR(s) #s
#define CAT(a, b) a##b
#define PASTE(a, b) CAT(a, b)
#define JOIN(prefix, name) PASTE(prefix, PASTE(_, name))

#ifdef U8ID_NORM
#  if U8ID_NORM == NFC
#    define U8ID_NORM_DEFAULT U8ID_NFC
#  elif U8ID_NORM == NFD
#    define U8ID_NORM_DEFAULT U8ID_NFD
#  elif U8ID_NORM == NFKD
#    define U8ID_NORM_DEFAULT U8ID_NFKD
#  elif U8ID_NORM == NFKC
#    define U8ID_NORM_DEFAULT U8ID_NFKC
#  elif U8ID_NORM == FCC
#    define U8ID_NORM_DEFAULT U8ID_FCC
#  elif U8ID_NORM == FCD
#    define U8ID_NORM_DEFAULT U8ID_FCD
#  else
#    error "Invalid U8ID_NORM "_XSTR(U8ID_NORM)
#  endif
#else
#  define U8ID_NORM_DEFAULT U8ID_NFC
#endif

#ifdef U8ID_PROFILE
#  if U8ID_PROFILE == 1
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_1
#  elif U8ID_PROFILE == 2
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_2
#  elif U8ID_PROFILE == 3
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_3
#  elif U8ID_PROFILE == 4
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_4
#  elif U8ID_PROFILE == 5
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_5
#  elif U8ID_PROFILE == 6
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_6
#  elif U8ID_PROFILE == TR39_4
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_TR39_4
#    ifndef U8ID_PROFILE_TR39
#      define U8ID_PROFILE_TR39
#    endif
#  elif U8ID_PROFILE == C11_6
#    define U8ID_PROFILE_DEFAULT U8ID_PROFILE_C11_6
#    define U8ID_PROFILE_C11STD
#  else
#    error "Invalid U8ID_PROFILE "_XSTR(U8ID_PROFILE)
#  endif
#elif defined U8ID_PROFILE_TR39
#  define U8ID_PROFILE_DEFAULT U8ID_PROFILE_TR39_4
#  define U8ID_PROFILE TR39_4
#elif defined U8ID_PROFILE_C11STD
#  define U8ID_PROFILE_DEFAULT U8ID_PROFILE_C11_6
#  define U8ID_PROFILE C11_6
#else
// Moderately Restrictive
#  define U8ID_PROFILE_DEFAULT U8ID_PROFILE_4
#endif

#ifdef DISABLE_U8ID_TR31
#  define DISABLE_CHECK_XID
#  define U8ID_TR31_DEFAULT 0
#  undef U8ID_TR31
#  undef ENABLE_CHECK_XID
#endif
#ifdef U8ID_TR31
// #  pragma message("U8ID_TR31=" _XSTR(U8ID_TR31))
#  if U8ID_TR31 == NONE
#    define DISABLE_CHECK_XID
#    define U8ID_TR31_DEFAULT 0
#  else
#    ifndef ENABLE_CHECK_XID
#      define ENABLE_CHECK_XID
#    endif
#    if U8ID_TR31 == ALLOWED
#      define U8ID_TR31_DEFAULT U8ID_TR31_ALLOWED
#    elif U8ID_TR31 == ASCII
#      define U8ID_TR31_DEFAULT U8ID_TR31_ASCII
#    elif U8ID_TR31 == TR39
#      define U8ID_TR31_DEFAULT U8ID_TR31_TR39
#    elif U8ID_TR31 == ID
#      define U8ID_TR31_DEFAULT U8ID_TR31_ID
#    elif U8ID_TR31 == XID
#      define U8ID_TR31_DEFAULT U8ID_TR31_XID
#    elif U8ID_TR31 == C11
#      define U8ID_TR31_DEFAULT U8ID_TR31_C11
#    elif U8ID_TR31 == C23
#      define U8ID_TR31_DEFAULT U8ID_TR31_C23
#    elif U8ID_TR31 == ALLUTF8
#      define U8ID_TR31_DEFAULT U8ID_TR31_ALLUTF8
#    endif
#  endif
#else
#  define U8ID_TR31_DEFAULT U8ID_TR31_XID
#endif

#if defined U8ID_NORM && (U8ID_NORM != NFC)
#  if (U8ID_TR31 == TR39) || (U8ID_TR31 == C23)
#    error "Invalid U8ID_NORM with U8ID_TR31"
#  endif
#endif

#ifdef HAVE_CONFUS
#include "htable.h"
#endif

#define U8ID_CTX_TRESH 5
#define U8ID_SCR_TRESH 8
struct ctx_t {
  uint8_t count;
  uint8_t has_han : 1;
  uint8_t is_japanese : 1;
  uint8_t is_chinese : 1;
  uint8_t is_korean : 1;
  uint8_t is_rtl : 1; // Hebrew or Arabic
  uint8_t has_greek_confus : 1; // a Greek letter confusable with Latin
  uint8_t is_used : 1;          // not deleted. The default context 0 always is
  uint8_t is_failed : 1; // the last identifier was rejected: forget its scripts
  uint8_t ok_count;      // the scripts before the last identifier
  uint8_t ok_greek_confus : 1;
  uint32_t last_cp;             // only set on errors
  unsigned prev; // the context to return to when this one is deleted
  union {
    uint64_t scr64; // room for 8 scripts
    uint8_t scr8[U8ID_SCR_TRESH];
    // we need more than 8 only with insecure
    // profiles, or when we manually add extra scripts.
    uint8_t *u8p; // or if count > 8
  };
#ifdef HAVE_CONFUS
  struct htable *htab;
  struct htable *htab1;
#endif
};

// clang-format off
#if (defined(__GNUC__) && ((__GNUC__ * 100) + __GNUC_MINOR__) >= 480)
#  define GCC_DIAG_PRAGMA(x) _Pragma (#x)
#  define GCC_DIAG_IGNORE(x)                                                  \
    GCC_DIAG_PRAGMA (GCC diagnostic ignored #x)
#else
#  define GCC_DIAG_IGNORE(w)
#endif

/* Defines U8ID_EXTERN/U8ID_LOCAL: since _U8ID_PRIVATE_H is already
   defined at this point, u8ident.h picks the "inside the library"
   branch (hidden-visibility LOCAL, exported EXTERN). Included here,
   after U8ID_PROFILE_DEFAULT/U8ID_TR31_DEFAULT are resolved above,
   so u8ident.h's own U8ID_PROFILE_DEFAULT fallback doesn't clash
   with this file's profile-specific #define. */
#include <u8ident.h>

/* The compiler API of u8ident_c.h: exported by the libu8ident_c amalgam,
   where mk-tr39-amalgam.pl defines it as U8ID_EXTERN, internal here. */
#define U8ID_C_EXTERN U8ID_LOCAL

U8ID_LOCAL enum u8id_norm u8ident_norm(void);
U8ID_LOCAL enum u8id_profile u8ident_profile(void);
U8ID_LOCAL enum u8id_options u8ident_tr31(void);
U8ID_LOCAL unsigned u8ident_options(void);
U8ID_LOCAL unsigned u8ident_maxlength(void);
U8ID_LOCAL const char *u8ident_errstr(int errcode);
// from u8idnorm.c. Does not validate.
U8ID_LOCAL uint32_t dec_utf8(char **strp);
/* Decodes the next character at *sp, and advances *sp. False if it is not
   well-formed UTF-8 (a lone or missing continuation byte, an overlong
   form, a surrogate, above U+10FFFF), or not complete before e. */
static inline bool u8ident_next_cp(char **sp, const char *e, uint32_t *cp) {
  const unsigned char *s = (const unsigned char *)*sp;
  const unsigned char c = *s;
  uint32_t u;
  int len;
  if (likely(c < 0x80)) {
    *cp = c;
    *sp += 1;
    return true;
  }
  // C0 and C1 are overlong, F5.. above U+10FFFF
  len = c < 0xC2 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF5 ? 4 : 0;
  if (unlikely(!len || len > e - *sp))
    return false;
  u = c & (0xFFU >> (len + 1));
  for (int i = 1; i < len; i++) {
    if (unlikely((s[i] & 0xC0) != 0x80))
      return false;
    u = u << 6 | (s[i] & 0x3F);
  }
  if (unlikely(len == 3 ? u < 0x800 || (u >= 0xD800 && u <= 0xDFFF)
                        : len == 4 && (u < 0x10000 || u > 0x10FFFF)))
    return false;
  *cp = u;
  *sp += len;
  return true;
}
U8ID_LOCAL char *enc_utf8(char *dest, size_t *lenp, const uint32_t cp);
// the Canonical_Combining_Class, from u8idnorm.c
U8ID_LOCAL uint8_t u8ident_ccc(const uint32_t cp);
// simple Unicode case folding for U8ID_FOLDCASE, from u8idnorm.c
// (main library only; not supported in the TR39 amalgam).
U8ID_LOCAL uint32_t u8ident_casefold_cp(uint32_t cp);
U8ID_LOCAL char *u8ident_casefold(const char *src, int srcsz);

#endif // _U8ID_PRIVATE_H
