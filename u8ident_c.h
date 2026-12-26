/* libu8ident - C compiler integration header.
   Copyright 2022,2025 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Simplified public API for the TR39 profile (libu8ident_c).
   No private headers needed — just include this and link.
*/
#ifndef _U8IDENT_C_H
#define _U8IDENT_C_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __GNUC__
#  define U8ID_UNLIKELY(expr) __builtin_expect(!!(expr), 0)
#  define U8ID_LIKELY(expr)   __builtin_expect(!!(expr), 1)
#else
#  define U8ID_UNLIKELY(expr) (expr)
#  define U8ID_LIKELY(expr)   (expr)
#endif

#define U8ID_TR31 3
#define U8ID_CTX_TRESH 5
#define U8ID_SCR_TRESH 8

#define unlikely U8ID_UNLIKELY
#define likely   U8ID_LIKELY

typedef unsigned u8id_ctx_t;

enum u8id_profile {
  U8ID_PROFILE_1 = 1,
  U8ID_PROFILE_TR39_4 = 8,
};

enum u8id_norm {
  U8ID_NFC = 0,
};

enum u8id_errors {
  U8ID_ERR_CONFUS = -6,
  U8ID_ERR_COMBINE = -5,
  U8ID_ERR_ENCODING = -4,
  U8ID_ERR_SCRIPTS = -3,
  U8ID_ERR_SCRIPT = -2,
  U8ID_ERR_XID = -1,
  U8ID_EOK = 0,
  U8ID_EOK_NORM = 1, /* valid, but not in NFC: see outnorm */
  U8ID_EOK_WARN_CONFUS = 2,
  U8ID_EOK_NORM_WARN_CONFUS = 3,
};

#ifndef U8ID_SC_ENUM
#define U8ID_SC_ENUM
/* The Recommended scripts, the only ones allowed with TR39. The excluded
   and limited-use scripts follow from FIRST_EXCLUDED_SCRIPT on, see
   u8ident_script_name(). */
enum u8id_sc {
#define FIRST_RECOMMENDED_SCRIPT 0
  SC_Common     = 0,
  SC_Inherited  = 1,
  SC_Latin      = 2,
  SC_Arabic     = 3,
  SC_Armenian   = 4,
  SC_Bengali    = 5,
  SC_Bopomofo   = 6,
  SC_Cyrillic   = 7,
  SC_Devanagari = 8,
  SC_Ethiopic   = 9,
  SC_Georgian   = 10,
  SC_Greek      = 11,
  SC_Gujarati   = 12,
  SC_Gurmukhi   = 13,
  SC_Hangul     = 14,
  SC_Han        = 15,
  SC_Hebrew     = 16,
  SC_Hiragana   = 17,
  SC_Katakana   = 18,
  SC_Kannada    = 19,
  SC_Khmer      = 20,
  SC_Lao        = 21,
  SC_Malayalam  = 22,
  SC_Myanmar    = 23,
  SC_Oriya      = 24,
  SC_Sinhala    = 25,
  SC_Tamil      = 26,
  SC_Telugu     = 27,
  SC_Thaana     = 28,
  SC_Thai       = 29,
  SC_Tibetan    = 30,
#define FIRST_EXCLUDED_SCRIPT 31
};
#endif

/* Opaque: an identifier context, the set of its seen scripts. */
struct ctx_t;

extern int u8ident_init(enum u8id_profile profile, enum u8id_norm norm,
                        unsigned options);
/* maxlength of an identifier. Default: 1024. */
extern void u8ident_set_maxlength(unsigned maxlen);
extern u8id_ctx_t u8ident_new_ctx(void);
extern int u8ident_set_ctx(u8id_ctx_t ctx);
extern u8id_ctx_t u8ident_copy_ctx(void);
extern int u8ident_add_script(uint8_t script);
/* The name as u8ident_script_by_name. -1 if it is unknown or cannot be
   added. */
extern int u8ident_add_script_name(const char *name);
/* The script of the long or short Unicode script name or alias, as
   "Old_Italic", "Ital" or "Qaac" for Coptic. Case, whitespace, '_' and '-'
   are ignored. -1 if unknown or NULL. Short to long name:
   u8ident_script_name(u8ident_script_by_name(name)), NULL if unknown. */
extern int u8ident_script_by_name(const char *name);
extern int u8ident_free_ctx(u8id_ctx_t ctx);
extern void u8ident_free(void);
/* Checks the identifier in its NFC. Errors are < 0.
   If the identifier was not in NFC, as with a decomposed "e\u0301", the
   result is U8ID_EOK_NORM, and *outnorm is its NFC, a fresh string to be
   freed by the caller. Canonically equivalent identifiers are the same
   identifier: use this one as the name. *outnorm is not changed if the
   identifier needed no normalization, so initialize it with NULL. */
extern enum u8id_errors u8ident_check_buf(const char *buf, const int len,
                                           char **outnorm);
extern enum u8id_errors u8ident_check(const uint8_t *string, char **outnorm);
extern uint32_t u8ident_failed_char(const u8id_ctx_t ctx);
extern const char *u8ident_failed_script_name(const u8id_ctx_t ctx);
extern const char *u8ident_existing_scripts(const u8id_ctx_t ctx);
extern uint8_t u8ident_get_script(const uint32_t cp);
extern const char *u8ident_script_name(const int scr);
/* Is the Greek letter cp confusable with a Latin letter? */
extern bool u8ident_is_greek_latin_confus(const uint32_t cp);
/* The NFC of src, a fresh string to be freed by the caller. */
extern char *u8ident_normalize(const char *src, int srcsz);

/* The compiler API, for lexers with their own fast paths. */
/* May cp start or continue a TR39 identifier? Only the character set,
   no script mixing nor marks are checked: use u8ident_check_buf(). */
extern bool isTR39_start(const uint32_t cp);
extern bool isTR39_cont(const uint32_t cp);
/* Is the TR39 identifier not in NFC? Then use u8ident_normalize(). */
extern bool u8ident_tr39_need_normalize(const char *buf, const int len);
/* The current context. */
extern struct ctx_t *u8ident_ctx(void);
/* Before the check of an identifier, which was not done by
   u8ident_check_buf(): forgets the scripts of a rejected one. */
extern void u8ident_begin_ctx(struct ctx_t *ctx);
extern bool u8ident_has_script_ctx(const uint8_t scr, const struct ctx_t *ctx);
/* Adds the script without checking the mix. -1 with Common, Inherited,
   a limited-use script, or out of memory. */
extern int u8ident_add_script_ctx(const uint8_t scr, struct ctx_t *ctx);

#endif /* _U8IDENT_C_H */
