/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021,2022 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
*/

#ifndef U8IDENT_H
#define U8IDENT_H
#include <stdint.h>
#include <stdbool.h>

#define U8IDENT_VERSION_MAJOR 0
#define U8IDENT_VERSION_MINOR 8
#define U8IDENT_VERSION_PATCH 1
#define U8IDENT_UNICODE_VERSION 18

enum u8id_norm {
  U8ID_NFC = 0,  // the default, shorter canonical composed normalization
  U8ID_NFD = 1,  // the longer, canonical decomposed normalization, as in the
                 // previous Apple HPFS filesystem
  U8ID_NFKC = 2, // the compatibility composed normalization, as in Python 3
  U8ID_NFKD = 3, // the longer compatibility decomposed normalization
  U8ID_FCD = 4,  // the faster variants
  U8ID_FCC = 5
};
enum u8id_profile {
  U8ID_PROFILE_1 = 1,     // ASCII only
  U8ID_PROFILE_2 = 2,     // Single Script only
  U8ID_PROFILE_3 = 3,     // Highly Restrictive
  U8ID_PROFILE_4 = 4,     // Moderately Restrictive
  U8ID_PROFILE_5 = 5,     // Minimally Restrictive
  U8ID_PROFILE_6 = 6,     // Unrestricted
  U8ID_PROFILE_C11_6 = 7, // The C11 std
  // PROFILE_4 + Greek with only Allowed ID's ("TR39")
  U8ID_PROFILE_TR39_4 = 8,
};
enum u8id_options {
  // clang-format off
  // Note: The parser/tokenizer should do that. Without, the checker can be
  // faster.
  // Can be disallowed with --u8id-tr31=NONE, hardcoded with --u8id-tr31=.
  U8ID_TR31_XID = 64, // ID without NFKC quirks, labelled stable, the default
  U8ID_TR31_ID = 65,  // all letters, plus numbers, punctuation and marks. With
                      // exotic scripts.
  U8ID_TR31_ALLOWED = 66, // TR39 ID with only recommended scripts. Allowed IdentifierStatus.
  U8ID_TR31_TR39 = 67, // practical XID with TR39 security measures. see doc/D2528R1.md
  U8ID_TR31_C23 = 68, // XID with NFC from the C23 standard (P1949, N2828).
  U8ID_TR31_C11 = 69, // the stable insecure AltId ranges from the C11 standard, Annex D
  U8ID_TR31_ALLUTF8 = 70, // allow all > 128, e.g. D, php, nim, crystal
  U8ID_TR31_ASCII = 71, // only ASCII letters (as e.g. zig, j. older compilers)
  // room for more tr31 profiles

  U8ID_FOLDCASE = 128, // simple Unicode case fold before check/normalize,
                       // for case-insensitive idents. Main library only,
                       // no-op in the TR39 amalgam (libu8ident_c).
  U8ID_WARN_CONFUSABLE = 256,  // requires -DHAVE_CONFUS
  U8ID_ERROR_CONFUSABLE = 512, // requires -DHAVE_CONFUS
  // clang-format on
};
#define U8ID_TR31_MASK 127
typedef unsigned u8id_ctx_t;

#ifndef U8ID_NORM_DEFAULT
#  define U8ID_NORM_DEFAULT U8ID_NFC
#endif
// libu8ident_c is always TR39_4; its pkg-config Cflags define
// U8ID_PROFILE_DEFAULT=U8ID_PROFILE_TR39_4 to match.
#ifndef U8ID_PROFILE_DEFAULT
#  define U8ID_PROFILE_DEFAULT U8ID_PROFILE_4
#endif

#ifndef _U8ID_PRIVATE_H
// from outside the dll
#  if defined _WIN32 || defined __CYGWIN__
#    define U8ID_EXTERN __declspec(dllimport)
#  else
#    define U8ID_EXTERN extern
#  endif
// #  define U8ID_LOCAL
#else
// inside the dll
#  if defined _WIN32 || defined __CYGWIN__
#    define U8ID_EXTERN __declspec(dllexport)
#    define U8ID_LOCAL
#  elif __GNUC__ >= 4
#    define U8ID_EXTERN __attribute__((visibility("default")))
#    define U8ID_LOCAL __attribute__((visibility("hidden")))
#  else
#    define U8ID_EXTERN
#    define U8ID_LOCAL
#  endif
#endif

/* Initialize the library with a tr39 profile, normalization and bitmask of
   options, which define more performed checks. Recommended is
   `(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, 0)`. return -1 on error, 0 if
   options are valid.
*/
U8ID_EXTERN int u8ident_init(enum u8id_profile, enum u8id_norm, unsigned options);

/* maxlength of an identifier. Default: 1024. Beware that such longs
   identifiers, are not really identifiable anymore, and keep them under 80 or
   even less. Some filesystems do allow now 32K identifiers, which is a glaring
   security hole, waiting to be exploited */
U8ID_EXTERN void u8ident_set_maxlength(unsigned maxlen);

/* Generates a new identifier document/context/directory, which
   initializes a new list of seen scripts. Contexts are optional, by
   default all checks are done in the same context 0. With compilers
   and interpreters a context is a source file, with filesystems a directory,
   with usernames you may choose if you need to support different languages at
   once.
   I cannot think of any such usage, so better avoid contexts with usernames to
   avoid mixups. */
U8ID_EXTERN u8id_ctx_t u8ident_new_ctx(void);

/* Changes to the context previously generated with `u8ident_new_ctx`, or
   with 0 to the default context. All other contexts are kept.
   Returns -1 if there is no such context. */
U8ID_EXTERN int u8ident_set_ctx(u8id_ctx_t ctx);

/* Optionally adds a script to the context, if it's known or declared
   beforehand. Such as `use utf8 "Greek";` in cperl.

   All http://www.unicode.org/reports/tr31/#Table_Recommended_Scripts
   need not to be declared beforehand.

   Common Inherited Arabic Armenian Bengali Bopomofo Cyrillic
   Devanagari Ethiopic Georgian Greek Gujarati Gurmukhi Hangul Han Hebrew
   Hiragana Katakana Kannada Khmer Lao Latin Malayalam Myanmar Oriya
   Sinhala Tamil Telugu Thaana Thai Tibetan

   All http://www.unicode.org/reports/tr31/#Table_Limited_Use_Scripts need
   to be or are disallowed by profile:

   Adlam Balinese Bamum Batak Canadian_Aboriginal Chakma Cham Cherokee
   Hanifi_Rohingya Javanese Kayah_Li Lepcha Limbu Lisu Mandaic
   Meetei_Mayek Miao New_Tai_Lue Newa Nko Nyiakeng_Puachue_Hmong Ol_Chiki
   Osage Saurashtra Sundanese Syloti_Nagri Syriac Tai_Le Tai_Tham
   Tai_Viet Tifinagh Vai Wancho Yi Unknown

   All others need to be added with u8ident_add_script_name() or
   u8ident_add_script(). The Limited_Use scripts cannot be added.
   u8ident_add_script_name takes the name as u8ident_script_by_name. Both
   return -1 if the script is unknown or cannot be added, 0 otherwise.
*/
U8ID_EXTERN int u8ident_add_script_name(const char *name);
/* The script of the long or short Unicode script name or alias, as
   "Old_Italic", "Ital" or "Qaac" for Coptic. Case, whitespace, '_' and '-'
   are ignored (UAX44-LM3). -1 if unknown or NULL. A short name converts to the
   long name with u8ident_script_name(u8ident_script_by_name(name)), which
   is NULL if unknown. */
U8ID_EXTERN int u8ident_script_by_name(const char *name);
U8ID_EXTERN int u8ident_add_script(uint8_t script);

U8ID_EXTERN uint8_t u8ident_get_script(const uint32_t cp);
U8ID_EXTERN const char *u8ident_script_name(const int scr);
/* Is the Greek letter cp confusable with a Latin letter? */
U8ID_EXTERN bool u8ident_is_greek_latin_confus(const uint32_t cp);

/* Deletes the context generated with `u8ident_new_ctx`, and only this one.
   Returns -1 if there is no such context. Deleting the current context
   changes to the context in which it was generated, deleting the default
   context 0 forgets its scripts. This is optional, all remaining contexts
   are deleted by `u8ident_free` */
U8ID_EXTERN int u8ident_free_ctx(u8id_ctx_t ctx);
/* Create a deep copy of the current context.  See `u8ident_new_ctx` */
U8ID_EXTERN u8id_ctx_t u8ident_copy_ctx(void);

/* End this library, cleaning up all internal structures. */
U8ID_EXTERN void u8ident_free(void);

/* Normalize a UTF-8 string using the normalization form selected at
   `u8ident_init` (defaults to U8ID_NFC).

   @param src    Input UTF-8 string. Must be NUL-terminated; the
                 normalization routines read it as a C string
                 regardless of `srcsz`.
   @param srcsz  Length of `src` in bytes: pass `strlen(src)`. In the
                 full library this also seeds the internal output
                 buffer, which is doubled (not grown incrementally)
                 on the first attempt; if that doubled size exceeds
                 `u8ident_maxlength()` (default 1024, raise it via
                 `u8ident_set_maxlength()`), normalization fails and
                 NULL is returned. Passing a value larger than
                 `strlen(src)` is therefore not safe -- it is not a
                 mere hint. In the TR39 amalgam (libu8ident_c) it is
                 used literally as the number of bytes to copy:
                 normalization there is a no-op memcpy, since all
                 TR39 codepoints are NFC-stable.
   @return       A freshly allocated normalized string; the caller
                 must free() it. Returns NULL on allocation failure
                 or if `srcsz` is too large (see above).
*/
U8ID_EXTERN char *u8ident_normalize(const char *src, int srcsz);

/* Like u8ident_normalize(), but writes into a fixed-size internal
   static buffer instead of allocating: no malloc/free involved at
   all. Use this when you only need to inspect or compare the
   normalized form and don't need to keep it around (e.g. to check
   whether a string is already normalized without any cleanup
   afterwards).

   @param src     Input UTF-8 string; see u8ident_normalize().
   @param srcsz   Length of `src` in bytes: pass `strlen(src)`.
   @return        A pointer into a static buffer, NOT owned by the
                  caller: do not free() it, and treat it as valid
                  only until the next call to this function (the
                  buffer is shared, process-global state, like this
                  library's other global settings). Returns NULL if
                  `src` is too large for the static buffer or
                  normalization fails; fall back to
                  u8ident_normalize() in that case.

   Not available (not declared as usable) in the TR39 amalgam
   (libu8ident_c), nor with U8ID_TR31=TR39: there u8ident_normalize()
   normalizes only the TR39 identifier characters.
*/
#if !defined U8ID_TR31 || U8ID_TR31 != 3
U8ID_EXTERN const char *u8ident_normalize_static(const char *src, int srcsz);
#endif

#ifdef HAVE_CONFUS
/*
  Lookup if the codepoint is a confusable. Only with --enable-confus
  -DHAVE_CONFUS.  With --with-croaring -DHAVE_CROARING this is
  twice as fast, and needs half the size.
*/
U8ID_EXTERN bool u8ident_is_confusable(const uint32_t cp);
#endif

enum u8id_errors {
  U8ID_EOK = 0,             /* valid without need to normalize */
  U8ID_EOK_NORM = 1,        /* valid with need to normalize */
  U8ID_EOK_WARN_CONFUS = 2, /* warn about confusable */
  U8ID_EOK_NORM_WARN_CONFUS =
      3,                  /* warn about confusable and need to normalize */
  U8ID_ERR_XID = -1,      /* invalid xid, disallowed via IdentifierStatus.txt */
  U8ID_ERR_SCRIPT = -2,   /* invalid script */
  U8ID_ERR_SCRIPTS = -3,  /* invalid mixed scripts */
  U8ID_ERR_ENCODING = -4, /* invalid encoding */
  U8ID_ERR_COMBINE = -5,  /* invalid combination of codepoints */
  U8ID_ERR_CONFUS = -6,   /* invalid because confusable */
};

/* Two variants to check if this identifier is valid. With u8ident_check_buf
   buf does not need to be zero-terminated.

   Return values (enum u8id_errors):
    * 0   - valid without need to normalize.
    * 1   - valid with need to normalize.
    * 2   - warn about confusable
    * 3   - warn about confusable and need to normalize
    * -1  - invalid xid, disallowed via IdentifierStatus.txt
    * -2  - invalid script
    * -3  - invalid mixed scripts
    * -4  - invalid encoding
    * -5  - invalid combination of codepoints
    * -6  - invalid because confusable
    outnorm is set to a fresh normalized string if valid and non-NULL.
    Pass NULL for outnorm if you only need the pass/fail result: then
    nothing is allocated and there is nothing to free (fixes #19).

    The identifier is checked in its normalized form, canonically
    equivalent identifiers get the same result. Only its characters must
    be in the TR31 set before the normalization too.
    Only the scripts of a valid identifier are remembered in the context.

  Note that in the check we explicitly allow the Latin confusables: 0 1 I `
  i.e. U+30, U+31, U+49, U+60
*/
U8ID_EXTERN enum u8id_errors u8ident_check(const uint8_t *string, char **outnorm);
U8ID_EXTERN enum u8id_errors u8ident_check_buf(const char *buf, const int len,
                                          char **outnorm);

#ifdef HAVE_CONFUS
/* A different, but much less reliable check strategy via
   confusables.txt only, described in TR 39, Section 4, the skeleton
   algorithm. Each identifier is stored in two dynamic hash tables,
   and for each confusable match, normalized to NFC, the first
   wins. Only with `--enable-confus / -DHAVE_CONFUS`.
*/
U8ID_EXTERN enum u8id_errors u8ident_check_confusables(const char *buf,
                                                  const int len);
#endif

/* returns the failing codepoint, which failed in the last check. */
U8ID_EXTERN uint32_t u8ident_failed_char(const u8id_ctx_t ctx);
/* returns the constant script name, which failed in the last check. */
U8ID_EXTERN const char *u8ident_failed_script_name(const u8id_ctx_t ctx);

/* Returns a fresh string of the list of the seen scripts in this
   context whenever a mixed script error occurs. Needed for the error message
   "Invalid script %s, already have %s", where the 2nd %s is returned by this
   function. The returned string needs to be freed by the user.

   Usage:

   if (u8id_check("wrongᴧᴫ") == U8ID_ERR_SCRIPTS) {
       const char *scripts = u8ident_existing_scripts(ctx);
       fprintf(stdout, "Invalid script %s for U+%X, already have %s.\n",
           u8ident_failed_script_name(ctx), u8ident_failed_char(ctx),
           scripts);
       free(scripts);
   }
*/
U8ID_EXTERN const char *u8ident_existing_scripts(const u8id_ctx_t ctx);

#endif // U8IDENT_H
