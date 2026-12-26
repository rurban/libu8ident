/* libu8ident_c - TR39-limited unicode security guidelines for C/C++ identifiers.
   Copyright 2021,2022,2025,2026 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   TR39 amalgam — single-file implementation for C compiler integration.
   No preprocessor conditionals.  Profile hardcoded to TR39_4.
 */
#include <string.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include <wchar.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Visibility and compiler hints (inlined from u8id_private.h) ---- */
#if defined _WIN32 || defined __CYGWIN__
#  define U8ID_EXTERN __declspec(dllexport)
#  define U8ID_LOCAL
#elif __GNUC__ >= 4
#  define U8ID_EXTERN __attribute__((visibility("default")))
#  define U8ID_LOCAL __attribute__((visibility("hidden")))
#else
#  define U8ID_EXTERN
#  define U8ID_LOCAL
#endif
/* The compiler API of u8ident_c.h, internal in libu8ident */
#define U8ID_C_EXTERN U8ID_EXTERN

#if __GNUC__ >= 3
#  define likely(expr)   __builtin_expect((long)((expr) != 0), 1)
#  define unlikely(expr) __builtin_expect((long)((expr) != 0), 0)
#  define INLINE static inline
#else
#  define likely(expr)   (expr)
#  define unlikely(expr) (expr)
#  define INLINE static
#endif

/* ---- Utility macros ---- */
#define ARRAY_SIZE(x) sizeof(x) / sizeof(*x)
#define strEQ(s1, s2) !strcmp((s1), (s2))
#define strEQc(s1, s2) !strcmp((s1), s2 "")

/* ---- Types and constants (inlined from u8id_private.h + u8ident.h) ---- */

#define U8ID_CTX_TRESH 5
#define U8ID_SCR_TRESH 8

struct ctx_t {
  uint8_t count;
  uint8_t has_han : 1;
  uint8_t is_japanese : 1;
  uint8_t is_chinese : 1;
  uint8_t is_korean : 1;
  uint8_t is_rtl : 1;
  uint8_t has_greek_confus : 1;
  uint8_t is_used : 1;
  uint8_t is_failed : 1;
  uint8_t ok_count;
  uint8_t ok_greek_confus : 1;
  uint32_t last_cp;
  unsigned prev;
  union {
    uint64_t scr64;
    uint8_t scr8[U8ID_SCR_TRESH];
    uint8_t *u8p;
  };
};

typedef unsigned u8id_ctx_t;

enum u8id_norm {
  U8ID_NFC = 0,
  U8ID_NFD = 1,
  U8ID_NFKC = 2,
  U8ID_NFKD = 3,
  U8ID_FCD = 4,
  U8ID_FCC = 5
};

enum u8id_profile {
  U8ID_PROFILE_1 = 1,
  U8ID_PROFILE_2 = 2,
  U8ID_PROFILE_3 = 3,
  U8ID_PROFILE_4 = 4,
  U8ID_PROFILE_5 = 5,
  U8ID_PROFILE_6 = 6,
  U8ID_PROFILE_C11_6 = 7,
  U8ID_PROFILE_TR39_4 = 8,
};

enum u8id_options {
  U8ID_TR31_XID = 64,
  U8ID_TR31_ID = 65,
  U8ID_TR31_ALLOWED = 66,
  U8ID_TR31_TR39 = 67,
  U8ID_TR31_C23 = 68,
  U8ID_TR31_C11 = 69,
  U8ID_TR31_ALLUTF8 = 70,
  U8ID_TR31_ASCII = 71,
  U8ID_FOLDCASE = 128,
  U8ID_WARN_CONFUSABLE = 256,
  U8ID_ERROR_CONFUSABLE = 512,
};
#define U8ID_TR31_MASK 127

enum u8id_errors {
  U8ID_EOK = 0,
  U8ID_EOK_NORM = 1,
  U8ID_EOK_WARN_CONFUS = 2,
  U8ID_EOK_NORM_WARN_CONFUS = 3,
  U8ID_ERR_XID = -1,
  U8ID_ERR_SCRIPT = -2,
  U8ID_ERR_SCRIPTS = -3,
  U8ID_ERR_ENCODING = -4,
  U8ID_ERR_COMBINE = -5,
  U8ID_ERR_CONFUS = -6,
};

#define U8ID_NORM_DEFAULT U8ID_NFC
#define U8ID_PROFILE_DEFAULT U8ID_PROFILE_TR39_4
#define U8ID_TR31_DEFAULT U8ID_TR31_TR39

/* ---- Types needed by the tail's scx/nsm lookups (from scripts.h, mark.h) ---- */
struct scx {
  uint32_t from;
  uint32_t to;
  uint8_t gc;      // enum u8id_gc is too large
  const char *scx; // indices into sc
};

struct nsm_ws {
  uint32_t nsm;
  wchar_t *letters;
};

/* ---- Data (unitr39.h is self-contained; remaining data inlined below) ---- */
#include "unitr39.h"

/* ---- Inlined data from scripts.h, mark.h ---- */

const struct range_bool bidi_list[] = {
    // clang-format off
    { 0x202A, 0x202E }, // LRE, RLE, PDF, LRO, RLO
    { 0x2066, 0x2069 }, // LRI, RLI, FSI, PDI
    // clang-format on
};

const uint32_t greek_confus_list[] = {
    0x0370, // ( Ͱ → Ⱶ ) GREEK CAPITAL LETTER HETA → LATIN CAPITAL LETTER HALF H
    0x0377, // ( ͷ → ᴎ ) GREEK SMALL LETTER PAMPHYLIAN DIGAMMA → LATIN LETTER
            // SMALL CAPITAL REVERSED N
    0x037B, // ( ͻ → ɔ ) GREEK SMALL REVERSED LUNATE SIGMA SYMBOL → LATIN SMALL
            // LETTER OPEN O
    0x037D, // ( ͽ → ꜿ ) GREEK SMALL REVERSED DOTTED LUNATE SIGMA SYMBOL → LATIN
            // SMALL LETTER REVERSED C WITH DOT
    0x037F, // ( Ϳ → J ) GREEK CAPITAL LETTER YOT → LATIN CAPITAL LETTER J
    0x0391, // ( Α → A ) GREEK CAPITAL LETTER ALPHA → LATIN CAPITAL LETTER A
    0x0392, // ( Β → B ) GREEK CAPITAL LETTER BETA → LATIN CAPITAL LETTER B
    0x0393, // ( ꟢ → Γ ) LATIN CAPITAL LETTER R WITH LONG LEG → GREEK CAPITAL
            // LETTER GAMMA
    0x0395, // ( Ε → E ) GREEK CAPITAL LETTER EPSILON → LATIN CAPITAL LETTER E
    0x0396, // ( Ζ → Z ) GREEK CAPITAL LETTER ZETA → LATIN CAPITAL LETTER Z
    0x0397, // ( Η → H ) GREEK CAPITAL LETTER ETA → LATIN CAPITAL LETTER H
    0x0399, // ( Ι → l ) GREEK CAPITAL LETTER IOTA → LATIN SMALL LETTER L
    0x039A, // ( Κ → K ) GREEK CAPITAL LETTER KAPPA → LATIN CAPITAL LETTER K
    0x039B, // ( Λ → Ʌ ) GREEK CAPITAL LETTER LAMDA → LATIN CAPITAL LETTER
            // TURNED V
    0x039C, // ( Μ → M ) GREEK CAPITAL LETTER MU → LATIN CAPITAL LETTER M
    0x039D, // ( Ν → N ) GREEK CAPITAL LETTER NU → LATIN CAPITAL LETTER N
    0x039F, // ( Ο → O ) GREEK CAPITAL LETTER OMICRON → LATIN CAPITAL LETTER O
    0x03A1, // ( Ρ → P ) GREEK CAPITAL LETTER RHO → LATIN CAPITAL LETTER P
    0x03A3, // ( Σ → Ʃ ) GREEK CAPITAL LETTER SIGMA → LATIN CAPITAL LETTER ESH
    0x03A4, // ( Τ → T ) GREEK CAPITAL LETTER TAU → LATIN CAPITAL LETTER T
    0x03A5, // ( Υ → Y ) GREEK CAPITAL LETTER UPSILON → LATIN CAPITAL LETTER Y
    0x03A7, // ( Χ → X ) GREEK CAPITAL LETTER CHI → LATIN CAPITAL LETTER X
    0x03B2, // ( β → ß ) GREEK SMALL LETTER BETA → LATIN SMALL LETTER SHARP S
    0x03B3, // ( γ → y ) GREEK SMALL LETTER GAMMA → LATIN SMALL LETTER Y
    0x03B4, // ( δ → ẟ ) GREEK SMALL LETTER DELTA → LATIN SMALL LETTER DELTA
    0x03BA, // ( κ → ĸ ) GREEK SMALL LETTER KAPPA → LATIN SMALL LETTER KRA
    0x03BB, // ( ꟛ → λ ) LATIN SMALL LETTER LAMBDA → GREEK SMALL LETTER LAMDA
    0x03BF, // ( ο → o ) GREEK SMALL LETTER OMICRON → LATIN SMALL LETTER O
    0x03C1, // ( ρ → p ) GREEK SMALL LETTER RHO → LATIN SMALL LETTER P
    0x03C4, // ( τ → ᴛ ) GREEK SMALL LETTER TAU → LATIN LETTER SMALL CAPITAL T
    0x03C5, // ( υ → u ) GREEK SMALL LETTER UPSILON → LATIN SMALL LETTER U
    0x03C6, // ( φ → ɸ ) GREEK SMALL LETTER PHI → LATIN SMALL LETTER PHI
    0x03C7, // ( ꭕ → χ ) LATIN SMALL LETTER CHI WITH LOW LEFT SERIF → GREEK
            // SMALL LETTER CHI
    0x03C9, // ( ꞷ → ω ) LATIN SMALL LETTER OMEGA → GREEK SMALL LETTER OMEGA
    0x03D0, // ( ϐ → ß ) GREEK BETA SYMBOL → LATIN SMALL LETTER SHARP S
    0x03D2, // ( ϒ → Y ) GREEK UPSILON WITH HOOK SYMBOL → LATIN CAPITAL LETTER Y
    0x03D5, // ( ϕ → ɸ ) GREEK PHI SYMBOL → LATIN SMALL LETTER PHI
    0x03DC, // ( Ϝ → F ) GREEK LETTER DIGAMMA → LATIN CAPITAL LETTER F
    0x03F0, // ( ϰ → ĸ ) GREEK KAPPA SYMBOL → LATIN SMALL LETTER KRA
    0x03F2, // ( ϲ → c ) GREEK LUNATE SIGMA SYMBOL → LATIN SMALL LETTER C
    0x03F3, // ( ϳ → j ) GREEK LETTER YOT → LATIN SMALL LETTER J
    0x03F5, // ( ϵ → ꞓ ) GREEK LUNATE EPSILON SYMBOL → LATIN SMALL LETTER C WITH
            // BAR
    0x03F7, // ( Ϸ → Þ ) GREEK CAPITAL LETTER SHO → LATIN CAPITAL LETTER THORN
    0x03F8, // ( ϸ → p ) GREEK SMALL LETTER SHO → LATIN SMALL LETTER P
    0x03F9, // ( Ϲ → C ) GREEK CAPITAL LUNATE SIGMA SYMBOL → LATIN CAPITAL
            // LETTER C
    0x03FA, // ( Ϻ → M ) GREEK CAPITAL LETTER SAN → LATIN CAPITAL LETTER M
    0x03FD, // ( Ͻ → Ɔ ) GREEK CAPITAL REVERSED LUNATE SIGMA SYMBOL → LATIN
            // CAPITAL LETTER OPEN O
    0x03FF, // ( Ͽ → Ꜿ ) GREEK CAPITAL REVERSED DOTTED LUNATE SIGMA SYMBOL →
            // LATIN CAPITAL LETTER REVERSED C WITH DOT
    0x1D26, // ( ᴦ → r ) GREEK LETTER SMALL CAPITAL GAMMA → LATIN SMALL LETTER R
    0x1D27, // ( ᴧ → ʌ ) GREEK LETTER SMALL CAPITAL LAMDA → LATIN SMALL LETTER
            // TURNED V
    0x1D29, // ( ᴩ → ᴘ ) GREEK LETTER SMALL CAPITAL RHO → LATIN LETTER SMALL
            // CAPITAL P
    0x2129, // ( ℩ → ɿ ) TURNED GREEK SMALL LETTER IOTA → LATIN SMALL LETTER
            // REVERSED R WITH FISHHOOK
    0x33C0, // ( ㏀ → kΩ ) SQUARE K OHM → LATIN SMALL LETTER K, GREEK CAPITAL
            // LETTER OMEGA
    0x33C1, // ( ㏁ → MΩ ) SQUARE M OHM → LATIN CAPITAL LETTER M, GREEK CAPITAL
            // LETTER OMEGA
    0x1017E, // ( 𐅾 → f ) GREEK THREE OBOLS SIGN → LATIN SMALL LETTER F
    0x10182, // ( 𐆂 → Ꝃ ) GREEK KYATHOS BASE SIGN → LATIN CAPITAL LETTER K WITH
             // DIAGONAL STROKE
    0x1018B, // ( 𐆋 → d ) GREEK ONE QUARTER SIGN → LATIN SMALL LETTER D
    0x1D207, // ( 𝈇 → b ) GREEK VOCAL NOTATION SYMBOL-8 → LATIN SMALL LETTER B
    0x1D20C, // ( 𝈌 → W ) GREEK VOCAL NOTATION SYMBOL-13 → LATIN CAPITAL LETTER
             // W
    0x1D20D, // ( 𝈍 → V ) GREEK VOCAL NOTATION SYMBOL-14 → LATIN CAPITAL LETTER
             // V
    0x1D213, // ( 𝈓 → F ) GREEK VOCAL NOTATION SYMBOL-20 → LATIN CAPITAL LETTER
             // F
    0x1D216, // ( 𝈖 → R ) GREEK VOCAL NOTATION SYMBOL-23 → LATIN CAPITAL LETTER
             // R
    0x1D217, // ( 𝈗 → Ɐ ) GREEK VOCAL NOTATION SYMBOL-24 → LATIN CAPITAL LETTER
             // TURNED A
    0x1D21A, // ( 𝈚 → O̵ ) GREEK VOCAL NOTATION SYMBOL-52 → LATIN CAPITAL LETTER
             // O, COMBINING SHORT STROKE OVERLAY
    0x1D221, // ( 𝈡 → Ɛ ) GREEK INSTRUMENTAL NOTATION SYMBOL-7 → LATIN CAPITAL
             // LETTER OPEN E
    0x1D228, // ( 𝈨 → Ǝ ) GREEK INSTRUMENTAL NOTATION SYMBOL-18 → LATIN CAPITAL
             // LETTER REVERSED E
    0x1D22A, // ( 𝈪 → L ) GREEK INSTRUMENTAL NOTATION SYMBOL-23 → LATIN CAPITAL
             // LETTER L
    0x1D230, // ( 𝈰 → ꟻ ) GREEK INSTRUMENTAL NOTATION SYMBOL-30 → LATIN
             // EPIGRAPHIC LETTER REVERSED F
};

const uint32_t latin_greek_confus_list[] = {
    0x0041, // ( Α → A ) GREEK CAPITAL LETTER ALPHA → LATIN CAPITAL LETTER A
    0x0042, // ( Β → B ) GREEK CAPITAL LETTER BETA → LATIN CAPITAL LETTER B
    0x0045, // ( Ε → E ) GREEK CAPITAL LETTER EPSILON → LATIN CAPITAL LETTER E
    0x0048, // ( Η → H ) GREEK CAPITAL LETTER ETA → LATIN CAPITAL LETTER H
    0x004B, // ( Κ → K ) GREEK CAPITAL LETTER KAPPA → LATIN CAPITAL LETTER K
    0x004D, // ( Μ → M ) GREEK CAPITAL LETTER MU → LATIN CAPITAL LETTER M
    0x004E, // ( Ν → N ) GREEK CAPITAL LETTER NU → LATIN CAPITAL LETTER N
    0x004F, // ( Ο → O ) GREEK CAPITAL LETTER OMICRON → LATIN CAPITAL LETTER O
    0x0050, // ( Ρ → P ) GREEK CAPITAL LETTER RHO → LATIN CAPITAL LETTER P
    0x0054, // ( Τ → T ) GREEK CAPITAL LETTER TAU → LATIN CAPITAL LETTER T
    0x0058, // ( Χ → X ) GREEK CAPITAL LETTER CHI → LATIN CAPITAL LETTER X
    0x0059, // ( Υ → Y ) GREEK CAPITAL LETTER UPSILON → LATIN CAPITAL LETTER Y
    0x005A, // ( Ζ → Z ) GREEK CAPITAL LETTER ZETA → LATIN CAPITAL LETTER Z
    0x006C, // ( Ι → l ) GREEK CAPITAL LETTER IOTA → LATIN SMALL LETTER L
    0x006F, // ( ο → o ) GREEK SMALL LETTER OMICRON → LATIN SMALL LETTER O
    0x0070, // ( ρ → p ) GREEK SMALL LETTER RHO → LATIN SMALL LETTER P
    0x0075, // ( υ → u ) GREEK SMALL LETTER UPSILON → LATIN SMALL LETTER U
    0x0079, // ( γ → y ) GREEK SMALL LETTER GAMMA → LATIN SMALL LETTER Y
    0x00DF, // ( β → ß ) GREEK SMALL LETTER BETA → LATIN SMALL LETTER SHARP S
};

const struct sc nonxid_script_list[] = {
    // clang-format off
    {0x0000, 0x0040, 0},	// Common
    {0x0041, 0x005A, 2},	// Latin
    {0x005B, 0x0060, 0},	// Common (Not_XID)
    {0x0061, 0x007A, 2},	// Latin
    {0x007B, 0x00A9, 0},	// Common (Not_XID)
    {0x00AA, 0x00AA, 2},	// Latin (Not_NFKC)
    {0x00AB, 0x00B9, 0},	// Common (Not_XID)
    {0x00BA, 0x00BA, 2},	// Latin (Not_NFKC)
    {0x00BB, 0x00BF, 0},	// Common (Not_XID)
    {0x00C0, 0x00D6, 2},	// Latin
    {0x00D7, 0x00D7, 0},	// Common (Not_XID)
    {0x00D8, 0x00F6, 2},	// Latin
    {0x00F7, 0x00F7, 0},	// Common (Not_XID)
    {0x00F8, 0x02B8, 2},	// Latin
    {0x02B9, 0x02DF, 0},	// Common
    {0x02E0, 0x02E4, 2},	// Latin (Not_NFKC)
    {0x02E5, 0x02E9, 0},	// Common (Not_XID)
    {0x02EA, 0x02EB, 6},	// Bopomofo (Limited_Use Not_XID)
    {0x02EC, 0x02FF, 0},	// Common
    {0x0300, 0x036F, 1},	// Inherited
    {0x0370, 0x0373, 11},	// Greek (Obsolete)
    {0x0374, 0x0374, 0},	// Common (Not_NFKC)
    {0x0375, 0x037D, 11},	// Greek (Technical Not_XID)
    {0x037E, 0x037E, 0},	// Common (Not_NFKC)
    {0x037F, 0x0384, 11},	// Greek (Obsolete)
    {0x0385, 0x0385, 0},	// Common (Not_NFKC)
    {0x0386, 0x0386, 11},	// Greek
    {0x0387, 0x0387, 0},	// Common (Not_NFKC)
    {0x0388, 0x03E1, 11},	// Greek
    {0x03E2, 0x03EF, 44},	// Coptic (Exclusion)
    {0x03F0, 0x03FF, 11},	// Greek (Not_NFKC)
    {0x0400, 0x0484, 7},	// Cyrillic (Uncommon_Use)
    {0x0485, 0x0486, 1},	// Inherited (Technical Obsolete)
    {0x0487, 0x052F, 7},	// Cyrillic (Technical Obsolete)
    {0x0531, 0x058F, 4},	// Armenian
    {0x0591, 0x05F4, 16},	// Hebrew
    {0x0600, 0x0604, 3},	// Arabic (Not_XID)
    {0x0605, 0x0605, 0},	// Common (Not_XID)
    {0x0606, 0x060B, 3},	// Arabic (Not_XID)
    {0x060C, 0x060C, 0},	// Common (Not_XID)
    {0x060D, 0x061A, 3},	// Arabic (Not_XID)
    {0x061B, 0x061B, 0},	// Common (Not_XID)
    {0x061C, 0x061E, 3},	// Arabic (Default_Ignorable)
    {0x061F, 0x061F, 0},	// Common (Not_XID)
    {0x0620, 0x063F, 3},	// Arabic
    {0x0640, 0x0640, 0},	// Common (Obsolete)
    {0x0641, 0x064A, 3},	// Arabic
    {0x064B, 0x0655, 1},	// Inherited
    {0x0656, 0x066F, 3},	// Arabic (Uncommon_Use)
    {0x0670, 0x0670, 1},	// Inherited
    {0x0671, 0x06DC, 3},	// Arabic
    {0x06DD, 0x06DD, 0},	// Common (Not_XID)
    {0x06DE, 0x06FF, 3},	// Arabic (Not_XID)
    {0x0700, 0x074F, 169},	// Syriac (Limited_Use Not_XID)
    {0x0750, 0x077F, 3},	// Arabic (Uncommon_Use)
    {0x0780, 0x07B1, 28},	// Thaana
    {0x07C0, 0x07FF, 162},	// Nko (Limited_Use)
    {0x0800, 0x083E, 116},	// Samaritan (Exclusion)
    {0x0840, 0x085E, 157},	// Mandaic (Limited_Use)
    {0x0860, 0x086A, 169},	// Syriac (Limited_Use)
    {0x0870, 0x08E1, 3},	// Arabic
    {0x08E2, 0x08E2, 0},	// Common (Not_XID)
    {0x08E3, 0x08FF, 3},	// Arabic (Uncommon_Use)
    {0x0900, 0x0950, 8},	// Devanagari (Uncommon_Use)
    {0x0951, 0x0954, 1},	// Inherited (Obsolete)
    {0x0955, 0x0963, 8},	// Devanagari (Uncommon_Use)
    {0x0964, 0x0965, 0},	// Common (Not_XID)
    {0x0966, 0x097F, 8},	// Devanagari
    {0x0980, 0x09FE, 5},	// Bengali (Obsolete)
    {0x0A01, 0x0A76, 13},	// Gurmukhi (Uncommon_Use)
    {0x0A81, 0x0AFF, 12},	// Gujarati (Uncommon_Use)
    {0x0B01, 0x0B77, 24},	// Oriya
    {0x0B82, 0x0BFA, 26},	// Tamil
    {0x0C00, 0x0C7F, 27},	// Telugu (Obsolete)
    {0x0C80, 0x0CF3, 19},	// Kannada (Uncommon_Use)
    {0x0D00, 0x0D7F, 22},	// Malayalam (Uncommon_Use)
    {0x0D81, 0x0DF4, 25},	// Sinhala
    {0x0E01, 0x0E3A, 29},	// Thai
    {0x0E3F, 0x0E3F, 0},	// Common (Not_XID)
    {0x0E40, 0x0E5B, 29},	// Thai
    {0x0E81, 0x0EDF, 21},	// Lao
    {0x0F00, 0x0FD4, 30},	// Tibetan
    {0x0FD5, 0x0FD8, 0},	// Common (Not_XID)
    {0x0FD9, 0x0FDA, 30},	// Tibetan (Not_XID)
    {0x1000, 0x109F, 23},	// Myanmar
    {0x10A0, 0x10FA, 10},	// Georgian (Obsolete)
    {0x10FB, 0x10FB, 0},	// Common (Not_XID)
    {0x10FC, 0x10FF, 10},	// Georgian (Not_NFKC)
    {0x1100, 0x11FF, 14},	// Hangul (Obsolete)
    {0x1200, 0x1399, 9},	// Ethiopic
    {0x13A0, 0x13FD, 150},	// Cherokee (Limited_Use)
    {0x1400, 0x167F, 147},	// Canadian_Aboriginal (Limited_Use Not_XID)
    {0x1680, 0x169C, 95},	// Ogham (Exclusion Not_XID)
    {0x16A0, 0x16EA, 115},	// Runic (Exclusion)
    {0x16EB, 0x16ED, 0},	// Common (Exclusion Not_XID)
    {0x16EE, 0x16F8, 115},	// Runic (Exclusion)
    {0x1700, 0x171F, 127},	// Tagalog (Exclusion)
    {0x1720, 0x1734, 61},	// Hanunoo (Exclusion)
    {0x1735, 0x1736, 0},	// Common (Exclusion Not_XID)
    {0x1740, 0x1753, 40},	// Buhid (Exclusion)
    {0x1760, 0x1773, 128},	// Tagbanwa (Exclusion)
    {0x1780, 0x17F9, 20},	// Khmer
    {0x1800, 0x1801, 88},	// Mongolian (Exclusion Not_XID)
    {0x1802, 0x1803, 0},	// Common (Exclusion Not_XID)
    {0x1804, 0x1804, 88},	// Mongolian (Exclusion Not_XID)
    {0x1805, 0x1805, 0},	// Common (Exclusion Not_XID)
    {0x1806, 0x18AA, 88},	// Mongolian (Exclusion Not_XID)
    {0x18B0, 0x18F5, 147},	// Canadian_Aboriginal (Limited_Use)
    {0x1900, 0x194F, 155},	// Limbu (Limited_Use)
    {0x1950, 0x1974, 170},	// Tai_Le (Limited_Use)
    {0x1980, 0x19DF, 160},	// New_Tai_Lue (Limited_Use)
    {0x19E0, 0x19FF, 20},	// Khmer (Not_XID)
    {0x1A00, 0x1A1F, 39},	// Buginese (Exclusion)
    {0x1A20, 0x1AAD, 171},	// Tai_Tham (Limited_Use)
    {0x1AB0, 0x1AF0, 1},	// Inherited (Obsolete)
    {0x1B00, 0x1B7F, 144},	// Balinese (Limited_Use)
    {0x1B80, 0x1BBF, 167},	// Sundanese (Limited_Use)
    {0x1BC0, 0x1BFF, 146},	// Batak (Limited_Use)
    {0x1C00, 0x1C4F, 154},	// Lepcha (Limited_Use)
    {0x1C50, 0x1C7F, 164},	// Ol_Chiki (Limited_Use)
    {0x1C80, 0x1C8A, 7},	// Cyrillic (Obsolete)
    {0x1C90, 0x1CBF, 10},	// Georgian
    {0x1CC0, 0x1CC7, 167},	// Sundanese (Limited_Use Not_XID)
    {0x1CD0, 0x1CD2, 1},	// Inherited (Obsolete)
    {0x1CD3, 0x1CD3, 0},	// Common (Obsolete Not_XID)
    {0x1CD4, 0x1CE0, 1},	// Inherited (Obsolete)
    {0x1CE1, 0x1CE1, 0},	// Common (Obsolete)
    {0x1CE2, 0x1CE8, 1},	// Inherited (Obsolete)
    {0x1CE9, 0x1CEC, 0},	// Common (Obsolete)
    {0x1CED, 0x1CED, 1},	// Inherited (Obsolete)
    {0x1CEE, 0x1CF3, 0},	// Common (Obsolete)
    {0x1CF4, 0x1CF4, 1},	// Inherited (Obsolete)
    {0x1CF5, 0x1CF7, 0},	// Common (Obsolete)
    {0x1CF8, 0x1CF9, 1},	// Inherited (Obsolete)
    {0x1CFA, 0x1CFA, 0},	// Common (Exclusion)
    {0x1D00, 0x1D25, 2},	// Latin (Technical Exclusion)
    {0x1D26, 0x1D2A, 11},	// Greek (Technical Exclusion)
    {0x1D2B, 0x1D2B, 7},	// Cyrillic (Technical Exclusion)
    {0x1D2C, 0x1D5C, 2},	// Latin (Not_NFKC)
    {0x1D5D, 0x1D61, 11},	// Greek (Not_NFKC)
    {0x1D62, 0x1D65, 2},	// Latin (Not_NFKC)
    {0x1D66, 0x1D6A, 11},	// Greek (Not_NFKC)
    {0x1D6B, 0x1D77, 2},	// Latin
    {0x1D78, 0x1D78, 7},	// Cyrillic (Not_NFKC)
    {0x1D79, 0x1DBE, 2},	// Latin
    {0x1DBF, 0x1DBF, 11},	// Greek (Not_NFKC)
    {0x1DC0, 0x1DFF, 1},	// Inherited (Technical Obsolete)
    {0x1E00, 0x1EFF, 2},	// Latin
    {0x1F00, 0x1FFE, 11},	// Greek (Obsolete)
    {0x2000, 0x200B, 0},	// Common (Not_NFKC)
    {0x200C, 0x200D, 1},	// Inherited (Default_Ignorable)
    {0x200E, 0x2070, 0},	// Common (Default_Ignorable)
    {0x2071, 0x2071, 2},	// Latin (Not_NFKC)
    {0x2074, 0x207E, 0},	// Common (Not_NFKC)
    {0x207F, 0x207F, 2},	// Latin (Not_NFKC)
    {0x2080, 0x208F, 0},	// Common (Not_NFKC)
    {0x2090, 0x209F, 2},	// Latin (Not_NFKC)
    {0x20A0, 0x20C4, 0},	// Common (Not_XID)
    {0x20D0, 0x20F0, 1},	// Inherited
    {0x2100, 0x2125, 0},	// Common (Not_NFKC)
    {0x2126, 0x2126, 11},	// Greek (Not_NFKC)
    {0x2127, 0x2129, 0},	// Common (Obsolete Not_XID)
    {0x212A, 0x212B, 2},	// Latin (Not_NFKC)
    {0x212C, 0x2131, 0},	// Common (Not_NFKC)
    {0x2132, 0x2132, 2},	// Latin (Obsolete)
    {0x2133, 0x214D, 0},	// Common (Not_NFKC)
    {0x214E, 0x214E, 2},	// Latin (Obsolete)
    {0x214F, 0x215F, 0},	// Common (Obsolete Not_XID)
    {0x2160, 0x2188, 2},	// Latin (Not_NFKC)
    {0x2189, 0x27FF, 0},	// Common (Not_NFKC)
    {0x2800, 0x28FF, 38},	// Braille (Technical Not_XID)
    {0x2900, 0x2BFF, 0},	// Common (Not_XID)
    {0x2C00, 0x2C5F, 56},	// Glagolitic (Exclusion)
    {0x2C60, 0x2C7F, 2},	// Latin
    {0x2C80, 0x2CFF, 44},	// Coptic (Exclusion)
    {0x2D00, 0x2D2D, 10},	// Georgian (Obsolete)
    {0x2D30, 0x2D7F, 173},	// Tifinagh (Limited_Use)
    {0x2D80, 0x2DDE, 9},	// Ethiopic (Uncommon_Use)
    {0x2DE0, 0x2DFF, 7},	// Cyrillic (Obsolete)
    {0x2E00, 0x2E63, 0},	// Common (Technical Obsolete Not_XID)
    {0x2E80, 0x2FD5, 15},	// Han (Not_XID)
    {0x2FF0, 0x3004, 0},	// Common (Not_XID)
    {0x3005, 0x3005, 15},	// Han
    {0x3006, 0x3006, 0},	// Common
    {0x3007, 0x3007, 15},	// Han
    {0x3008, 0x3020, 0},	// Common (Not_XID)
    {0x3021, 0x3029, 15},	// Han
    {0x302A, 0x302D, 1},	// Inherited
    {0x302E, 0x302F, 14},	// Hangul (Technical Obsolete)
    {0x3030, 0x3037, 0},	// Common (Not_XID)
    {0x3038, 0x303B, 15},	// Han (Not_NFKC)
    {0x303C, 0x303F, 0},	// Common
    {0x3041, 0x3096, 17},	// Hiragana
    {0x3099, 0x309A, 1},	// Inherited (Uncommon_Use)
    {0x309B, 0x309C, 0},	// Common (Not_NFKC)
    {0x309D, 0x309F, 17},	// Hiragana
    {0x30A0, 0x30A0, 0},	// Common
    {0x30A1, 0x30FA, 18},	// Katakana
    {0x30FB, 0x30FC, 0},	// Common
    {0x30FD, 0x30FF, 18},	// Katakana
    {0x3105, 0x312F, 6},	// Bopomofo (Limited_Use)
    {0x3131, 0x318E, 14},	// Hangul (Not_NFKC)
    {0x3190, 0x319F, 0},	// Common (Not_XID)
    {0x31A0, 0x31BF, 6},	// Bopomofo (Limited_Use)
    {0x31C0, 0x31EF, 0},	// Common (Not_XID)
    {0x31F0, 0x31FF, 18},	// Katakana (Obsolete)
    {0x3200, 0x321E, 14},	// Hangul (Not_NFKC)
    {0x3220, 0x325F, 0},	// Common (Not_NFKC)
    {0x3260, 0x327E, 14},	// Hangul (Not_NFKC)
    {0x327F, 0x32CF, 0},	// Common (Technical Not_XID)
    {0x32D0, 0x32FE, 18},	// Katakana (Not_NFKC)
    {0x32FF, 0x32FF, 0},	// Common (Not_NFKC)
    {0x3300, 0x3357, 18},	// Katakana (Not_NFKC)
    {0x3358, 0x33FF, 0},	// Common (Not_NFKC)
    {0x3400, 0x4DBF, 15},	// Han (Uncommon_Use)
    {0x4DC0, 0x4DFF, 0},	// Common (Technical Not_XID)
    {0x4E00, 0x9FFF, 15},	// Han
    {0xA000, 0xA4C6, 176},	// Yi (Limited_Use)
    {0xA4D0, 0xA4FF, 156},	// Lisu (Limited_Use)
    {0xA500, 0xA62B, 174},	// Vai (Limited_Use)
    {0xA640, 0xA69F, 7},	// Cyrillic (Obsolete)
    {0xA6A0, 0xA6F7, 145},	// Bamum (Limited_Use)
    {0xA700, 0xA721, 0},	// Common (Obsolete Not_XID)
    {0xA722, 0xA787, 2},	// Latin (Technical Obsolete)
    {0xA788, 0xA78A, 0},	// Common
    {0xA78B, 0xA7FF, 2},	// Latin (Uncommon_Use)
    {0xA800, 0xA82C, 168},	// Syloti_Nagri (Limited_Use)
    {0xA830, 0xA839, 0},	// Common (Not_XID)
    {0xA840, 0xA877, 110},	// Phags_Pa (Exclusion)
    {0xA880, 0xA8D9, 166},	// Saurashtra (Limited_Use)
    {0xA8E0, 0xA8FF, 8},	// Devanagari (Obsolete)
    {0xA900, 0xA92D, 153},	// Kayah_Li (Limited_Use)
    {0xA92E, 0xA92E, 0},	// Common (Not_XID)
    {0xA92F, 0xA92F, 153},	// Kayah_Li (Limited_Use Not_XID)
    {0xA930, 0xA95F, 114},	// Rejang (Exclusion)
    {0xA960, 0xA97C, 14},	// Hangul (Obsolete)
    {0xA980, 0xA9CD, 152},	// Javanese (Limited_Use)
    {0xA9CF, 0xA9CF, 0},	// Common (Limited_Use Uncommon_Use)
    {0xA9D0, 0xA9DF, 152},	// Javanese (Limited_Use)
    {0xA9E0, 0xA9FE, 23},	// Myanmar (Obsolete)
    {0xAA00, 0xAA5F, 149},	// Cham (Limited_Use)
    {0xAA60, 0xAA7F, 23},	// Myanmar (Uncommon_Use)
    {0xAA80, 0xAADF, 172},	// Tai_Viet (Limited_Use)
    {0xAAE0, 0xAAF6, 158},	// Meetei_Mayek (Limited_Use)
    {0xAB01, 0xAB2E, 9},	// Ethiopic (Uncommon_Use)
    {0xAB30, 0xAB5A, 2},	// Latin (Obsolete)
    {0xAB5B, 0xAB5B, 0},	// Common (Not_XID)
    {0xAB5C, 0xAB64, 2},	// Latin (Not_NFKC)
    {0xAB65, 0xAB65, 11},	// Greek (Obsolete)
    {0xAB66, 0xAB69, 2},	// Latin (Uncommon_Use)
    {0xAB6A, 0xAB6B, 0},	// Common (Not_XID)
    {0xAB6C, 0xAB6D, 2},	// Latin
    {0xAB70, 0xABBF, 150},	// Cherokee (Limited_Use)
    {0xABC0, 0xABF9, 158},	// Meetei_Mayek (Limited_Use)
    {0xAC00, 0xD7FB, 14},	// Hangul
    {0xF900, 0xFAD9, 15},	// Han (Not_NFKC)
    {0xFB00, 0xFB06, 2},	// Latin (Not_NFKC)
    {0xFB13, 0xFB17, 4},	// Armenian (Not_NFKC)
    {0xFB1D, 0xFB4F, 16},	// Hebrew (Not_NFKC)
    {0xFB50, 0xFD3D, 3},	// Arabic (Not_NFKC)
    {0xFD3E, 0xFD3F, 0},	// Common (Technical Not_XID)
    {0xFD40, 0xFDFF, 3},	// Arabic (Technical Not_XID)
    {0xFE00, 0xFE0F, 1},	// Inherited (Default_Ignorable)
    {0xFE10, 0xFE19, 0},	// Common (Not_NFKC)
    {0xFE20, 0xFE2D, 1},	// Inherited
    {0xFE2E, 0xFE2F, 7},	// Cyrillic (Uncommon_Use Technical)
    {0xFE30, 0xFE6B, 0},	// Common (Not_NFKC)
    {0xFE70, 0xFEFC, 3},	// Arabic (Not_NFKC)
    {0xFEFF, 0xFF20, 0},	// Common (Default_Ignorable)
    {0xFF21, 0xFF3A, 2},	// Latin (Not_NFKC)
    {0xFF3B, 0xFF40, 0},	// Common (Not_NFKC)
    {0xFF41, 0xFF5A, 2},	// Latin (Not_NFKC)
    {0xFF5B, 0xFF65, 0},	// Common (Not_NFKC)
    {0xFF66, 0xFF6F, 18},	// Katakana (Not_NFKC)
    {0xFF70, 0xFF70, 0},	// Common (Not_NFKC)
    {0xFF71, 0xFF9D, 18},	// Katakana (Not_NFKC)
    {0xFF9E, 0xFF9F, 0},	// Common (Not_NFKC)
    {0xFFA0, 0xFFDC, 14},	// Hangul (Default_Ignorable)
    {0xFFE0, 0xFFFD, 0},	// Common (Not_NFKC)
    {0x10000, 0x100FA, 75},	// Linear_B (Exclusion)
    {0x10100, 0x1013F, 0},	// Common (Exclusion Not_XID)
    {0x10140, 0x1018E, 11},	// Greek (Obsolete)
    {0x10190, 0x1019C, 0},	// Common (Not_XID)
    {0x101A0, 0x101A0, 11},	// Greek (Not_XID)
    {0x101D0, 0x101FC, 0},	// Common (Obsolete Not_XID)
    {0x101FD, 0x101FD, 1},	// Inherited (Obsolete)
    {0x10280, 0x1029C, 76},	// Lycian (Exclusion)
    {0x102A0, 0x102D0, 41},	// Carian (Exclusion)
    {0x102E0, 0x102E0, 1},	// Inherited (Obsolete)
    {0x102E1, 0x102FB, 0},	// Common (Obsolete Not_XID)
    {0x10300, 0x1032F, 98},	// Old_Italic (Exclusion)
    {0x10330, 0x1034A, 57},	// Gothic (Exclusion)
    {0x10350, 0x1037A, 100},	// Old_Permic (Exclusion)
    {0x10380, 0x1039F, 138},	// Ugaritic (Exclusion)
    {0x103A0, 0x103D5, 101},	// Old_Persian (Exclusion)
    {0x10400, 0x1044F, 48},	// Deseret (Exclusion)
    {0x10450, 0x1047F, 119},	// Shavian (Exclusion)
    {0x10480, 0x104A9, 106},	// Osmanya (Exclusion)
    {0x104B0, 0x104FB, 165},	// Osage (Limited_Use)
    {0x10500, 0x10527, 53},	// Elbasan (Exclusion)
    {0x10530, 0x1056F, 42},	// Caucasian_Albanian (Exclusion)
    {0x10570, 0x105BC, 139},	// Vithkuqi (Exclusion)
    {0x105C0, 0x105F3, 134},	// Todhri (Exclusion)
    {0x10600, 0x10767, 74},	// Linear_A (Exclusion)
    {0x10780, 0x107BF, 2},	// Latin (Uncommon_Use)
    {0x10800, 0x1083F, 46},	// Cypriot (Exclusion)
    {0x10840, 0x1085F, 63},	// Imperial_Aramaic (Exclusion)
    {0x10860, 0x1087F, 108},	// Palmyrene (Exclusion)
    {0x10880, 0x108AF, 91},	// Nabataean (Exclusion)
    {0x108E0, 0x108FF, 62},	// Hatran (Exclusion)
    {0x10900, 0x1091F, 111},	// Phoenician (Exclusion)
    {0x10920, 0x1093F, 77},	// Lydian (Exclusion)
    {0x10940, 0x10959, 121},	// Sidetic (Exclusion)
    {0x10980, 0x1099F, 86},	// Meroitic_Hieroglyphs (Exclusion)
    {0x109A0, 0x109FF, 85},	// Meroitic_Cursive (Exclusion)
    {0x10A00, 0x10A58, 69},	// Kharoshthi (Exclusion)
    {0x10A60, 0x10A7F, 103},	// Old_South_Arabian (Exclusion)
    {0x10A80, 0x10A9F, 99},	// Old_North_Arabian (Exclusion)
    {0x10AC0, 0x10AF6, 80},	// Manichaean (Exclusion)
    {0x10B00, 0x10B3F, 33},	// Avestan (Exclusion)
    {0x10B40, 0x10B5F, 65},	// Inscriptional_Parthian (Exclusion)
    {0x10B60, 0x10B7F, 64},	// Inscriptional_Pahlavi (Exclusion)
    {0x10B80, 0x10BAF, 113},	// Psalter_Pahlavi (Exclusion)
    {0x10C00, 0x10C48, 104},	// Old_Turkic (Exclusion)
    {0x10C80, 0x10CFF, 97},	// Old_Hungarian (Exclusion)
    {0x10D00, 0x10D39, 151},	// Hanifi_Rohingya (Limited_Use)
    {0x10D40, 0x10D8F, 55},	// Garay (Exclusion)
    {0x10E60, 0x10E7E, 3},	// Arabic (Not_XID)
    {0x10E80, 0x10EB1, 141},	// Yezidi (Exclusion)
    {0x10EC2, 0x10EFF, 3},	// Arabic (Uncommon_Use)
    {0x10F00, 0x10F27, 102},	// Old_Sogdian (Exclusion)
    {0x10F30, 0x10F59, 123},	// Sogdian (Exclusion)
    {0x10F70, 0x10F89, 105},	// Old_Uyghur (Exclusion)
    {0x10FB0, 0x10FCB, 43},	// Chorasmian (Exclusion)
    {0x10FE0, 0x10FF6, 54},	// Elymaic (Exclusion)
    {0x11000, 0x1107F, 37},	// Brahmi (Exclusion)
    {0x11080, 0x110CD, 67},	// Kaithi (Exclusion)
    {0x110D0, 0x110F9, 124},	// Sora_Sompeng (Exclusion)
    {0x11100, 0x11147, 148},	// Chakma (Limited_Use)
    {0x11150, 0x11176, 78},	// Mahajani (Exclusion)
    {0x11180, 0x111DF, 118},	// Sharada (Exclusion)
    {0x111E1, 0x111F4, 25},	// Sinhala (Not_XID)
    {0x11200, 0x11241, 71},	// Khojki (Exclusion)
    {0x11280, 0x112A9, 90},	// Multani (Exclusion)
    {0x112B0, 0x112F9, 72},	// Khudawadi (Exclusion)
    {0x11300, 0x11339, 58},	// Grantha (Exclusion)
    {0x1133B, 0x1133B, 1},	// Inherited (Uncommon_Use)
    {0x1133C, 0x11374, 58},	// Grantha
    {0x11380, 0x113E2, 137},	// Tulu_Tigalari (Exclusion)
    {0x11400, 0x11461, 161},	// Newa (Limited_Use)
    {0x11480, 0x114D9, 133},	// Tirhuta (Exclusion)
    {0x11580, 0x115DD, 120},	// Siddham (Exclusion)
    {0x11600, 0x11659, 87},	// Modi (Exclusion)
    {0x11660, 0x1166C, 88},	// Mongolian (Exclusion Not_XID)
    {0x11680, 0x116C9, 130},	// Takri (Exclusion)
    {0x116D0, 0x116E3, 23},	// Myanmar (Uncommon_Use)
    {0x11700, 0x11746, 31},	// Ahom (Exclusion)
    {0x11800, 0x1183B, 50},	// Dogra (Exclusion)
    {0x118A0, 0x118FF, 140},	// Warang_Citi (Exclusion)
    {0x11900, 0x11959, 49},	// Dives_Akuru (Exclusion)
    {0x119A0, 0x119E4, 93},	// Nandinagari (Exclusion)
    {0x11A00, 0x11A47, 142},	// Zanabazar_Square (Exclusion)
    {0x11A50, 0x11AA2, 125},	// Soyombo (Exclusion)
    {0x11AB0, 0x11ABF, 147},	// Canadian_Aboriginal (Limited_Use)
    {0x11AC0, 0x11AF8, 109},	// Pau_Cin_Hau (Exclusion)
    {0x11B00, 0x11B0A, 8},	// Devanagari (Not_XID)
    {0x11B60, 0x11B67, 118},	// Sharada (Exclusion)
    {0x11BC0, 0x11BF9, 126},	// Sunuwar (Exclusion)
    {0x11C00, 0x11C6C, 36},	// Bhaiksuki (Exclusion)
    {0x11C70, 0x11CB6, 81},	// Marchen (Exclusion Not_XID)
    {0x11D00, 0x11D59, 82},	// Masaram_Gondi (Exclusion)
    {0x11D60, 0x11DA9, 59},	// Gunjala_Gondi (Exclusion)
    {0x11DB0, 0x11DE9, 135},	// Tolong_Siki (Exclusion)
    {0x11DF0, 0x11DF1, 5},	// Bengali (Obsolete)
    {0x11EE0, 0x11EF8, 79},	// Makasar (Exclusion)
    {0x11F00, 0x11F5A, 68},	// Kawi (Exclusion)
    {0x11FB0, 0x11FB0, 156},	// Lisu (Limited_Use)
    {0x11FC0, 0x11FFF, 26},	// Tamil (Not_XID)
    {0x12000, 0x125A7, 45},	// Cuneiform (Exclusion)
    {0x125A8, 0x1264B, 112},	// Proto_Cuneiform (Exclusion)
    {0x1264C, 0x12686, 45},	// Cuneiform (Exclusion)
    {0x12F90, 0x12FF2, 47},	// Cypro_Minoan (Exclusion)
    {0x13000, 0x143FA, 52},	// Egyptian_Hieroglyphs (Exclusion)
    {0x14400, 0x14646, 32},	// Anatolian_Hieroglyphs (Exclusion)
    {0x16100, 0x16139, 60},	// Gurung_Khema (Exclusion)
    {0x16800, 0x16A38, 145},	// Bamum (Limited_Use)
    {0x16A40, 0x16A6F, 89},	// Mro (Uncommon_Use Exclusion)
    {0x16A70, 0x16AC9, 131},	// Tangsa (Exclusion)
    {0x16AD0, 0x16AF5, 34},	// Bassa_Vah (Exclusion)
    {0x16B00, 0x16B8F, 107},	// Pahawh_Hmong (Exclusion)
    {0x16D40, 0x16D79, 73},	// Kirat_Rai (Exclusion)
    {0x16E40, 0x16E9A, 83},	// Medefaidrin (Exclusion)
    {0x16EA0, 0x16ED3, 35},	// Beria_Erfe (Exclusion)
    {0x16F00, 0x16F9F, 159},	// Miao (Limited_Use)
    {0x16FE0, 0x16FE0, 132},	// Tangut (Exclusion)
    {0x16FE1, 0x16FE1, 94},	// Nushu (Exclusion)
    {0x16FE2, 0x16FE3, 15},	// Han (Not_XID)
    {0x16FE4, 0x16FE4, 70},	// Khitan_Small_Script (Exclusion)
    {0x16FF0, 0x16FF6, 15},	// Han (Obsolete)
    {0x17000, 0x18AFF, 132},	// Tangut (Exclusion)
    {0x18B00, 0x18CFF, 70},	// Khitan_Small_Script (Exclusion)
    {0x18D00, 0x18DF2, 132},	// Tangut (Exclusion)
    {0x18E00, 0x191D2, 66},	// Jurchen (Exclusion)
    {0x1AFF0, 0x1B000, 18},	// Katakana (Uncommon_Use)
    {0x1B001, 0x1B11F, 17},	// Hiragana (Obsolete)
    {0x1B120, 0x1B122, 18},	// Katakana (Obsolete)
    {0x1B123, 0x1B123, 17},	// Hiragana (Not_NFKC)
    {0x1B124, 0x1B128, 18},	// Katakana (Not_NFKC)
    {0x1B132, 0x1B152, 17},	// Hiragana (Obsolete)
    {0x1B155, 0x1B168, 18},	// Katakana (Obsolete)
    {0x1B170, 0x1B2FB, 94},	// Nushu (Exclusion)
    {0x1BC00, 0x1BC9F, 51},	// Duployan (Exclusion)
    {0x1BCA0, 0x1CEFD, 0},	// Common (Default_Ignorable)
    {0x1CF00, 0x1CF46, 1},	// Inherited
    {0x1CF50, 0x1D126, 0},	// Common (Technical Not_XID)
    {0x1D127, 0x1D128, 1},	// Inherited
    {0x1D129, 0x1D166, 0},	// Common (Technical Not_XID)
    {0x1D167, 0x1D169, 1},	// Inherited
    {0x1D16A, 0x1D17A, 0},	// Common (Technical Not_XID)
    {0x1D17B, 0x1D182, 1},	// Inherited
    {0x1D183, 0x1D184, 0},	// Common (Technical Not_XID)
    {0x1D185, 0x1D18B, 1},	// Inherited
    {0x1D18C, 0x1D1A9, 0},	// Common (Technical Not_XID)
    {0x1D1AA, 0x1D1AD, 1},	// Inherited
    {0x1D1AE, 0x1D1FF, 0},	// Common (Technical Not_XID)
    {0x1D200, 0x1D245, 11},	// Greek (Obsolete Not_XID)
    {0x1D250, 0x1D25A, 0},	// Common
    {0x1D25B, 0x1D25C, 1},	// Inherited
    {0x1D25D, 0x1D7FF, 0},	// Common (Not_XID)
    {0x1D800, 0x1DAAF, 122},	// SignWriting (Exclusion Not_XID)
    {0x1DB00, 0x1DB1C, 0},	// Common (Not_XID)
    {0x1DF00, 0x1DFF2, 2},	// Latin
    {0x1DFF3, 0x1DFF4, 11},	// Greek (Not_NFKC)
    {0x1DFF5, 0x1DFFF, 2},	// Latin (Not_NFKC)
    {0x1E000, 0x1E02A, 56},	// Glagolitic (Exclusion)
    {0x1E030, 0x1E08F, 7},	// Cyrillic (Not_NFKC)
    {0x1E100, 0x1E14F, 163},	// Nyiakeng_Puachue_Hmong (Limited_Use)
    {0x1E290, 0x1E2AE, 136},	// Toto (Exclusion)
    {0x1E2C0, 0x1E2FF, 175},	// Wancho (Limited_Use)
    {0x1E4D0, 0x1E4F9, 92},	// Nag_Mundari (Exclusion)
    {0x1E5D0, 0x1E5FF, 96},	// Ol_Onal (Exclusion)
    {0x1E6C0, 0x1E6FF, 129},	// Tai_Yo (Exclusion)
    {0x1E7E0, 0x1E7FE, 9},	// Ethiopic
    {0x1E800, 0x1E8D6, 84},	// Mende_Kikakui (Exclusion)
    {0x1E900, 0x1E95F, 143},	// Adlam (Limited_Use)
    {0x1EC71, 0x1ED3D, 0},	// Common (Not_XID)
    {0x1EE00, 0x1EEF1, 3},	// Arabic (Not_NFKC)
    {0x1F000, 0x1F1FF, 0},	// Common (Not_XID)
    {0x1F200, 0x1F200, 17},	// Hiragana (Not_NFKC)
    {0x1F201, 0x1FBFA, 0},	// Common (Not_NFKC)
    {0x20000, 0x33479, 15},	// Han (Uncommon_Use)
    {0x3D000, 0x3FC3F, 117},	// Seal (Exclusion)
    {0xE0001, 0xE007F, 0},	// Common (Deprecated)
    {0xE0100, 0xE01EF, 1},	// Inherited (Default_Ignorable)
    // clang-format on
};

const struct scx scx_list[] = {
    {0x00B7, 0x00B7, GC_Po, "\x21\x29\x2c\x33\x35\x0a\x38\x3b\x39\x0b\x0f\x02\x4d\x4e\x64\x77"},	// Avst Cari Copt Dupl Elba Geor Glag Gong Goth Grek Hani Latn Lydi Mahj Perm Shaw
    {0x02BC, 0x02BC, GC_Lm, "\x05\x07\x08\x02\x9c\x1d\x88"},	// Beng Cyrl Deva Latn Lisu Thai Toto
    {0x02C7, 0x02C7, GC_Lm, "\x06\x02"},	// Bopo Latn                     
    {0x02C9, 0x02CB, GC_Lm, "\x06\x02"},	// Bopo Latn                     
    {0x02CD, 0x02CD, GC_Lm, "\x02\x9c"},	// Latn Lisu                     
    {0x02D7, 0x02D7, GC_Sk, "\x02\x1d"},	// Latn Thai                      (Not_XID)
    {0x02D9, 0x02D9, GC_Sk, "\x06\x02"},	// Bopo Latn                      (Not_NFKC)
    {0x0300, 0x0300, GC_Mn, "\x96\x2c\x07\x0b\x02\x64\x7e\xaa"},	// Cher Copt Cyrl Grek Latn Perm Sunu Tale
    {0x0301, 0x0301, GC_Mn, "\x96\x07\x0b\x02\xa5\x7e\xaa\x86"},	// Cher Cyrl Grek Latn Osge Sunu Tale Todr
    {0x0302, 0x0302, GC_Mn, "\x96\x07\x02\xad"},	// Cher Cyrl Latn Tfng           
    {0x0303, 0x0303, GC_Mn, "\x38\x02\x7e\xa9\x1d"},	// Glag Latn Sunu Syrc Thai      
    {0x0304, 0x0304, GC_Mn, "\x2a\x96\x2c\x07\x39\x0b\x02\xa5\xa9\xad\x86"},	// Aghb Cher Copt Cyrl Goth Grek Latn Osge Syrc Tfng Todr
    {0x0305, 0x0305, GC_Mn, "\x2c\x35\x38\x39\x12\x02"},	// Copt Elba Glag Goth Kana Latn  (Uncommon_Use)
    {0x0306, 0x0306, GC_Mn, "\x07\x0b\x02\x64\xad"},	// Cyrl Grek Latn Perm Tfng      
    {0x0307, 0x0307, GC_Mn, "\x2c\x33\x10\x02\x64\xa9\xaa\xad\x86"},	// Copt Dupl Hebr Latn Perm Syrc Tale Tfng Todr
    {0x0308, 0x0308, GC_Mn, "\x04\x07\x33\x39\x0b\x10\x02\x64\xa9\xaa\xad"},	// Armn Cyrl Dupl Goth Grek Hebr Latn Perm Syrc Tale Tfng
    {0x0309, 0x0309, GC_Mn, "\x02\xad"},	// Latn Tfng                     
    {0x030A, 0x030A, GC_Mn, "\x33\x02\xa9"},	// Dupl Latn Syrc                
    {0x030B, 0x030B, GC_Mn, "\x96\x07\x02\xa5"},	// Cher Cyrl Latn Osge           
    {0x030C, 0x030C, GC_Mn, "\x96\x02\xaa"},	// Cher Latn Tale                
    {0x030D, 0x030D, GC_Mn, "\x02\x7e"},	// Latn Sunu                      (Uncommon_Use)
    {0x030E, 0x030E, GC_Mn, "\x09\x02"},	// Ethi Latn                     
    {0x0310, 0x0310, GC_Mn, "\x02\x7e"},	// Latn Sunu                     
    {0x0311, 0x0311, GC_Mn, "\x07\x02\x86"},	// Cyrl Latn Todr                
    {0x0313, 0x0313, GC_Mn, "\x0b\x02\x64\x86"},	// Grek Latn Perm Todr           
    {0x0323, 0x0323, GC_Mn, "\x96\x33\x12\x02\xa9\xad"},	// Cher Dupl Kana Latn Syrc Tfng 
    {0x0324, 0x0324, GC_Mn, "\x96\x33\x02\xa9"},	// Cher Dupl Latn Syrc           
    {0x0325, 0x0325, GC_Mn, "\x02\xa9"},	// Latn Syrc                     
    {0x032D, 0x032D, GC_Mn, "\x02\x7e\xa9"},	// Latn Sunu Syrc                
    {0x032E, 0x032E, GC_Mn, "\x02\xa9"},	// Latn Syrc                     
    {0x0330, 0x0330, GC_Mn, "\x96\x02\xa9"},	// Cher Latn Syrc                
    {0x0331, 0x0331, GC_Mn, "\x2a\x96\x39\x02\x7e\xa9\x1d"},	// Aghb Cher Goth Latn Sunu Syrc Thai
    {0x0342, 0x0345, GC_Mn, "\x0b"},	// Grek                          
    {0x0358, 0x0358, GC_Mn, "\x02\xa5"},	// Latn Osge                      (Uncommon_Use)
    {0x035E, 0x035E, GC_Mn, "\x2a\x02\x86"},	// Aghb Latn Todr                
    {0x0363, 0x036F, GC_Mn, "\x02"},	// Latn                           (Obsolete)
    {0x0374, 0x0375, GC_Lm, "\x2c\x0b"},	// Copt Grek                      (Not_NFKC)
    {0x0483, 0x0483, GC_Mn, "\x07\x64"},	// Cyrl Perm                      (Obsolete)
    {0x0484, 0x0484, GC_Mn, "\x07\x38"},	// Cyrl Glag                      (Technical Obsolete)
    {0x0485, 0x0486, GC_Mn, "\x07\x02"},	// Cyrl Latn                      (Technical Obsolete)
    {0x0487, 0x0487, GC_Mn, "\x07\x38"},	// Cyrl Glag                      (Technical Obsolete)
    {0x0589, 0x0589, GC_Po, "\x04\x0a\x38"},	// Armn Geor Glag                 (Not_XID)
    {0x060C, 0x060C, GC_Po, "\x03\x37\xa2\x97\xa9\x1c\x8d"},	// Arab Gara Nkoo Rohg Syrc Thaa Yezi (Not_XID)
    {0x061B, 0x061B, GC_Po, "\x03\x37\xa2\x97\xa9\x1c\x8d"},	// Arab Gara Nkoo Rohg Syrc Thaa Yezi (Not_XID)
    {0x061C, 0x061C, GC_Cf, "\x03\xa9\x1c"},	// Arab Syrc Thaa                 (Default_Ignorable)
    {0x061F, 0x061F, GC_Po, "\x8f\x03\x37\xa2\x97\xa9\x1c\x8d"},	// Adlm Arab Gara Nkoo Rohg Syrc Thaa Yezi (Not_XID)
    {0x0640, 0x0640, GC_Lm, "\x8f\x03\x9d\x50\x69\x71\x97\x7b\xa9"},	// Adlm Arab Mand Mani Ougr Phlp Rohg Sogd Syrc (Obsolete)
    {0x064B, 0x0655, GC_Mn, "\x03\xa9"},	// Arab Syrc                     
    {0x0660, 0x0669, GC_Nd, "\x03\x1c\x8d"},	// Arab Thaa Yezi                
    {0x0670, 0x0670, GC_Mn, "\x03\xa9"},	// Arab Syrc                     
    {0x06D4, 0x06D4, GC_Po, "\x03\x97"},	// Arab Rohg                      (Not_XID)
    {0x0951, 0x0951, GC_Mn, "\x05\x08\x3a\x0c\x0d\x13\x02\x16\x5d\xa1\x18\x76\x1a\x1b\x85"},	// Beng Deva Gran Gujr Guru Knda Latn Mlym Nand Newa Orya Shrd Taml Telu Tirh (Obsolete)
    {0x0952, 0x0952, GC_Mn, "\x05\x08\x3a\x0c\x0d\x13\x02\x16\xa1\x18\x1a\x1b\x85"},	// Beng Deva Gran Gujr Guru Knda Latn Mlym Newa Orya Taml Telu Tirh (Obsolete)
    {0x0964, 0x0964, GC_Po, "\x05\x08\x32\x3b\x52\x3a\x0c\x0d\x13\x4e\x16\x5d\x60\x18\x48\x19\xa8\x82\x1a\x1b\x85"},	// Beng Deva Dogr Gong Gonm Gran Gujr Guru Knda Mahj Mlym Nand Onao Orya Sind Sinh Sylo Takr Taml Telu Tirh (Not_XID)
    {0x0965, 0x0965, GC_Po, "\x05\x08\x32\x3b\x52\x3a\x0c\x3c\x0d\x13\x9b\x4e\x16\x5d\x60\x18\x48\x19\xa8\x82\x1a\x1b\x85"},	// Beng Deva Dogr Gong Gonm Gran Gujr Gukh Guru Knda Limb Mahj Mlym Nand Onao Orya Sind Sinh Sylo Takr Taml Telu Tirh (Not_XID)
    {0x0966, 0x096F, GC_Nd, "\x08\x32\x43\x4e"},	// Deva Dogr Kthi Mahj           
    {0x09E6, 0x09EF, GC_Nd, "\x05\x94\xa8"},	// Beng Cakm Sylo                
    {0x0A66, 0x0A6F, GC_Nd, "\x0d\x5a"},	// Guru Mult                      (Uncommon_Use)
    {0x0AE6, 0x0AEF, GC_Nd, "\x0c\x47"},	// Gujr Khoj                     
    {0x0B83, 0x0B83, GC_Lo, "\x13\x16\x1a\x1b"},	// Knda Mlym Taml Telu           
    {0x0BE6, 0x0BF3, GC_Nd, "\x3a\x1a"},	// Gran Taml                      (Uncommon_Use)
    {0x0CE6, 0x0CEF, GC_Nd, "\x13\x5d\x89"},	// Knda Nand Tutg                
    {0x1040, 0x1049, GC_Nd, "\x94\x17\xaa"},	// Cakm Mymr Tale                
    {0x10FB, 0x10FB, GC_Po, "\x0a\x38\x02"},	// Geor Glag Latn                 (Not_XID)
    {0x16EB, 0x16ED, GC_Po, "\x73"},	// Runr                           (Exclusion Not_XID)
    {0x1735, 0x1736, GC_Po, "\x28\x3d\x80\x7f"},	// Buhd Hano Tagb Tglg            (Exclusion Not_XID)
    {0x1802, 0x1803, GC_Po, "\x58\x6e"},	// Mong Phag                      (Exclusion Not_XID)
    {0x1805, 0x1805, GC_Po, "\x58\x6e"},	// Mong Phag                      (Exclusion Not_XID)
    {0x1CD0, 0x1CD0, GC_Mn, "\x05\x08\x3a\x13"},	// Beng Deva Gran Knda            (Obsolete)
    {0x1CD1, 0x1CD1, GC_Mn, "\x08"},	// Deva                           (Obsolete)
    {0x1CD2, 0x1CD2, GC_Mn, "\x05\x08\x3a\x13"},	// Beng Deva Gran Knda            (Obsolete)
    {0x1CD3, 0x1CD3, GC_Po, "\x08\x3a\x13"},	// Deva Gran Knda                 (Obsolete Not_XID)
    {0x1CD4, 0x1CD4, GC_Mn, "\x08"},	// Deva                           (Obsolete)
    {0x1CD5, 0x1CD5, GC_Mn, "\x05\x08\xa1\x1b\x85"},	// Beng Deva Newa Telu Tirh       (Obsolete)
    {0x1CD6, 0x1CD6, GC_Mn, "\x05\x08\x1b"},	// Beng Deva Telu                 (Obsolete)
    {0x1CD7, 0x1CD7, GC_Mn, "\x08\xa1\x76"},	// Deva Newa Shrd                 (Obsolete)
    {0x1CD8, 0x1CD8, GC_Mn, "\x05\x08\xa1\x1b"},	// Beng Deva Newa Telu            (Obsolete)
    {0x1CD9, 0x1CD9, GC_Mn, "\x08\x76"},	// Deva Shrd                      (Obsolete)
    {0x1CDA, 0x1CDA, GC_Mn, "\x08\x13\x16\x18\x1a\x1b"},	// Deva Knda Mlym Orya Taml Telu  (Obsolete)
    {0x1CDB, 0x1CDB, GC_Mn, "\x08"},	// Deva                           (Obsolete)
    {0x1CDC, 0x1CDD, GC_Mn, "\x08\x76"},	// Deva Shrd                      (Obsolete)
    {0x1CDE, 0x1CDF, GC_Mn, "\x08"},	// Deva                           (Obsolete)
    {0x1CE0, 0x1CE0, GC_Mn, "\x08\x76"},	// Deva Shrd                      (Obsolete)
    {0x1CE1, 0x1CE1, GC_Mc, "\x05\x08"},	// Beng Deva                      (Obsolete)
    {0x1CE2, 0x1CE2, GC_Mn, "\x08\xa1\x85"},	// Deva Newa Tirh                 (Obsolete)
    {0x1CE3, 0x1CE8, GC_Mn, "\x08"},	// Deva                           (Obsolete)
    {0x1CE9, 0x1CE9, GC_Lo, "\x08\x5d\xa1"},	// Deva Nand Newa                 (Obsolete)
    {0x1CEA, 0x1CEA, GC_Lo, "\x05\x08\x76"},	// Beng Deva Shrd                 (Obsolete)
    {0x1CEB, 0x1CEB, GC_Lo, "\x08\xa1"},	// Deva Newa                      (Obsolete)
    {0x1CEC, 0x1CEC, GC_Lo, "\x08"},	// Deva                           (Obsolete)
    {0x1CED, 0x1CED, GC_Mn, "\x05\x08\xa1\x76"},	// Beng Deva Newa Shrd            (Obsolete)
    {0x1CEE, 0x1CF1, GC_Lo, "\x08"},	// Deva                           (Obsolete)
    {0x1CF2, 0x1CF2, GC_Lo, "\x05\x08\x3a\x13\x16\x5d\x18\x19\x1b\x85\x89"},	// Beng Deva Gran Knda Mlym Nand Orya Sinh Telu Tirh Tutg (Obsolete)
    {0x1CF3, 0x1CF3, GC_Lo, "\x08\x3a"},	// Deva Gran                      (Obsolete)
    {0x1CF4, 0x1CF4, GC_Mn, "\x08\x3a\x13\x89"},	// Deva Gran Knda Tutg            (Obsolete)
    {0x1CF5, 0x1CF7, GC_Lo, "\x05"},	// Beng                           (Obsolete)
    {0x1CF8, 0x1CF9, GC_Mn, "\x08\x3a"},	// Deva Gran                      (Obsolete)
    {0x1CFA, 0x1CFA, GC_Lo, "\x5d"},	// Nand                           (Exclusion)
    {0x1DC0, 0x1DC1, GC_Mn, "\x0b"},	// Grek                           (Technical Obsolete)
    {0x1DF8, 0x1DF8, GC_Mn, "\x07\x02\xa9"},	// Cyrl Latn Syrc                
    {0x1DFA, 0x1DFA, GC_Mn, "\xa9"},	// Syrc                           (Limited_Use Technical)
    {0x202F, 0x202F, GC_Zs, "\x02\x58\x6e"},	// Latn Mong Phag                 (Not_NFKC)
    {0x204F, 0x204F, GC_Po, "\x8f\x03"},	// Adlm Arab                      (Not_XID)
    {0x205A, 0x205A, GC_Po, "\x29\x0a\x38\x61\x4c\x68"},	// Cari Geor Glag Hung Lyci Orkh  (Obsolete Not_XID)
    {0x205D, 0x205D, GC_Po, "\x29\x0b\x61\x56"},	// Cari Grek Hung Mero            (Obsolete Not_XID)
    {0x20F0, 0x20F0, GC_Mn, "\x08\x3a\x02"},	// Deva Gran Latn                
    {0x2E17, 0x2E17, GC_Pd, "\x2c\x02"},	// Copt Latn                      (Not_XID)
    {0x2E30, 0x2E30, GC_Po, "\x21\x68"},	// Avst Orkh                      (Exclusion Not_XID)
    {0x2E31, 0x2E31, GC_Po, "\x21\x29\x0a\x61\x43\x4d\x74"},	// Avst Cari Geor Hung Kthi Lydi Samr (Obsolete Not_XID)
    {0x2E3C, 0x2E3C, GC_Po, "\x33"},	// Dupl                           (Exclusion Not_XID)
    {0x2E41, 0x2E41, GC_Po, "\x8f\x03\x61"},	// Adlm Arab Hung                 (Not_XID)
    {0x2E43, 0x2E43, GC_Po, "\x07\x38"},	// Cyrl Glag                      (Not_XID)
    {0x2FF0, 0x2FFF, GC_So, "\x0f\x84"},	// Hani Tang                      (Not_XID)
    {0x3001, 0x3001, GC_Po, "\x06\x0e\x0f\x11\x12\x58\xb0"},	// Bopo Hang Hani Hira Kana Mong Yiii (Not_XID)
    {0x3002, 0x3002, GC_Po, "\x06\x0e\x0f\x11\x12\x58\x6e\xb0"},	// Bopo Hang Hani Hira Kana Mong Phag Yiii (Not_XID)
    {0x3003, 0x3003, GC_Po, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Not_XID)
    {0x3006, 0x3006, GC_Lo, "\x0f"},	// Hani                          
    {0x3008, 0x3009, GC_Ps, "\x06\x0e\x0f\x11\x12\x58\x1e\xb0"},	// Bopo Hang Hani Hira Kana Mong Tibt Yiii (Not_XID)
    {0x300A, 0x300B, GC_Ps, "\x06\x0e\x0f\x11\x12\x9c\x58\x1e\xb0"},	// Bopo Hang Hani Hira Kana Lisu Mong Tibt Yiii (Not_XID)
    {0x300C, 0x3011, GC_Ps, "\x06\x0e\x0f\x11\x12\xb0"},	// Bopo Hang Hani Hira Kana Yiii  (Not_XID)
    {0x3013, 0x3013, GC_So, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Not_XID)
    {0x3014, 0x301B, GC_Ps, "\x06\x0e\x0f\x11\x12\xb0"},	// Bopo Hang Hani Hira Kana Yiii  (Not_XID)
    {0x301C, 0x301F, GC_Pd, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Not_XID)
    {0x302A, 0x302D, GC_Mn, "\x06\x0f"},	// Bopo Hani                     
    {0x3030, 0x3030, GC_Pd, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Not_XID)
    {0x3031, 0x3035, GC_Lm, "\x11\x12"},	// Hira Kana                     
    {0x3037, 0x3037, GC_So, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Not_XID)
    {0x303C, 0x303D, GC_Lo, "\x0f\x11\x12"},	// Hani Hira Kana                
    {0x303E, 0x303F, GC_So, "\x0f"},	// Hani                           (Not_XID)
    {0x3099, 0x309C, GC_Mn, "\x11\x12"},	// Hira Kana                      (Uncommon_Use)
    {0x30A0, 0x30A0, GC_Pd, "\x11\x12"},	// Hira Kana                     
    {0x30FB, 0x30FB, GC_Po, "\x06\x0e\x0f\x11\x12\xb0"},	// Bopo Hang Hani Hira Kana Yiii 
    {0x30FC, 0x30FC, GC_Lm, "\x11\x12"},	// Hira Kana                     
    {0x3190, 0x319F, GC_So, "\x0f"},	// Hani                           (Not_XID)
    {0x31C0, 0x31E5, GC_So, "\x0f"},	// Hani                           (Not_XID)
    {0x31EF, 0x31EF, GC_So, "\x0f\x84"},	// Hani Tang                      (Not_XID)
    {0x3220, 0x3247, GC_No, "\x0f"},	// Hani                           (Not_NFKC)
    {0x3280, 0x32B0, GC_No, "\x0f"},	// Hani                           (Not_NFKC)
    {0x32C0, 0x32CB, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
    {0x32FF, 0x32FF, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
    {0x3358, 0x3370, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
    {0x337B, 0x337F, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
    {0x33E0, 0x33FE, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
    {0xA66F, 0xA66F, GC_Mn, "\x07\x38"},	// Cyrl Glag                      (Uncommon_Use)
    {0xA700, 0xA707, GC_Sk, "\x0f\x02"},	// Hani Latn                      (Obsolete Not_XID)
    {0xA830, 0xA832, GC_No, "\x08\x32\x0c\x0d\x47\x13\x43\x4e\x16\x57\x5d\x76\x48\x82\x85\x89"},	// Deva Dogr Gujr Guru Khoj Knda Kthi Mahj Mlym Modi Nand Shrd Sind Takr Tirh Tutg (Not_XID)
    {0xA833, 0xA835, GC_No, "\x08\x32\x0c\x0d\x47\x13\x43\x4e\x57\x5d\x76\x48\x82\x85\x89"},	// Deva Dogr Gujr Guru Khoj Knda Kthi Mahj Modi Nand Shrd Sind Takr Tirh Tutg (Not_XID)
    {0xA836, 0xA837, GC_So, "\x08\x32\x0c\x0d\x47\x43\x4e\x57\x48\x82\x85"},	// Deva Dogr Gujr Guru Khoj Kthi Mahj Modi Sind Takr Tirh (Not_XID)
    {0xA838, 0xA838, GC_Sc, "\x08\x32\x0c\x0d\x47\x43\x4e\x57\x76\x48\x82\x85"},	// Deva Dogr Gujr Guru Khoj Kthi Mahj Modi Shrd Sind Takr Tirh (Not_XID)
    {0xA839, 0xA839, GC_So, "\x08\x32\x0c\x0d\x47\x43\x4e\x57\x48\x82\x85"},	// Deva Dogr Gujr Guru Khoj Kthi Mahj Modi Sind Takr Tirh (Not_XID)
    {0xA8F1, 0xA8F1, GC_Mn, "\x05\x08\x89"},	// Beng Deva Tutg                 (Obsolete)
    {0xA8F3, 0xA8F3, GC_Lo, "\x08\x1a"},	// Deva Taml                      (Obsolete)
    {0xA92E, 0xA92E, GC_Po, "\x99\x02\x17"},	// Kali Latn Mymr                 (Not_XID)
    {0xA9CF, 0xA9CF, GC_Lm, "\x27\x98"},	// Bugi Java                      (Limited_Use Uncommon_Use)
    {0xFD3E, 0xFD3F, GC_Pe, "\x03\xa2"},	// Arab Nkoo                      (Technical Not_XID)
    {0xFDF2, 0xFDF2, GC_Lo, "\x03\x1c"},	// Arab Thaa                      (Not_NFKC)
    {0xFDFD, 0xFDFD, GC_So, "\x03\x1c"},	// Arab Thaa                      (Technical Not_XID)
    {0xFE45, 0xFE46, GC_Po, "\x06\x0e\x0f\x11\x12"},	// Bopo Hang Hani Hira Kana       (Technical Not_XID)
    {0xFF61, 0xFF65, GC_Po, "\x06\x0e\x0f\x11\x12\xb0"},	// Bopo Hang Hani Hira Kana Yiii  (Not_NFKC)
    {0xFF70, 0xFF70, GC_Lm, "\x11\x12"},	// Hira Kana                      (Not_NFKC)
    {0xFF9E, 0xFF9F, GC_Lm, "\x11\x12"},	// Hira Kana                      (Not_NFKC)
    {0x10100, 0x10101, GC_Po, "\x2f\x2e\x4b"},	// Cpmn Cprt Linb                 (Exclusion Not_XID)
    {0x10102, 0x10102, GC_Po, "\x2e\x4b"},	// Cprt Linb                      (Exclusion Not_XID)
    {0x10107, 0x10133, GC_No, "\x2e\x4a\x4b"},	// Cprt Lina Linb                 (Exclusion Not_XID)
    {0x10137, 0x1013F, GC_So, "\x2e\x4b"},	// Cprt Linb                      (Exclusion Not_XID)
    {0x102E0, 0x102FB, GC_Mn, "\x03\x2c"},	// Arab Copt                      (Obsolete)
    {0x10AF2, 0x10AF2, GC_Po, "\x50\x69"},	// Mani Ougr                      (Exclusion Not_XID)
    {0x11301, 0x11301, GC_Mn, "\x3a\x1a"},	// Gran Taml                     
    {0x11303, 0x11303, GC_Mc, "\x3a\x1a"},	// Gran Taml                     
    {0x1133B, 0x1133C, GC_Mn, "\x3a\x1a"},	// Gran Taml                      (Uncommon_Use)
    {0x11FD0, 0x11FD1, GC_No, "\x3a\x1a"},	// Gran Taml                      (Not_XID)
    {0x11FD3, 0x11FD3, GC_No, "\x3a\x1a"},	// Gran Taml                      (Not_XID)
    {0x12550, 0x12586, GC_Nl, "\x70\x2d"},	// Pcun Xsux                      (Exclusion)
    {0x1258C, 0x1258D, GC_Nl, "\x70\x2d"},	// Pcun Xsux                      (Exclusion)
    {0x1259A, 0x125A7, GC_Nl, "\x70\x2d"},	// Pcun Xsux                      (Exclusion)
    {0x1BCA0, 0x1BCA3, GC_Cf, "\x33"},	// Dupl                           (Default_Ignorable)
    {0x1D360, 0x1D371, GC_No, "\x0f"},	// Hani                           (Not_XID)
    {0x1F250, 0x1F251, GC_So, "\x0f"},	// Hani                           (Not_NFKC)
};

const char *const all_scripts[] = {
    // clang-format off
    // Recommended Scripts (not need to add them)
    // https://www.unicode.org/reports/tr31/#Table_Recommended_Scripts
    "Common",	// 0
    "Inherited",	// 1
    "Latin",	// 2
    "Arabic",	// 3
    "Armenian",	// 4
    "Bengali",	// 5
    "Bopomofo",	// 6
    "Cyrillic",	// 7
    "Devanagari",	// 8
    "Ethiopic",	// 9
    "Georgian",	// 10
    "Greek",	// 11
    "Gujarati",	// 12
    "Gurmukhi",	// 13
    "Hangul",	// 14
    "Han",	// 15
    "Hebrew",	// 16
    "Hiragana",	// 17
    "Katakana",	// 18
    "Kannada",	// 19
    "Khmer",	// 20
    "Lao",	// 21
    "Malayalam",	// 22
    "Myanmar",	// 23
    "Oriya",	// 24
    "Sinhala",	// 25
    "Tamil",	// 26
    "Telugu",	// 27
    "Thaana",	// 28
    "Thai",	// 29
    "Tibetan",	// 30
    // Excluded Scripts (but can be added expliclitly)
    // https://www.unicode.org/reports/tr31/#Table_Candidate_Characters_for_Exclusion_from_Identifiers
    "Ahom",	// 31
    "Anatolian_Hieroglyphs",	// 32
    "Avestan",	// 33
    "Bassa_Vah",	// 34
    "Beria_Erfe",	// 35
    "Bhaiksuki",	// 36
    "Brahmi",	// 37
    "Braille",	// 38
    "Buginese",	// 39
    "Buhid",	// 40
    "Carian",	// 41
    "Caucasian_Albanian",	// 42
    "Chorasmian",	// 43
    "Coptic",	// 44
    "Cuneiform",	// 45
    "Cypriot",	// 46
    "Cypro_Minoan",	// 47
    "Deseret",	// 48
    "Dives_Akuru",	// 49
    "Dogra",	// 50
    "Duployan",	// 51
    "Egyptian_Hieroglyphs",	// 52
    "Elbasan",	// 53
    "Elymaic",	// 54
    "Garay",	// 55
    "Glagolitic",	// 56
    "Gothic",	// 57
    "Grantha",	// 58
    "Gunjala_Gondi",	// 59
    "Gurung_Khema",	// 60
    "Hanunoo",	// 61
    "Hatran",	// 62
    "Imperial_Aramaic",	// 63
    "Inscriptional_Pahlavi",	// 64
    "Inscriptional_Parthian",	// 65
    "Jurchen",	// 66
    "Kaithi",	// 67
    "Kawi",	// 68
    "Kharoshthi",	// 69
    "Khitan_Small_Script",	// 70
    "Khojki",	// 71
    "Khudawadi",	// 72
    "Kirat_Rai",	// 73
    "Linear_A",	// 74
    "Linear_B",	// 75
    "Lycian",	// 76
    "Lydian",	// 77
    "Mahajani",	// 78
    "Makasar",	// 79
    "Manichaean",	// 80
    "Marchen",	// 81
    "Masaram_Gondi",	// 82
    "Medefaidrin",	// 83
    "Mende_Kikakui",	// 84
    "Meroitic_Cursive",	// 85
    "Meroitic_Hieroglyphs",	// 86
    "Modi",	// 87
    "Mongolian",	// 88
    "Mro",	// 89
    "Multani",	// 90
    "Nabataean",	// 91
    "Nag_Mundari",	// 92
    "Nandinagari",	// 93
    "Nushu",	// 94
    "Ogham",	// 95
    "Ol_Onal",	// 96
    "Old_Hungarian",	// 97
    "Old_Italic",	// 98
    "Old_North_Arabian",	// 99
    "Old_Permic",	// 100
    "Old_Persian",	// 101
    "Old_Sogdian",	// 102
    "Old_South_Arabian",	// 103
    "Old_Turkic",	// 104
    "Old_Uyghur",	// 105
    "Osmanya",	// 106
    "Pahawh_Hmong",	// 107
    "Palmyrene",	// 108
    "Pau_Cin_Hau",	// 109
    "Phags_Pa",	// 110
    "Phoenician",	// 111
    "Proto_Cuneiform",	// 112
    "Psalter_Pahlavi",	// 113
    "Rejang",	// 114
    "Runic",	// 115
    "Samaritan",	// 116
    "Seal",	// 117
    "Sharada",	// 118
    "Shavian",	// 119
    "Siddham",	// 120
    "Sidetic",	// 121
    "SignWriting",	// 122
    "Sogdian",	// 123
    "Sora_Sompeng",	// 124
    "Soyombo",	// 125
    "Sunuwar",	// 126
    "Tagalog",	// 127
    "Tagbanwa",	// 128
    "Tai_Yo",	// 129
    "Takri",	// 130
    "Tangsa",	// 131
    "Tangut",	// 132
    "Tirhuta",	// 133
    "Todhri",	// 134
    "Tolong_Siki",	// 135
    "Toto",	// 136
    "Tulu_Tigalari",	// 137
    "Ugaritic",	// 138
    "Vithkuqi",	// 139
    "Warang_Citi",	// 140
    "Yezidi",	// 141
    "Zanabazar_Square",	// 142
    // Limited Use Scripts
    // https://www.unicode.org/reports/tr31/#Table_Limited_Use_Scripts
    "Adlam",	// 143
    "Balinese",	// 144
    "Bamum",	// 145
    "Batak",	// 146
    "Canadian_Aboriginal",	// 147
    "Chakma",	// 148
    "Cham",	// 149
    "Cherokee",	// 150
    "Hanifi_Rohingya",	// 151
    "Javanese",	// 152
    "Kayah_Li",	// 153
    "Lepcha",	// 154
    "Limbu",	// 155
    "Lisu",	// 156
    "Mandaic",	// 157
    "Meetei_Mayek",	// 158
    "Miao",	// 159
    "New_Tai_Lue",	// 160
    "Newa",	// 161
    "Nko",	// 162
    "Nyiakeng_Puachue_Hmong",	// 163
    "Ol_Chiki",	// 164
    "Osage",	// 165
    "Saurashtra",	// 166
    "Sundanese",	// 167
    "Syloti_Nagri",	// 168
    "Syriac",	// 169
    "Tai_Le",	// 170
    "Tai_Tham",	// 171
    "Tai_Viet",	// 172
    "Tifinagh",	// 173
    "Vai",	// 174
    "Wancho",	// 175
    "Yi",	// 176
    "Unknown",	// 177
    // clang-format on
};

const struct nsm_ws nsm_letters[] = {
    // clang-format off
    { 0x0300,  /* NSM: GRAVE 300 */
      L"\u00C0\u00C8\u00CC\u00D2\u00D9\u00E0\u00E8\u00EC\u00F2\u00F9\u01DB\u01DC\u01F8\u01F9\u0400\u040D\u0450\u045D\u1E14\u1E15\u1E50\u1E51\u1E80\u1E81\u1EA6\u1EA7\u1EB0\u1EB1\u1EC0\u1EC1\u1ED2\u1ED3\u1EDC\u1EDD\u1EEA\u1EEB\u1EF2\u1EF3\u1F02\u1F03\u1F0A\u1F0B\u1F12\u1F13\u1F1A\u1F1B\u1F22\u1F23\u1F2A\u1F2B\u1F32\u1F33\u1F3A\u1F3B\u1F42\u1F43\u1F4A\u1F4B\u1F52\u1F53\u1F5B\u1F62\u1F63\u1F6A\u1F6B\u1F70\u1F72\u1F74\u1F76\u1F78\u1F7A\u1F7C\u1FBA\u1FC8\u1FCA\u1FD2\u1FDA\u1FE2\u1FEA\u1FF8\u1FFA" },
      /* ÀÈÌÒÙàèìòùǛǜǸǹЀЍѐѝḔḕṐṑẀẁẦầẰằỀềỒồỜờỪừỲỳἂἃἊἋἒἓἚἛἢἣἪἫἲἳἺἻὂὃὊὋὒὓὛὢὣὪὫὰὲὴὶὸὺὼᾺῈῊῒῚῢῪῸῺ */
    { 0x0301,  /* NSM: ACUTE 301 */
      L"\u00C1\u00C9\u00CD\u00D3\u00DA\u00DD\u00E1\u00E9\u00ED\u00F3\u00FA\u00FD\u0106\u0107\u0139\u013A\u0143\u0144\u0154\u0155\u015A\u015B\u0179\u017A\u01D7\u01D8\u01F4\u01F5\u01FA\u01FB\u01FC\u01FD\u01FE\u01FF\u0386\u0388\u0389\u038A\u038C\u038E\u038F\u0390\u03AC\u03AD\u03AE\u03AF\u03B0\u03CC\u03CD\u03CE\u03D3\u0403\u040C\u0453\u045C\u1E08\u1E09\u1E16\u1E17\u1E2E\u1E2F\u1E30\u1E31\u1E3E\u1E3F\u1E4C\u1E4D\u1E52\u1E53\u1E54\u1E55\u1E78\u1E79\u1E82\u1E83\u1EA4\u1EA5\u1EAE\u1EAF\u1EBE\u1EBF\u1ED0\u1ED1\u1EDA\u1EDB\u1EE8\u1EE9\u1F04\u1F05\u1F0C\u1F0D\u1F14\u1F15\u1F1C\u1F1D\u1F24\u1F25\u1F2C\u1F2D\u1F34\u1F35\u1F3C\u1F3D\u1F44\u1F45\u1F4C\u1F4D\u1F54\u1F55\u1F5D\u1F64\u1F65\u1F6C\u1F6D" },
      /* ÁÉÍÓÚÝáéíóúýĆćĹĺŃńŔŕŚśŹźǗǘǴǵǺǻǼǽǾǿΆΈΉΊΌΎΏΐάέήίΰόύώϓЃЌѓќḈḉḖḗḮḯḰḱḾḿṌṍṒṓṔṕṸṹẂẃẤấẮắẾếỐốỚớỨứἄἅἌἍἔἕἜἝἤἥἬἭἴἵἼἽὄὅὌὍὔὕὝὤὥὬὭ */
    { 0x0302,  /* NSM: CIRCUMFLEX 302 */
      L"\u00C2\u00CA\u00CE\u00D4\u00DB\u00E2\u00EA\u00EE\u00F4\u00FB\u0108\u0109\u011C\u011D\u0124\u0125\u0134\u0135\u015C\u015D\u0174\u0175\u0176\u0177\u1E90\u1E91\u1EAC\u1EAD\u1EC6\u1EC7\u1ED8\u1ED9" },
      /* ÂÊÎÔÛâêîôûĈĉĜĝĤĥĴĵŜŝŴŵŶŷẐẑẬậỆệỘộ */
    { 0x0303,  /* NSM: TILDE 303 */
      L"\u00C3\u00D1\u00D5\u00E3\u00F1\u00F5\u0128\u0129\u0168\u0169\u1E7C\u1E7D\u1EAA\u1EAB\u1EB4\u1EB5\u1EBC\u1EBD\u1EC4\u1EC5\u1ED6\u1ED7\u1EE0\u1EE1\u1EEE\u1EEF\u1EF8\u1EF9" },
      /* ÃÑÕãñõĨĩŨũṼṽẪẫẴẵẼẽỄễỖỗỠỡỮữỸỹ */
    { 0x0304,  /* NSM: MACRON 304 */
      L"\u0100\u0101\u0112\u0113\u012A\u012B\u014C\u014D\u016A\u016B\u01D5\u01D6\u01DE\u01DF\u01E0\u01E1\u01E2\u01E3\u01EC\u01ED\u022A\u022B\u022C\u022D\u0230\u0231\u0232\u0233\u04E2\u04E3\u04EE\u04EF\u1E20\u1E21\u1E38\u1E39\u1E5C\u1E5D\u1FB1\u1FB9\u1FD1\u1FD9\u1FE1\u1FE9" },
      /* ĀāĒēĪīŌōŪūǕǖǞǟǠǡǢǣǬǭȪȫȬȭȰȱȲȳӢӣӮӯḠḡḸḹṜṝᾱᾹῑῙῡῩ */
    { 0x0306,  /* NSM: BREVE 306 */
      L"\u0102\u0103\u0114\u0115\u011E\u011F\u012C\u012D\u014E\u014F\u016C\u016D\u040E\u0419\u0439\u045E\u04C1\u04C2\u04D0\u04D1\u04D6\u04D7\u1E1C\u1E1D\u1EB6\u1EB7\u1FB0\u1FB8\u1FD0\u1FD8\u1FE0\u1FE8" },
      /* ĂăĔĕĞğĬĭŎŏŬŭЎЙйўӁӂӐӑӖӗḜḝẶặᾰᾸῐῘῠῨ */
    { 0x0307,  /* NSM: DOT ABOVE 307 */
      L"\u010A\u010B\u0116\u0117\u0120\u0121\u0130\u017B\u017C\u0226\u0227\u022E\u022F\u06A7\u06AC\u06B6\u06BF\u06CF\u0762\u0765\u087A\u1DA1\u1E02\u1E03\u1E0A\u1E0B\u1E1E\u1E1F\u1E22\u1E23\u1E40\u1E41\u1E44\u1E45\u1E56\u1E57\u1E58\u1E59\u1E60\u1E61\u1E64\u1E65\u1E66\u1E67\u1E68\u1E69\u1E6A\u1E6B\u1E86\u1E87\u1E8A\u1E8B\u1E8E\u1E8F\u1E9B\u312E\U000105C9\U000105E4\U00010798\U00010EB0" },
      /* ĊċĖėĠġİŻżȦȧȮȯڧڬڶڿۏݢݥࡺᶡḂḃḊḋḞḟḢḣṀṁṄṅṖṗṘṙṠṡṤṥṦṧṨṩṪṫẆẇẊẋẎẏẛㄮ𐗉𐗤𐞘𐺰 */
    { 0x0308,  /* NSM: DIAERESIS 308 */
      L"\u00C4\u00CB\u00CF\u00D6\u00DC\u00E4\u00EB\u00EF\u00F6\u00FC\u00FF\u0178\u03AA\u03AB\u03CA\u03CB\u03D4\u0401\u0407\u0451\u0457\u04D2\u04D3\u04DA\u04DB\u04DC\u04DD\u04DE\u04DF\u04E4\u04E5\u04E6\u04E7\u04EA\u04EB\u04EC\u04ED\u04F0\u04F1\u04F4\u04F5\u04F8\u04F9\u1DF2\u1DF3\u1DF4\u1E26\u1E27\u1E4E\u1E4F\u1E7A\u1E7B\u1E84\u1E85\u1E8C\u1E8D\u1E97" },
      /* ÄËÏÖÜäëïöüÿŸΪΫϊϋϔЁЇёїӒӓӚӛӜӝӞӟӤӥӦӧӪӫӬӭӰӱӴӵӸӹᷲᷳᷴḦḧṎṏṺṻẄẅẌẍẗ */
    { 0x0309,  /* NSM: HOOK ABOVE 309 */
      L"\u1EA2\u1EA3\u1EA8\u1EA9\u1EB2\u1EB3\u1EBA\u1EBB\u1EC2\u1EC3\u1EC8\u1EC9\u1ECE\u1ECF\u1ED4\u1ED5\u1EDE\u1EDF\u1EE6\u1EE7\u1EEC\u1EED\u1EF6\u1EF7" },
      /* ẢảẨẩẲẳẺẻỂểỈỉỎỏỔổỞởỦủỬửỶỷ */
    { 0x030A,  /* NSM: RING ABOVE 30A */
      L"\u00C5\u00E5\u016E\u016F\u088F\u1E98\u1E99" },
      /* ÅåŮů࢏ẘẙ */
    { 0x030B,  /* NSM: DOUBLE ACUTE 30B */
      L"\u0150\u0151\u0170\u0171\u04F2\u04F3" },
      /* ŐőŰűӲӳ */
    { 0x030C,  /* NSM: HACEK 30C */
      L"\u010C\u010D\u010E\u010F\u011A\u011B\u013D\u013E\u0147\u0148\u0158\u0159\u0160\u0161\u0164\u0165\u017D\u017E\u01CD\u01CE\u01CF\u01D0\u01D1\u01D2\u01D3\u01D4\u01D9\u01DA\u01E6\u01E7\u01E8\u01E9\u01EE\u01EF\u01F0\u021E\u021F" },
      /* ČčĎďĚěĽľŇňŘřŠšŤťŽžǍǎǏǐǑǒǓǔǙǚǦǧǨǩǮǯǰȞȟ */
    { 0x030F,  /* NSM: DOUBLE GRAVE 30F */
      L"\u0200\u0201\u0204\u0205\u0208\u0209\u020C\u020D\u0210\u0211\u0214\u0215\u0476\u0477" },
      /* ȀȁȄȅȈȉȌȍȐȑȔȕѶѷ */
    { 0x0311,  /* NSM: INVERTED BREVE 311 */
      L"\u0202\u0203\u0206\u0207\u020A\u020B\u020E\u020F\u0212\u0213\u0216\u0217" },
      /* ȂȃȆȇȊȋȎȏȒȓȖȗ */
    { 0x0313,  /* NSM: COMMA ABOVE 313 */
      L"\u1F00\u1F08\u1F10\u1F18\u1F20\u1F28\u1F30\u1F38\u1F40\u1F48\u1F50\u1F60\u1F68\u1FE4" },
      /* ἀἈἐἘἠἨἰἸὀὈὐὠὨῤ */
    { 0x0314,  /* NSM: REVERSED COMMA ABOVE 314 */
      L"\u1F01\u1F09\u1F11\u1F19\u1F21\u1F29\u1F31\u1F39\u1F41\u1F49\u1F51\u1F59\u1F61\u1F69\u1FE5\u1FEC" },
      /* ἁἉἑἙἡἩἱἹὁὉὑὙὡὩῥῬ */
    { 0x031B,  /* NSM: HORN 31B */
      L"\u01A0\u01A1\u01AF\u01B0" },
      /* ƠơƯư */
    { 0x0323,  /* NSM: DOT BELOW 323 */
      L"\u068A\u0694\u06A3\u06B9\u06FA\u06FB\u06FC\u0766\u088B\u08A5\u08B4\u1E04\u1E05\u1E0C\u1E0D\u1E24\u1E25\u1E32\u1E33\u1E36\u1E37\u1E42\u1E43\u1E46\u1E47\u1E5A\u1E5B\u1E62\u1E63\u1E6C\u1E6D\u1E7E\u1E7F\u1E88\u1E89\u1E92\u1E93\u1EA0\u1EA1\u1EB8\u1EB9\u1ECA\u1ECB\u1ECC\u1ECD\u1EE2\u1EE3\u1EE4\u1EE5\u1EF0\u1EF1\u1EF4\u1EF5\U0001BC26" },
      /* ڊڔڣڹۺۻۼݦࢋࢥࢴḄḅḌḍḤḥḲḳḶḷṂṃṆṇṚṛṢṣṬṭṾṿẈẉẒẓẠạẸẹỊịỌọỢợỤụỰựỴỵ𛰦 */
    { 0x0324,  /* NSM: DOUBLE DOT BELOW 324 */
      L"\u1E72\u1E73" },
      /* Ṳṳ */
    { 0x0325,  /* NSM: RING BELOW 325 */
      L"\u1E00\u1E01" },
      /* Ḁḁ */
    { 0x0326,  /* NSM: COMMA BELOW 326 */
      L"\u0218\u0219\u021A\u021B" },
      /* ȘșȚț */
    { 0x0327,  /* NSM: CEDILLA 327 */
      L"\u00C7\u00E7\u0122\u0123\u0136\u0137\u013B\u013C\u0145\u0146\u0156\u0157\u015E\u015F\u0162\u0163\u0228\u0229\u1E10\u1E11\u1E28\u1E29" },
      /* ÇçĢģĶķĻļŅņŖŗŞşŢţȨȩḐḑḨḩ */
    { 0x0328,  /* NSM: OGONEK 328 */
      L"\u0104\u0105\u0118\u0119\u012E\u012F\u0172\u0173\u01EA\u01EB" },
      /* ĄąĘęĮįŲųǪǫ */
    { 0x032D,  /* NSM: CIRCUMFLEX BELOW 32D */
      L"\u1E12\u1E13\u1E18\u1E19\u1E3C\u1E3D\u1E4A\u1E4B\u1E70\u1E71\u1E76\u1E77" },
      /* ḒḓḘḙḼḽṊṋṰṱṶṷ */
    { 0x032E,  /* NSM: BREVE BELOW 32E */
      L"\u1E2A\u1E2B" },
      /* Ḫḫ */
    { 0x0330,  /* NSM: TILDE BELOW 330 */
      L"\u1E1A\u1E1B\u1E2C\u1E2D\u1E74\u1E75" },
      /* ḚḛḬḭṴṵ */
    { 0x0331,  /* NSM: MACRON BELOW 331 */
      L"\u1E06\u1E07\u1E0E\u1E0F\u1E34\u1E35\u1E3A\u1E3B\u1E48\u1E49\u1E5E\u1E5F\u1E6E\u1E6F\u1E94\u1E95\u1E96" },
      /* ḆḇḎḏḴḵḺḻṈṉṞṟṮṯẔẕẖ */
    { 0x20DB,  /* NSM: THREE DOTS ABOVE 20DB */
      L"\u063F\u0685\u069E\u069F\u06A0\u06A8\u06B4\u06B7\u06BD\u0763\u08A7\u08C3\u08C4\u08C5" },
      /* ؿڅڞڟڠڨڴڷڽݣࢧࣃࣄࣅ */
    { 0x20DC,  /* NSM: FOUR DOTS ABOVE 20DC */
      L"\u0690\u0699\u075C" },
      /* ڐڙݜ */
    { 0x3099,  /* NSM: KATAKANA-HIRAGANA VOICED SOUND MARK 3099 */
      L"\u304C\u304E\u3050\u3052\u3054\u3056\u3058\u305A\u305C\u305E\u3060\u3062\u3065\u3067\u3069\u3070\u3073\u3076\u3079\u307C\u3094\u309E\u30AC\u30AE\u30B0\u30B2\u30B4\u30B6\u30B8\u30BA\u30BC\u30BE\u30C0\u30C2\u30C5\u30C7\u30C9\u30D0\u30D3\u30D6\u30D9\u30DC\u30F4\u30F7\u30F8\u30F9\u30FA\u30FE\uFF9E" },
      /* がぎぐげござじずぜぞだぢづでどばびぶべぼゔゞガギグゲゴザジズゼゾダヂヅデドバビブベボヴヷヸヹヺヾﾞ */
    { 0x309A,  /* NSM: KATAKANA-HIRAGANA SEMI-VOICED SOUND MARK 309A */
      L"\u3071\u3074\u3077\u307A\u307D\u30D1\u30D4\u30D7\u30DA\u30DD\uFF9F" },
      /* ぱぴぷぺぽパピプペポﾟ */
    // clang-format on
};

/* ---- Inlined scnames.h ---- */
/* ANSI-C code produced by gperf version 3.2.1 */
/* Command-line: gperf -m 100 -n scnames.gperf  */
/* Computed positions: -k'1-4,6,$' */


/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */
/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2026 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Generated by mkscripts.pl, do not modify.
   UNICODE version 18.0
   The long and short script names and their aliases, lowercase, without
   spaces, '_' and '-', with their script index. For u8ident_script_by_name.
*/
#include <stdint.h>
#include <string.h>
struct u8id_sc_name { int name; uint8_t sc; };

#define U8ID_SC_TOTAL_KEYWORDS 349
#define U8ID_SC_MIN_WORD_LENGTH 2
#define U8ID_SC_MAX_WORD_LENGTH 21
#define U8ID_SC_MIN_HASH_VALUE 18
#define U8ID_SC_MAX_HASH_VALUE 1197
/* maximum key range = 1180, duplicates = 0 */

static unsigned int
u8id_sc_hash (const char *str, size_t len)
{
  static const unsigned short asso_values[] =
    {
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198, 1198,
      1198, 1198, 1198, 1198, 1198, 1198, 1198,    3,   36,  253,
       357,  132,  119,    7,   32,    1,    6,  344,  127,    9,
        70,    4,  244,  177,  193,   30,   18,   51,  339,  124,
        18,  226,   37,    2, 1198, 1198, 1198, 1198, 1198
    };
  unsigned int hval = 0;

  switch (len)
    {
      default:
        hval += asso_values[(unsigned char)str[5]];
      /*FALLTHROUGH*/
      case 5:
      case 4:
        hval += asso_values[(unsigned char)str[3]];
      /*FALLTHROUGH*/
      case 3:
        hval += asso_values[(unsigned char)str[2]+1];
      /*FALLTHROUGH*/
      case 2:
        hval += asso_values[(unsigned char)str[1]];
      /*FALLTHROUGH*/
      case 1:
        hval += asso_values[(unsigned char)str[0]];
        break;
    }
  return hval + asso_values[(unsigned char)str[len - 1]];
}

struct u8id_sc_strings_t
  {
    char u8id_sc_strings_str18[sizeof("mani")];
    char u8id_sc_strings_str20[sizeof("mahajani")];
    char u8id_sc_strings_str24[sizeof("ogham")];
    char u8id_sc_strings_str25[sizeof("mahj")];
    char u8id_sc_strings_str29[sizeof("gong")];
    char u8id_sc_strings_str31[sizeof("mong")];
    char u8id_sc_strings_str33[sizeof("gonm")];
    char u8id_sc_strings_str36[sizeof("malayalam")];
    char u8id_sc_strings_str37[sizeof("masaramgondi")];
    char u8id_sc_strings_str38[sizeof("tangsa")];
    char u8id_sc_strings_str39[sizeof("tang")];
    char u8id_sc_strings_str41[sizeof("hani")];
    char u8id_sc_strings_str43[sizeof("tolongsiki")];
    char u8id_sc_strings_str44[sizeof("hanifirohingya")];
    char u8id_sc_strings_str46[sizeof("gara")];
    char u8id_sc_strings_str47[sizeof("hano")];
    char u8id_sc_strings_str48[sizeof("tglg")];
    char u8id_sc_strings_str50[sizeof("bali")];
    char u8id_sc_strings_str53[sizeof("hang")];
    char u8id_sc_strings_str54[sizeof("miao")];
    char u8id_sc_strings_str57[sizeof("taitham")];
    char u8id_sc_strings_str59[sizeof("hmng")];
    char u8id_sc_strings_str62[sizeof("tifinagh")];
    char u8id_sc_strings_str65[sizeof("ogam")];
    char u8id_sc_strings_str66[sizeof("tayo")];
    char u8id_sc_strings_str67[sizeof("tagalog")];
    char u8id_sc_strings_str68[sizeof("tangut")];
    char u8id_sc_strings_str69[sizeof("hira")];
    char u8id_sc_strings_str70[sizeof("sora")];
    char u8id_sc_strings_str72[sizeof("hiragana")];
    char u8id_sc_strings_str74[sizeof("sogo")];
    char u8id_sc_strings_str78[sizeof("sorasompeng")];
    char u8id_sc_strings_str79[sizeof("soyo")];
    char u8id_sc_strings_str81[sizeof("toto")];
    char u8id_sc_strings_str83[sizeof("aghb")];
    char u8id_sc_strings_str88[sizeof("thai")];
    char u8id_sc_strings_str91[sizeof("tols")];
    char u8id_sc_strings_str92[sizeof("thaa")];
    char u8id_sc_strings_str95[sizeof("thaana")];
    char u8id_sc_strings_str98[sizeof("hanunoo")];
    char u8id_sc_strings_str99[sizeof("sinh")];
    char u8id_sc_strings_str101[sizeof("hung")];
    char u8id_sc_strings_str102[sizeof("tirhuta")];
    char u8id_sc_strings_str105[sizeof("mult")];
    char u8id_sc_strings_str106[sizeof("zinh")];
    char u8id_sc_strings_str109[sizeof("han")];
    char u8id_sc_strings_str110[sizeof("osma")];
    char u8id_sc_strings_str112[sizeof("tnsa")];
    char u8id_sc_strings_str113[sizeof("tirh")];
    char u8id_sc_strings_str115[sizeof("soyombo")];
    char u8id_sc_strings_str116[sizeof("zanb")];
    char u8id_sc_strings_str117[sizeof("bass")];
    char u8id_sc_strings_str118[sizeof("onao")];
    char u8id_sc_strings_str119[sizeof("manichaean")];
    char u8id_sc_strings_str121[sizeof("bugi")];
    char u8id_sc_strings_str123[sizeof("nagm")];
    char u8id_sc_strings_str125[sizeof("tagb")];
    char u8id_sc_strings_str126[sizeof("goth")];
    char u8id_sc_strings_str131[sizeof("tulutigalari")];
    char u8id_sc_strings_str132[sizeof("talu")];
    char u8id_sc_strings_str134[sizeof("tutg")];
    char u8id_sc_strings_str135[sizeof("sarb")];
    char u8id_sc_strings_str136[sizeof("bhaiksuki")];
    char u8id_sc_strings_str138[sizeof("lina")];
    char u8id_sc_strings_str139[sizeof("java")];
    char u8id_sc_strings_str140[sizeof("lana")];
    char u8id_sc_strings_str145[sizeof("maka")];
    char u8id_sc_strings_str147[sizeof("modi")];
    char u8id_sc_strings_str148[sizeof("mtei")];
    char u8id_sc_strings_str149[sizeof("gurungkhema")];
    char u8id_sc_strings_str150[sizeof("zzzz")];
    char u8id_sc_strings_str153[sizeof("ethi")];
    char u8id_sc_strings_str155[sizeof("tfng")];
    char u8id_sc_strings_str158[sizeof("multani")];
    char u8id_sc_strings_str162[sizeof("tagbanwa")];
    char u8id_sc_strings_str163[sizeof("wara")];
    char u8id_sc_strings_str168[sizeof("warangciti")];
    char u8id_sc_strings_str169[sizeof("bamum")];
    char u8id_sc_strings_str175[sizeof("narb")];
    char u8id_sc_strings_str177[sizeof("samaritan")];
    char u8id_sc_strings_str178[sizeof("nbat")];
    char u8id_sc_strings_str179[sizeof("mero")];
    char u8id_sc_strings_str181[sizeof("tavt")];
    char u8id_sc_strings_str182[sizeof("zanabazarsquare")];
    char u8id_sc_strings_str184[sizeof("glag")];
    char u8id_sc_strings_str185[sizeof("nagmundari")];
    char u8id_sc_strings_str186[sizeof("beng")];
    char u8id_sc_strings_str187[sizeof("sunu")];
    char u8id_sc_strings_str188[sizeof("todhri")];
    char u8id_sc_strings_str190[sizeof("guru")];
    char u8id_sc_strings_str191[sizeof("mlym")];
    char u8id_sc_strings_str196[sizeof("gunjalagondi")];
    char u8id_sc_strings_str197[sizeof("sinhala")];
    char u8id_sc_strings_str199[sizeof("sidt")];
    char u8id_sc_strings_str203[sizeof("nshu")];
    char u8id_sc_strings_str204[sizeof("linb")];
    char u8id_sc_strings_str209[sizeof("osage")];
    char u8id_sc_strings_str211[sizeof("bamu")];
    char u8id_sc_strings_str212[sizeof("rohg")];
    char u8id_sc_strings_str217[sizeof("rjng")];
    char u8id_sc_strings_str218[sizeof("qaai")];
    char u8id_sc_strings_str219[sizeof("tamil")];
    char u8id_sc_strings_str221[sizeof("mongolian")];
    char u8id_sc_strings_str222[sizeof("nushu")];
    char u8id_sc_strings_str223[sizeof("meroitichieroglyphs")];
    char u8id_sc_strings_str225[sizeof("bopo")];
    char u8id_sc_strings_str226[sizeof("newa")];
    char u8id_sc_strings_str228[sizeof("yi")];
    char u8id_sc_strings_str229[sizeof("bopomofo")];
    char u8id_sc_strings_str235[sizeof("yiii")];
    char u8id_sc_strings_str240[sizeof("orya")];
    char u8id_sc_strings_str248[sizeof("lisu")];
    char u8id_sc_strings_str249[sizeof("gukh")];
    char u8id_sc_strings_str252[sizeof("latin")];
    char u8id_sc_strings_str255[sizeof("bhks")];
    char u8id_sc_strings_str257[sizeof("taiyo")];
    char u8id_sc_strings_str261[sizeof("telu")];
    char u8id_sc_strings_str267[sizeof("brai")];
    char u8id_sc_strings_str268[sizeof("armi")];
    char u8id_sc_strings_str269[sizeof("garay")];
    char u8id_sc_strings_str270[sizeof("limb")];
    char u8id_sc_strings_str271[sizeof("sylotinagri")];
    char u8id_sc_strings_str273[sizeof("sylo")];
    char u8id_sc_strings_str274[sizeof("palm")];
    char u8id_sc_strings_str284[sizeof("anatolianhieroglyphs")];
    char u8id_sc_strings_str285[sizeof("limbu")];
    char u8id_sc_strings_str286[sizeof("taile")];
    char u8id_sc_strings_str287[sizeof("phli")];
    char u8id_sc_strings_str288[sizeof("cari")];
    char u8id_sc_strings_str289[sizeof("sgnw")];
    char u8id_sc_strings_str290[sizeof("pahawhhmong")];
    char u8id_sc_strings_str294[sizeof("tale")];
    char u8id_sc_strings_str297[sizeof("ahom")];
    char u8id_sc_strings_str299[sizeof("brahmi")];
    char u8id_sc_strings_str300[sizeof("hangul")];
    char u8id_sc_strings_str304[sizeof("arab")];
    char u8id_sc_strings_str307[sizeof("bengali")];
    char u8id_sc_strings_str308[sizeof("tibt")];
    char u8id_sc_strings_str309[sizeof("ital")];
    char u8id_sc_strings_str312[sizeof("telugu")];
    char u8id_sc_strings_str313[sizeof("balinese")];
    char u8id_sc_strings_str314[sizeof("elym")];
    char u8id_sc_strings_str316[sizeof("phnx")];
    char u8id_sc_strings_str320[sizeof("cans")];
    char u8id_sc_strings_str321[sizeof("latn")];
    char u8id_sc_strings_str325[sizeof("meroiticcursive")];
    char u8id_sc_strings_str326[sizeof("phag")];
    char u8id_sc_strings_str329[sizeof("brah")];
    char u8id_sc_strings_str330[sizeof("osge")];
    char u8id_sc_strings_str332[sizeof("sunuwar")];
    char u8id_sc_strings_str333[sizeof("signwriting")];
    char u8id_sc_strings_str336[sizeof("osmanya")];
    char u8id_sc_strings_str338[sizeof("makasar")];
    char u8id_sc_strings_str339[sizeof("cham")];
    char u8id_sc_strings_str341[sizeof("grantha")];
    char u8id_sc_strings_str342[sizeof("takri")];
    char u8id_sc_strings_str344[sizeof("inscriptionalpahlavi")];
    char u8id_sc_strings_str345[sizeof("taml")];
    char u8id_sc_strings_str346[sizeof("shaw")];
    char u8id_sc_strings_str349[sizeof("vai")];
    char u8id_sc_strings_str350[sizeof("vaii")];
    char u8id_sc_strings_str357[sizeof("kana")];
    char u8id_sc_strings_str358[sizeof("kali")];
    char u8id_sc_strings_str362[sizeof("yezi")];
    char u8id_sc_strings_str363[sizeof("yezidi")];
    char u8id_sc_strings_str365[sizeof("kthi")];
    char u8id_sc_strings_str367[sizeof("kawi")];
    char u8id_sc_strings_str370[sizeof("oldsogdian")];
    char u8id_sc_strings_str371[sizeof("newtailue")];
    char u8id_sc_strings_str373[sizeof("kaithi")];
    char u8id_sc_strings_str375[sizeof("chrs")];
    char u8id_sc_strings_str376[sizeof("gran")];
    char u8id_sc_strings_str378[sizeof("lao")];
    char u8id_sc_strings_str381[sizeof("adlam")];
    char u8id_sc_strings_str382[sizeof("laoo")];
    char u8id_sc_strings_str384[sizeof("buginese")];
    char u8id_sc_strings_str386[sizeof("wcho")];
    char u8id_sc_strings_str387[sizeof("adlm")];
    char u8id_sc_strings_str388[sizeof("orkh")];
    char u8id_sc_strings_str389[sizeof("xpeo")];
    char u8id_sc_strings_str391[sizeof("canadianaboriginal")];
    char u8id_sc_strings_str392[sizeof("wancho")];
    char u8id_sc_strings_str396[sizeof("avst")];
    char u8id_sc_strings_str400[sizeof("javanese")];
    char u8id_sc_strings_str401[sizeof("cakm")];
    char u8id_sc_strings_str402[sizeof("nabataean")];
    char u8id_sc_strings_str406[sizeof("armn")];
    char u8id_sc_strings_str407[sizeof("katakana")];
    char u8id_sc_strings_str409[sizeof("gujarati")];
    char u8id_sc_strings_str413[sizeof("inscriptionalparthian")];
    char u8id_sc_strings_str414[sizeof("oldsoutharabian")];
    char u8id_sc_strings_str419[sizeof("hatran")];
    char u8id_sc_strings_str423[sizeof("xsux")];
    char u8id_sc_strings_str424[sizeof("perm")];
    char u8id_sc_strings_str427[sizeof("carian")];
    char u8id_sc_strings_str432[sizeof("oriya")];
    char u8id_sc_strings_str435[sizeof("oldhungarian")];
    char u8id_sc_strings_str436[sizeof("berf")];
    char u8id_sc_strings_str437[sizeof("batak")];
    char u8id_sc_strings_str442[sizeof("gurmukhi")];
    char u8id_sc_strings_str444[sizeof("nyiakengpuachuehmong")];
    char u8id_sc_strings_str446[sizeof("buhid")];
    char u8id_sc_strings_str450[sizeof("mro")];
    char u8id_sc_strings_str451[sizeof("egyptianhieroglyphs")];
    char u8id_sc_strings_str452[sizeof("seal")];
    char u8id_sc_strings_str453[sizeof("dsrt")];
    char u8id_sc_strings_str454[sizeof("mroo")];
    char u8id_sc_strings_str455[sizeof("vith")];
    char u8id_sc_strings_str456[sizeof("kits")];
    char u8id_sc_strings_str458[sizeof("bassavah")];
    char u8id_sc_strings_str460[sizeof("lineara")];
    char u8id_sc_strings_str463[sizeof("beriaerfe")];
    char u8id_sc_strings_str469[sizeof("armenian")];
    char u8id_sc_strings_str470[sizeof("copt")];
    char u8id_sc_strings_str472[sizeof("hatr")];
    char u8id_sc_strings_str473[sizeof("ougr")];
    char u8id_sc_strings_str475[sizeof("vithkuqi")];
    char u8id_sc_strings_str476[sizeof("common")];
    char u8id_sc_strings_str477[sizeof("tibetan")];
    char u8id_sc_strings_str478[sizeof("medefaidrin")];
    char u8id_sc_strings_str480[sizeof("ugar")];
    char u8id_sc_strings_str487[sizeof("lydi")];
    char u8id_sc_strings_str488[sizeof("khitansmallscript")];
    char u8id_sc_strings_str489[sizeof("samr")];
    char u8id_sc_strings_str490[sizeof("prti")];
    char u8id_sc_strings_str493[sizeof("linearb")];
    char u8id_sc_strings_str496[sizeof("sogdian")];
    char u8id_sc_strings_str497[sizeof("marchen")];
    char u8id_sc_strings_str502[sizeof("runic")];
    char u8id_sc_strings_str505[sizeof("nandinagari")];
    char u8id_sc_strings_str510[sizeof("shavian")];
    char u8id_sc_strings_str511[sizeof("medf")];
    char u8id_sc_strings_str512[sizeof("unknown")];
    char u8id_sc_strings_str514[sizeof("olduyghur")];
    char u8id_sc_strings_str515[sizeof("kayahli")];
    char u8id_sc_strings_str516[sizeof("taiviet")];
    char u8id_sc_strings_str518[sizeof("elba")];
    char u8id_sc_strings_str520[sizeof("olditalic")];
    char u8id_sc_strings_str525[sizeof("braille")];
    char u8id_sc_strings_str532[sizeof("siddham")];
    char u8id_sc_strings_str533[sizeof("hmnp")];
    char u8id_sc_strings_str534[sizeof("takr")];
    char u8id_sc_strings_str537[sizeof("myanmar")];
    char u8id_sc_strings_str540[sizeof("todr")];
    char u8id_sc_strings_str542[sizeof("jurchen")];
    char u8id_sc_strings_str548[sizeof("marc")];
    char u8id_sc_strings_str549[sizeof("sidetic")];
    char u8id_sc_strings_str552[sizeof("knda")];
    char u8id_sc_strings_str557[sizeof("glagolitic")];
    char u8id_sc_strings_str558[sizeof("ugaritic")];
    char u8id_sc_strings_str559[sizeof("elymaic")];
    char u8id_sc_strings_str562[sizeof("inherited")];
    char u8id_sc_strings_str563[sizeof("cprt")];
    char u8id_sc_strings_str564[sizeof("avestan")];
    char u8id_sc_strings_str566[sizeof("phagspa")];
    char u8id_sc_strings_str568[sizeof("cuneiform")];
    char u8id_sc_strings_str570[sizeof("psalterpahlavi")];
    char u8id_sc_strings_str572[sizeof("kiratrai")];
    char u8id_sc_strings_str573[sizeof("imperialaramaic")];
    char u8id_sc_strings_str575[sizeof("krai")];
    char u8id_sc_strings_str588[sizeof("elbasan")];
    char u8id_sc_strings_str589[sizeof("dogra")];
    char u8id_sc_strings_str590[sizeof("palmyrene")];
    char u8id_sc_strings_str593[sizeof("jurc")];
    char u8id_sc_strings_str596[sizeof("oldnortharabian")];
    char u8id_sc_strings_str598[sizeof("saurashtra")];
    char u8id_sc_strings_str600[sizeof("gothic")];
    char u8id_sc_strings_str619[sizeof("deva")];
    char u8id_sc_strings_str620[sizeof("devanagari")];
    char u8id_sc_strings_str623[sizeof("meeteimayek")];
    char u8id_sc_strings_str626[sizeof("lydian")];
    char u8id_sc_strings_str627[sizeof("mandaic")];
    char u8id_sc_strings_str628[sizeof("khojki")];
    char u8id_sc_strings_str632[sizeof("khoj")];
    char u8id_sc_strings_str634[sizeof("runr")];
    char u8id_sc_strings_str636[sizeof("kharoshthi")];
    char u8id_sc_strings_str644[sizeof("sundanese")];
    char u8id_sc_strings_str647[sizeof("georgian")];
    char u8id_sc_strings_str649[sizeof("ethiopic")];
    char u8id_sc_strings_str651[sizeof("sharada")];
    char u8id_sc_strings_str662[sizeof("nko")];
    char u8id_sc_strings_str664[sizeof("egyp")];
    char u8id_sc_strings_str666[sizeof("nkoo")];
    char u8id_sc_strings_str668[sizeof("divesakuru")];
    char u8id_sc_strings_str671[sizeof("chakma")];
    char u8id_sc_strings_str677[sizeof("merc")];
    char u8id_sc_strings_str686[sizeof("rejang")];
    char u8id_sc_strings_str691[sizeof("mymr")];
    char u8id_sc_strings_str695[sizeof("lepcha")];
    char u8id_sc_strings_str699[sizeof("olonal")];
    char u8id_sc_strings_str707[sizeof("cpmn")];
    char u8id_sc_strings_str712[sizeof("lyci")];
    char u8id_sc_strings_str722[sizeof("qaac")];
    char u8id_sc_strings_str723[sizeof("phoenician")];
    char u8id_sc_strings_str727[sizeof("oldturkic")];
    char u8id_sc_strings_str730[sizeof("mand")];
    char u8id_sc_strings_str746[sizeof("hluw")];
    char u8id_sc_strings_str749[sizeof("sind")];
    char u8id_sc_strings_str752[sizeof("zyyy")];
    char u8id_sc_strings_str758[sizeof("saur")];
    char u8id_sc_strings_str763[sizeof("cyrl")];
    char u8id_sc_strings_str769[sizeof("geor")];
    char u8id_sc_strings_str770[sizeof("oldpersian")];
    char u8id_sc_strings_str771[sizeof("khmer")];
    char u8id_sc_strings_str773[sizeof("phlp")];
    char u8id_sc_strings_str774[sizeof("arabic")];
    char u8id_sc_strings_str778[sizeof("batk")];
    char u8id_sc_strings_str779[sizeof("dogr")];
    char u8id_sc_strings_str780[sizeof("sogd")];
    char u8id_sc_strings_str781[sizeof("kannada")];
    char u8id_sc_strings_str788[sizeof("gujr")];
    char u8id_sc_strings_str789[sizeof("deseret")];
    char u8id_sc_strings_str790[sizeof("cher")];
    char u8id_sc_strings_str791[sizeof("nand")];
    char u8id_sc_strings_str792[sizeof("syrc")];
    char u8id_sc_strings_str793[sizeof("syriac")];
    char u8id_sc_strings_str795[sizeof("greek")];
    char u8id_sc_strings_str798[sizeof("khar")];
    char u8id_sc_strings_str799[sizeof("sund")];
    char u8id_sc_strings_str802[sizeof("buhd")];
    char u8id_sc_strings_str803[sizeof("hebr")];
    char u8id_sc_strings_str806[sizeof("shrd")];
    char u8id_sc_strings_str822[sizeof("chorasmian")];
    char u8id_sc_strings_str832[sizeof("khmr")];
    char u8id_sc_strings_str839[sizeof("dupl")];
    char u8id_sc_strings_str847[sizeof("mendekikakui")];
    char u8id_sc_strings_str851[sizeof("lycian")];
    char u8id_sc_strings_str858[sizeof("hebrew")];
    char u8id_sc_strings_str859[sizeof("mend")];
    char u8id_sc_strings_str865[sizeof("olchiki")];
    char u8id_sc_strings_str871[sizeof("cypriot")];
    char u8id_sc_strings_str877[sizeof("sidd")];
    char u8id_sc_strings_str890[sizeof("cyrillic")];
    char u8id_sc_strings_str928[sizeof("cyprominoan")];
    char u8id_sc_strings_str942[sizeof("lepc")];
    char u8id_sc_strings_str948[sizeof("caucasianalbanian")];
    char u8id_sc_strings_str953[sizeof("oldpermic")];
    char u8id_sc_strings_str958[sizeof("coptic")];
    char u8id_sc_strings_str960[sizeof("paucinhau")];
    char u8id_sc_strings_str961[sizeof("protocuneiform")];
    char u8id_sc_strings_str976[sizeof("pcun")];
    char u8id_sc_strings_str1007[sizeof("grek")];
    char u8id_sc_strings_str1008[sizeof("duployan")];
    char u8id_sc_strings_str1073[sizeof("cherokee")];
    char u8id_sc_strings_str1082[sizeof("diak")];
    char u8id_sc_strings_str1092[sizeof("pauc")];
    char u8id_sc_strings_str1115[sizeof("plrd")];
    char u8id_sc_strings_str1176[sizeof("olck")];
    char u8id_sc_strings_str1197[sizeof("khudawadi")];
  };
static const struct u8id_sc_strings_t u8id_sc_strings_contents =
  {
    "mani",
    "mahajani",
    "ogham",
    "mahj",
    "gong",
    "mong",
    "gonm",
    "malayalam",
    "masaramgondi",
    "tangsa",
    "tang",
    "hani",
    "tolongsiki",
    "hanifirohingya",
    "gara",
    "hano",
    "tglg",
    "bali",
    "hang",
    "miao",
    "taitham",
    "hmng",
    "tifinagh",
    "ogam",
    "tayo",
    "tagalog",
    "tangut",
    "hira",
    "sora",
    "hiragana",
    "sogo",
    "sorasompeng",
    "soyo",
    "toto",
    "aghb",
    "thai",
    "tols",
    "thaa",
    "thaana",
    "hanunoo",
    "sinh",
    "hung",
    "tirhuta",
    "mult",
    "zinh",
    "han",
    "osma",
    "tnsa",
    "tirh",
    "soyombo",
    "zanb",
    "bass",
    "onao",
    "manichaean",
    "bugi",
    "nagm",
    "tagb",
    "goth",
    "tulutigalari",
    "talu",
    "tutg",
    "sarb",
    "bhaiksuki",
    "lina",
    "java",
    "lana",
    "maka",
    "modi",
    "mtei",
    "gurungkhema",
    "zzzz",
    "ethi",
    "tfng",
    "multani",
    "tagbanwa",
    "wara",
    "warangciti",
    "bamum",
    "narb",
    "samaritan",
    "nbat",
    "mero",
    "tavt",
    "zanabazarsquare",
    "glag",
    "nagmundari",
    "beng",
    "sunu",
    "todhri",
    "guru",
    "mlym",
    "gunjalagondi",
    "sinhala",
    "sidt",
    "nshu",
    "linb",
    "osage",
    "bamu",
    "rohg",
    "rjng",
    "qaai",
    "tamil",
    "mongolian",
    "nushu",
    "meroitichieroglyphs",
    "bopo",
    "newa",
    "yi",
    "bopomofo",
    "yiii",
    "orya",
    "lisu",
    "gukh",
    "latin",
    "bhks",
    "taiyo",
    "telu",
    "brai",
    "armi",
    "garay",
    "limb",
    "sylotinagri",
    "sylo",
    "palm",
    "anatolianhieroglyphs",
    "limbu",
    "taile",
    "phli",
    "cari",
    "sgnw",
    "pahawhhmong",
    "tale",
    "ahom",
    "brahmi",
    "hangul",
    "arab",
    "bengali",
    "tibt",
    "ital",
    "telugu",
    "balinese",
    "elym",
    "phnx",
    "cans",
    "latn",
    "meroiticcursive",
    "phag",
    "brah",
    "osge",
    "sunuwar",
    "signwriting",
    "osmanya",
    "makasar",
    "cham",
    "grantha",
    "takri",
    "inscriptionalpahlavi",
    "taml",
    "shaw",
    "vai",
    "vaii",
    "kana",
    "kali",
    "yezi",
    "yezidi",
    "kthi",
    "kawi",
    "oldsogdian",
    "newtailue",
    "kaithi",
    "chrs",
    "gran",
    "lao",
    "adlam",
    "laoo",
    "buginese",
    "wcho",
    "adlm",
    "orkh",
    "xpeo",
    "canadianaboriginal",
    "wancho",
    "avst",
    "javanese",
    "cakm",
    "nabataean",
    "armn",
    "katakana",
    "gujarati",
    "inscriptionalparthian",
    "oldsoutharabian",
    "hatran",
    "xsux",
    "perm",
    "carian",
    "oriya",
    "oldhungarian",
    "berf",
    "batak",
    "gurmukhi",
    "nyiakengpuachuehmong",
    "buhid",
    "mro",
    "egyptianhieroglyphs",
    "seal",
    "dsrt",
    "mroo",
    "vith",
    "kits",
    "bassavah",
    "lineara",
    "beriaerfe",
    "armenian",
    "copt",
    "hatr",
    "ougr",
    "vithkuqi",
    "common",
    "tibetan",
    "medefaidrin",
    "ugar",
    "lydi",
    "khitansmallscript",
    "samr",
    "prti",
    "linearb",
    "sogdian",
    "marchen",
    "runic",
    "nandinagari",
    "shavian",
    "medf",
    "unknown",
    "olduyghur",
    "kayahli",
    "taiviet",
    "elba",
    "olditalic",
    "braille",
    "siddham",
    "hmnp",
    "takr",
    "myanmar",
    "todr",
    "jurchen",
    "marc",
    "sidetic",
    "knda",
    "glagolitic",
    "ugaritic",
    "elymaic",
    "inherited",
    "cprt",
    "avestan",
    "phagspa",
    "cuneiform",
    "psalterpahlavi",
    "kiratrai",
    "imperialaramaic",
    "krai",
    "elbasan",
    "dogra",
    "palmyrene",
    "jurc",
    "oldnortharabian",
    "saurashtra",
    "gothic",
    "deva",
    "devanagari",
    "meeteimayek",
    "lydian",
    "mandaic",
    "khojki",
    "khoj",
    "runr",
    "kharoshthi",
    "sundanese",
    "georgian",
    "ethiopic",
    "sharada",
    "nko",
    "egyp",
    "nkoo",
    "divesakuru",
    "chakma",
    "merc",
    "rejang",
    "mymr",
    "lepcha",
    "olonal",
    "cpmn",
    "lyci",
    "qaac",
    "phoenician",
    "oldturkic",
    "mand",
    "hluw",
    "sind",
    "zyyy",
    "saur",
    "cyrl",
    "geor",
    "oldpersian",
    "khmer",
    "phlp",
    "arabic",
    "batk",
    "dogr",
    "sogd",
    "kannada",
    "gujr",
    "deseret",
    "cher",
    "nand",
    "syrc",
    "syriac",
    "greek",
    "khar",
    "sund",
    "buhd",
    "hebr",
    "shrd",
    "chorasmian",
    "khmr",
    "dupl",
    "mendekikakui",
    "lycian",
    "hebrew",
    "mend",
    "olchiki",
    "cypriot",
    "sidd",
    "cyrillic",
    "cyprominoan",
    "lepc",
    "caucasianalbanian",
    "oldpermic",
    "coptic",
    "paucinhau",
    "protocuneiform",
    "pcun",
    "grek",
    "duployan",
    "cherokee",
    "diak",
    "pauc",
    "plrd",
    "olck",
    "khudawadi"
  };
#define u8id_sc_strings ((const char *) &u8id_sc_strings_contents)
static const struct u8id_sc_name *
u8id_sc_lookup (const char *str, size_t len)
{
  static const unsigned char lengthtable[] =
    {
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  4,  0,  8,  0,  0,  0,  5,  4,  0,  0,
       0,  4,  0,  4,  0,  4,  0,  0,  9, 12,  6,  4,  0,  4,
       0, 10, 14,  0,  4,  4,  4,  0,  4,  0,  0,  4,  4,  0,
       0,  7,  0,  4,  0,  0,  8,  0,  0,  4,  4,  7,  6,  4,
       4,  0,  8,  0,  4,  0,  0,  0, 11,  4,  0,  4,  0,  4,
       0,  0,  0,  0,  4,  0,  0,  4,  4,  0,  0,  6,  0,  0,
       7,  4,  0,  4,  7,  0,  0,  4,  4,  0,  0,  3,  4,  0,
       4,  4,  0,  7,  4,  4,  4, 10,  0,  4,  0,  4,  0,  4,
       4,  0,  0,  0,  0, 12,  4,  0,  4,  4,  9,  0,  4,  4,
       4,  0,  0,  0,  0,  4,  0,  4,  4, 11,  4,  0,  0,  4,
       0,  4,  0,  0,  7,  0,  0,  0,  8,  4,  0,  0,  0,  0,
      10,  5,  0,  0,  0,  0,  0,  4,  0,  9,  4,  4,  0,  4,
      15,  0,  4, 10,  4,  4,  6,  0,  4,  4,  0,  0,  0,  0,
      12,  7,  0,  4,  0,  0,  0,  4,  4,  0,  0,  0,  0,  5,
       0,  4,  4,  0,  0,  0,  0,  4,  4,  5,  0,  9,  5, 19,
       0,  4,  4,  0,  2,  8,  0,  0,  0,  0,  0,  4,  0,  0,
       0,  0,  4,  0,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,
       5,  0,  0,  4,  0,  5,  0,  0,  0,  4,  0,  0,  0,  0,
       0,  4,  4,  5,  4, 11,  0,  4,  4,  0,  0,  0,  0,  0,
       0,  0,  0,  0, 20,  5,  5,  4,  4,  4, 11,  0,  0,  0,
       4,  0,  0,  4,  0,  6,  6,  0,  0,  0,  4,  0,  0,  7,
       4,  4,  0,  0,  6,  8,  4,  0,  4,  0,  0,  0,  4,  4,
       0,  0,  0, 15,  4,  0,  0,  4,  4,  0,  7, 11,  0,  0,
       7,  0,  7,  4,  0,  7,  5,  0, 20,  4,  4,  0,  0,  3,
       4,  0,  0,  0,  0,  0,  0,  4,  4,  0,  0,  0,  4,  6,
       0,  4,  0,  4,  0,  0, 10,  9,  0,  6,  0,  4,  4,  0,
       3,  0,  0,  5,  4,  0,  8,  0,  4,  4,  4,  4,  0, 18,
       6,  0,  0,  0,  4,  0,  0,  0,  8,  4,  9,  0,  0,  0,
       4,  8,  0,  8,  0,  0,  0, 21, 15,  0,  0,  0,  0,  6,
       0,  0,  0,  4,  4,  0,  0,  6,  0,  0,  0,  0,  5,  0,
       0, 12,  4,  5,  0,  0,  0,  0,  8,  0, 20,  0,  5,  0,
       0,  0,  3, 19,  4,  4,  4,  4,  4,  0,  8,  0,  7,  0,
       0,  9,  0,  0,  0,  0,  0,  8,  4,  0,  4,  4,  0,  8,
       6,  7, 11,  0,  4,  0,  0,  0,  0,  0,  0,  4, 17,  4,
       4,  0,  0,  7,  0,  0,  7,  7,  0,  0,  0,  0,  5,  0,
       0, 11,  0,  0,  0,  0,  7,  4,  7,  0,  9,  7,  7,  0,
       4,  0,  9,  0,  0,  0,  0,  7,  0,  0,  0,  0,  0,  0,
       7,  4,  4,  0,  0,  7,  0,  0,  4,  0,  7,  0,  0,  0,
       0,  0,  4,  7,  0,  0,  4,  0,  0,  0,  0, 10,  8,  7,
       0,  0,  9,  4,  7,  0,  7,  0,  9,  0, 14,  0,  8, 15,
       0,  4,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       7,  5,  9,  0,  0,  4,  0,  0, 15,  0, 10,  0,  6,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  4, 10,  0,  0, 11,  0,  0,  6,  7,  6,  0,
       0,  0,  4,  0,  4,  0, 10,  0,  0,  0,  0,  0,  0,  0,
       9,  0,  0,  8,  0,  8,  0,  7,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  3,  0,  4,  0,  4,  0, 10,  0,  0,  6,
       0,  0,  0,  0,  0,  4,  0,  0,  0,  0,  0,  0,  0,  0,
       6,  0,  0,  0,  0,  4,  0,  0,  0,  6,  0,  0,  0,  6,
       0,  0,  0,  0,  0,  0,  0,  4,  0,  0,  0,  0,  4,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  4, 10,  0,  0,  0,  9,
       0,  0,  4,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  4,  0,  0,  4,  0,  0,  4,  0,  0,  0,
       0,  0,  4,  0,  0,  0,  0,  4,  0,  0,  0,  0,  0,  4,
      10,  5,  0,  4,  6,  0,  0,  0,  4,  4,  4,  7,  0,  0,
       0,  0,  0,  0,  4,  7,  4,  4,  4,  6,  0,  5,  0,  0,
       4,  4,  0,  0,  4,  4,  0,  0,  4,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0, 10,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  4,  0,  0,  0,  0,  0,  0,  4,
       0,  0,  0,  0,  0,  0,  0, 12,  0,  0,  0,  6,  0,  0,
       0,  0,  0,  0,  6,  4,  0,  0,  0,  0,  0,  7,  0,  0,
       0,  0,  0,  7,  0,  0,  0,  0,  0,  4,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  8,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0, 11,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  4,  0,  0,  0,  0,  0, 17,  0,  0,  0,
       0,  9,  0,  0,  0,  0,  6,  0,  9, 14,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  4,
       8,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  8,  0,  0,  0,  0,
       0,  0,  0,  0,  4,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       4,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  4,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       4,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
       0,  0,  0,  0,  0,  0,  0,  9
    };
  static const struct u8id_sc_name u8id_sc_names[] =
    {
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str18, 80},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str20, 78},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str24, 95},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str25, 78},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str29, 59},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str31, 88},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str33, 82},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str36, 22},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str37, 82},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str38, 131},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str39, 132},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str41, 15},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str43, 135},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str44, 151},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str46, 55},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str47, 61},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str48, 127},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str50, 144},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str53, 14},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str54, 159},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str57, 171},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str59, 107},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str62, 173},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str65, 95},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str66, 129},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str67, 127},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str68, 132},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str69, 17},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str70, 124},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str72, 17},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str74, 102},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str78, 124},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str79, 125},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str81, 136},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str83, 42},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str88, 29},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str91, 135},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str92, 28},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str95, 28},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str98, 61},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str99, 25},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str101, 97},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str102, 133},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str105, 90},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str106, 1},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str109, 15},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str110, 106},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str112, 131},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str113, 133},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str115, 125},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str116, 142},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str117, 34},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str118, 96},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str119, 80},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str121, 39},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str123, 92},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str125, 128},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str126, 57},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str131, 137},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str132, 160},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str134, 137},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str135, 103},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str136, 36},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str138, 74},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str139, 152},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str140, 171},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str145, 79},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str147, 87},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str148, 158},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str149, 60},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str150, 177},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str153, 9},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str155, 173},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str158, 90},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str162, 128},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str163, 140},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str168, 140},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str169, 145},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str175, 99},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str177, 116},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str178, 91},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str179, 86},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str181, 172},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str182, 142},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str184, 56},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str185, 92},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str186, 5},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str187, 126},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str188, 134},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str190, 13},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str191, 22},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str196, 59},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str197, 25},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str199, 121},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str203, 94},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str204, 75},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str209, 165},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str211, 145},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str212, 151},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str217, 114},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str218, 1},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str219, 26},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str221, 88},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str222, 94},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str223, 86},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str225, 6},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str226, 161},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str228, 176},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str229, 6},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str235, 176},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str240, 24},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str248, 156},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str249, 60},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str252, 2},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str255, 36},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str257, 129},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str261, 27},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str267, 38},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str268, 63},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str269, 55},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str270, 155},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str271, 168},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str273, 168},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str274, 108},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str284, 32},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str285, 155},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str286, 170},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str287, 64},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str288, 41},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str289, 122},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str290, 107},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str294, 170},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str297, 31},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str299, 37},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str300, 14},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str304, 3},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str307, 5},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str308, 30},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str309, 98},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str312, 27},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str313, 144},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str314, 54},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str316, 111},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str320, 147},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str321, 2},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str325, 85},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str326, 110},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str329, 37},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str330, 165},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str332, 126},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str333, 122},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str336, 106},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str338, 79},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str339, 149},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str341, 58},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str342, 130},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str344, 64},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str345, 26},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str346, 119},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str349, 174},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str350, 174},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str357, 18},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str358, 153},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str362, 141},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str363, 141},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str365, 67},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str367, 68},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str370, 102},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str371, 160},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str373, 67},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str375, 43},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str376, 58},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str378, 21},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str381, 143},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str382, 21},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str384, 39},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str386, 175},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str387, 143},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str388, 104},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str389, 101},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str391, 147},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str392, 175},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str396, 33},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str400, 152},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str401, 148},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str402, 91},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str406, 4},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str407, 18},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str409, 12},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str413, 65},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str414, 103},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str419, 62},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str423, 45},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str424, 100},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str427, 41},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str432, 24},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str435, 97},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str436, 35},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str437, 146},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str442, 13},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str444, 163},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str446, 40},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str450, 89},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str451, 52},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str452, 117},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str453, 48},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str454, 89},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str455, 139},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str456, 70},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str458, 34},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str460, 74},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str463, 35},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str469, 4},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str470, 44},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str472, 62},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str473, 105},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str475, 139},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str476, 0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str477, 30},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str478, 83},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str480, 138},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str487, 77},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str488, 70},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str489, 116},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str490, 65},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str493, 75},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str496, 123},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str497, 81},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str502, 115},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str505, 93},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str510, 119},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str511, 83},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str512, 177},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str514, 105},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str515, 153},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str516, 172},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str518, 53},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str520, 98},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str525, 38},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str532, 120},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str533, 163},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str534, 130},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str537, 23},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str540, 134},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str542, 66},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str548, 81},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str549, 121},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str552, 19},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str557, 56},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str558, 138},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str559, 54},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str562, 1},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str563, 46},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str564, 33},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str566, 110},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str568, 45},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str570, 113},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str572, 73},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str573, 63},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str575, 73},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str588, 53},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str589, 50},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str590, 108},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str593, 66},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str596, 99},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str598, 166},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str600, 57},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str619, 8},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str620, 8},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str623, 158},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str626, 77},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str627, 157},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str628, 71},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str632, 71},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str634, 115},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str636, 69},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str644, 167},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str647, 10},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str649, 9},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str651, 118},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str662, 162},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str664, 52},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str666, 162},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str668, 49},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str671, 148},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str677, 85},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str686, 114},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str691, 23},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str695, 154},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str699, 96},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str707, 47},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str712, 76},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str722, 44},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str723, 111},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str727, 104},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str730, 157},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str746, 32},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str749, 72},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str752, 0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str758, 166},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str763, 7},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str769, 10},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str770, 101},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str771, 20},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str773, 113},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str774, 3},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str778, 146},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str779, 50},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str780, 123},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str781, 19},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str788, 12},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str789, 48},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str790, 150},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str791, 93},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str792, 169},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str793, 169},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str795, 11},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str798, 69},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str799, 167},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str802, 40},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str803, 16},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str806, 118},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str822, 43},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str832, 20},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str839, 51},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str847, 84},
      {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str851, 76},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str858, 16},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str859, 84},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str865, 164},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str871, 46},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str877, 120},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str890, 7},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str928, 47},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str942, 154},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str948, 42},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str953, 100},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str958, 44},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str960, 109},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str961, 112},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str976, 112},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1007, 11},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1008, 51},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1073, 150},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1082, 49},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1092, 109},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1115, 159},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1176, 164},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0}, {-1,0},
      {(int)(size_t)&((struct u8id_sc_strings_t *)0)->u8id_sc_strings_str1197, 72}
    };

  if (len <= U8ID_SC_MAX_WORD_LENGTH && len >= U8ID_SC_MIN_WORD_LENGTH)
    {
      unsigned int key = u8id_sc_hash (str, len);

      if (key <= U8ID_SC_MAX_HASH_VALUE)
        if (len == lengthtable[key])
          {
            const char *s = u8id_sc_names[key].name + u8id_sc_strings;

            if (*str == *s && !memcmp (str + 1, s + 1, len - 1))
              return &u8id_sc_names[key];
          }
    }
  return (struct u8id_sc_name *) 0;
}

/* ---- Global state ---- */

unsigned s_u8id_options = U8ID_TR31_ALLOWED;
enum u8id_norm s_u8id_norm = U8ID_NFC;
enum u8id_profile s_u8id_profile = U8ID_PROFILE_TR39_4;
unsigned s_maxlen = 1024;

U8ID_LOCAL const char *u8ident_errstr(int errcode) {
  static const char *const _str[] = {
      "ERR_CONFUS",      "ERR_COMBINE",          "ERR_ENCODING",
      "ERR_SCRIPTS",     "ERR_SCRIPT",           "ERR_XID",
      "EOK",             "EOK_NORM",             "EOK_WARN_CONFUS",
      "EOK_NORM_WARN_CONFUS",
  };
  assert(errcode >= -6 && errcode <= 3);
  return _str[errcode + 6];
}

/* ---- UTF-8 ---- */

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
  /* C0 and C1 are overlong, F5.. above U+10FFFF */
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

/* ---- Context management ---- */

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
  // faster check, as we have no NON-xid's
  return sc_search(cp, nonxid_script_list, ARRAY_SIZE(nonxid_script_list));
}

/* Search for list of script indices */
U8ID_LOCAL const struct scx *u8ident_get_scx(const uint32_t cp) {
  return (const struct scx *)binary_search(
      cp, (char *)scx_list, ARRAY_SIZE(scx_list), sizeof(*scx_list));
}
/* Search for TR39 XID entry, in start or cont lists */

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
U8ID_LOCAL bool u8ident_is_bidi(const uint32_t cp) {
  return linear_search(cp, bidi_list, ARRAY_SIZE(bidi_list));
}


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

/* ---- TR39 lookup ---- */
/* Internal: struct-pointer versions used by check_buf */
static const struct sc_tr39 *isTR39_start_p(const uint32_t cp) {
  return (const struct sc_tr39 *)binary_search(
      cp, (char *)tr39_start_list, ARRAY_SIZE(tr39_start_list),
      sizeof(*tr39_start_list));
}

static const struct sc_tr39 *isTR39_cont_p(const uint32_t cp) {
  return (const struct sc_tr39 *)binary_search(
      cp, (char *)tr39_cont_list, ARRAY_SIZE(tr39_cont_list),
      sizeof(*tr39_cont_list));
}

U8ID_LOCAL const struct sc_tr39 *u8ident_get_tr39(const uint32_t cp) {
  const struct sc_tr39 *sc = isTR39_start_p(cp);
  return sc ? sc : isTR39_cont_p(cp);
}

U8ID_LOCAL bool isALLUTF8_start(const uint32_t cp) {
  return isASCII_start(cp) || cp > 127;
}
U8ID_LOCAL bool isALLUTF8_cont(const uint32_t cp) {
  return isASCII_cont(cp) || cp > 127;
}


// bitmask of u8id_idtypes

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


/* ---- tr31 function table ---- */

/* ---- tr31 options ---- */

U8ID_LOCAL enum u8id_options u8ident_tr31(void) {
  return U8ID_TR31_DEFAULT;
}

/* ---- Initialization  (hardcoded TR39_4) ---- */

U8ID_EXTERN int u8ident_init(enum u8id_profile profile, enum u8id_norm norm,
                        unsigned options) {
  if (options > 1023)
    return -1;
  if (profile < U8ID_PROFILE_1 || profile > U8ID_PROFILE_TR39_4)
    return -1;
  if (norm > U8ID_FCC)
    return -1;
  u8ident_free();
  s_u8id_norm = U8ID_NFC;
  s_u8id_profile = U8ID_PROFILE_TR39_4;
  s_u8id_options = (options & ~127) | U8ID_TR31_ALLOWED;
  return 0;
}

enum u8id_norm u8ident_norm(void) { return s_u8id_norm; }
enum u8id_profile u8ident_profile(void) { return s_u8id_profile; }
unsigned u8ident_options(void) { return s_u8id_options; }

U8ID_EXTERN void u8ident_set_maxlength(unsigned maxlen) {
  if (maxlen > 1)
    s_maxlen = maxlen;
}
unsigned u8ident_maxlength(void) { return s_maxlen; }

/* ---- UTF-8 helpers ---- */

typedef struct {
  uint8_t mask;
  uint8_t lead;
  uint32_t beg;
  uint32_t end;
  int bits_stored;
} _utf_t;

static const _utf_t *utf[] = {
    [0] = &(_utf_t){0x3f, 0x80, 0,       0,        6},
    [1] = &(_utf_t){0x7f, 0x00, 0000,    0177,     7},
    [2] = &(_utf_t){0x1f, 0xc0, 0200,    03777,    5},
    [3] = &(_utf_t){0x0f, 0xe0, 04000,   0177777,  4},
    [4] = &(_utf_t){0x07, 0xf0, 0200000, 04177777, 3},
    &(_utf_t){0},
};

static int utf8_len(const unsigned char ch) {
  int len = 0;
  for (_utf_t **u = (_utf_t **)utf; *u; ++u) {
    if ((ch & ~(*u)->mask) == (*u)->lead)
      break;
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
  cp = (*str++ & utf[bytes]->mask) << shift;
  for (int i = 1; i < bytes; ++i, ++str) {
    shift -= utf[0]->bits_stored;
    cp |= (*str & utf[0]->mask) << shift;
  }
  *strp = (char *)str;
  return cp;
}

/* ---- Core: check_buf (no #if, uses struct pointers) ---- */
/* Keep in sync with u8ident_check_buf_impl in u8ident.c */

/* CP is not a TR39 identifier character. The reason may be its script,
   which is not Recommended. */
static enum u8id_errors u8ident_err_xid(const uint32_t cp) {
  const uint8_t scr = u8ident_get_script(cp);
  if (scr >= FIRST_EXCLUDED_SCRIPT && scr < SC_Unknown)
    return U8ID_ERR_SCRIPT;
  return U8ID_ERR_XID;
}

/* Checks only the characters of the identifier, which is not normalized:
   they must be TR39 identifier characters, as the characters of its
   normalized form. */
static enum u8id_errors u8ident_check_xid(const char *buf, const int bufsz) {
  struct ctx_t *ctx = u8ident_ctx();
  char *s = (char *)buf;
  const char *e = &buf[bufsz];
  bool is_first = true;
  uint32_t cp = 0;
  while (s < e && *s) {
    if (unlikely(!u8ident_next_cp(&s, e, &cp))) {
      ctx->last_cp = 0;
      return U8ID_ERR_ENCODING;
    }
    if (unlikely(!isTR39_start_p(cp) && (is_first || !isTR39_cont_p(cp)))) {
      ctx->last_cp = cp;
      return u8ident_err_xid(cp);
    }
    is_first = false;
  }
  // The normalization may change a medial form
  if (!is_first && u8ident_is_tr39_MEDIAL(cp)) {
    ctx->last_cp = cp;
    return U8ID_ERR_XID;
  }
  return U8ID_EOK;
}

/* Checks the characters, marks and scripts of the identifier, which is in
   NFC, and adds its scripts to the context. */
static enum u8id_errors u8ident_check_buf_impl(struct ctx_t *ctx,
                                               const char *buf,
                                               const int bufsz) {
  char *s = (char *)buf;
  const char *e = (char *)&buf[bufsz];
  const struct sc_tr39 *tr39;
  enum u8id_sc basesc = SC_Unknown; /* of the last character with a script */
  uint32_t cp = 0, prev_cp = 0, base_cp = 0, greek_confus_cp = 0;
  int seq_mn = 0;
  bool has_latin = u8ident_has_script_ctx(SC_Latin, ctx);
  bool id_latin = false, id_greek = false, greek_distinct = false;
  uint32_t latin_confus_cp = 0;

  if (unlikely(bufsz <= 0)) {
    ctx->last_cp = 0;
    return U8ID_ERR_XID;
  }
  if (unlikely(!u8ident_next_cp(&s, e, &cp))) {
    ctx->last_cp = 0;
    return U8ID_ERR_ENCODING;
  }
  tr39 = isTR39_start_p(cp);
  if (unlikely(!tr39)) {
    ctx->last_cp = cp;
    return u8ident_err_xid(cp);
  }

  for (;;) {
    const enum u8id_sc scr = tr39->sc;
    const enum u8id_gc gc = tr39->gc;
    const char *scx = tr39->scx;
    const bool is_mark = gc == GC_Mn || gc == GC_Mc || gc == GC_Me;

    if (is_mark) {
      if (unlikely(!u8ident_check_mark(cp, gc != GC_Mc, scr, scx, basesc,
                                       base_cp, prev_cp, &seq_mn))) {
        ctx->last_cp = cp;
        return U8ID_ERR_COMBINE;
      }
    } else {
      seq_mn = 0;
      base_cp = cp;
    }

    if (scr == SC_Common || scr == SC_Inherited) {
      /* U+30FC KATAKANA-HIRAGANA PROLONGED SOUND MARK only continues a
         kana run, not a Latin one. */
      if (unlikely(cp == 0x30FC && basesc != SC_Hiragana &&
                   basesc != SC_Katakana)) {
        ctx->last_cp = cp;
        return U8ID_ERR_SCRIPTS;
      }
      goto next; /* Common and Inherited mix with all scripts */
    }

    /* A new script: may it be mixed with the scripts seen before? */
    if (scr == SC_Latin ? !has_latin : !u8ident_has_script_ctx(scr, ctx)) {
      enum u8id_errors err = u8ident_check_mix(ctx, scr, U8ID_PROFILE_TR39_4);
      if (err == U8ID_EOK && scr == SC_Latin && ctx->has_greek_confus)
        err = U8ID_ERR_CONFUS;
      if (unlikely(err != U8ID_EOK)) {
        ctx->last_cp =
            err == U8ID_ERR_CONFUS && greek_confus_cp ? greek_confus_cp : cp;
        return err;
      }
      u8ident_add_script_ctx(scr, ctx);
      if (scr == SC_Latin)
        has_latin = true;
    }
    /* Some Greek may mix with Latin, only not the confusables. They are
       judged at the end of the identifier. */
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
    tr39 = isTR39_cont_p(cp);
    if (unlikely(!tr39))
      tr39 = isTR39_start_p(cp);
    if (unlikely(!tr39)) {
      ctx->last_cp = cp;
      return u8ident_err_xid(cp);
    }
    if ((s >= e || !*s) && u8ident_is_tr39_MEDIAL(cp)) {
      ctx->last_cp = cp;
      return U8ID_ERR_XID;
    }
  }
  /* A Greek letter which looks like a Latin one is confusable, if its
     identifier has a Latin letter, or no Greek letter without a Latin
     look-alike: ο and xο, but not λόγος. */
  if (greek_confus_cp && (id_latin || !greek_distinct)) {
    if (has_latin) {
      ctx->last_cp = greek_confus_cp;
      return U8ID_ERR_CONFUS;
    }
    ctx->has_greek_confus = 1; /* for a later Latin */
  }
  /* And a Latin letter which looks like a Greek one, in an identifier with
     Greek letters: Δo */
  if (latin_confus_cp && id_greek) {
    ctx->last_cp = latin_confus_cp;
    return U8ID_ERR_CONFUS;
  }
  return U8ID_EOK;
}

/* Checks the identifier in NFC. Only the scripts of a valid identifier are
   remembered in the context: the scripts of a rejected one are kept for
   `u8ident_existing_scripts` only, until the next check. */
static enum u8id_errors u8ident_check_ctx(const char *buf, const int bufsz) {
  struct ctx_t *ctx = u8ident_ctx();
  enum u8id_errors ret;
  u8ident_begin_ctx(ctx);
  ret = u8ident_check_buf_impl(ctx, buf, bufsz);
  if (ret < 0)
    ctx->is_failed = 1;
  return ret;
}

/* Canonically equivalent identifiers are the same identifier: all checks
   are done with the NFC of the identifier. Only its characters must be
   TR39 identifier characters before the normalization too.
   Keep in sync with u8ident_check_norm in u8ident.c */
U8ID_EXTERN enum u8id_errors u8ident_check_buf(const char *buf, const int bufsz,
                                          char **outnorm) {
  if (unlikely(u8ident_tr39_need_normalize(buf, bufsz))) {
    enum u8id_errors ret = u8ident_check_xid(buf, bufsz);
    char *norm;
    if (ret < 0)
      return ret;
    norm = u8ident_normalize(buf, bufsz);
    if (norm) {
      const char *nul = (const char *)memchr(buf, 0, bufsz);
      const size_t srclen = nul ? (size_t)(nul - buf) : (size_t)bufsz;
      const size_t len = strlen(norm);
      const bool changed = len != srclen || memcmp(norm, buf, len) != 0;
      ret = u8ident_check_ctx(norm, (int)len);
      if (ret >= 0) {
        if (changed) {
          u8ident_ctx()->last_cp = 0;
          ret = U8ID_EOK_NORM;
        }
        if (outnorm) {
          *outnorm = norm;
          norm = NULL;
        }
      }
      free(norm);
      return ret;
    }
    // cannot be normalized
    if (outnorm)
      *outnorm = NULL;
    ret = u8ident_check_ctx(buf, bufsz);
    return ret < 0 ? ret : U8ID_EOK_NORM;
  }
  return u8ident_check_ctx(buf, bufsz);
}

/* ---- String wrapper ---- */

U8ID_EXTERN enum u8id_errors u8ident_check(const uint8_t *string, char **outnorm) {
  return u8ident_check_buf((char *)string, strlen((char *)string), outnorm);
}

