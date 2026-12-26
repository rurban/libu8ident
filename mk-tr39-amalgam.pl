#!/usr/bin/perl
# mk-tr39-amalgam.pl — regenerate self-contained u8ident-tr39.c
# Usage: perl mk-tr39-amalgam.pl [srcdir]
# Requires: unifdef in $PATH or $UNIFDEF env var.
#
# The amalgam is structured as:
#   1. Fixed preamble (license, standard includes, inline types + enums,
#      unitr39.h, inlined data arrays, global state, errstr)
#   2. Generated from u8idscr.c via unifdef + filtering (only TR39-relevant
#      functions; skips everything that references XID/ID/ALLOWED/etc lists)
#   3. Fixed tail (TR39-specific init, utf8 helpers, check_buf, stubs)

use strict;
use warnings;

my $srcdir = $ARGV[0] // '.';
my $UNIFDEF = $ENV{UNIFDEF} // 'unifdef';

# Flags mirror Makefile.am U8IFDEF, plus -UNO_UNITR39 so unifdef collapses
# the #ifndef NO_UNITR39 guards and we get the TR39-enabled code paths.
my @flags = qw(
    -DU8ID_TR31=3 -DU8ID_PROFILE_TR39 -DU8ID_NORM=0
    -UHAVE_CROARING -UHAVE_CONFUS
    -DENABLE_CHECK_XID -UDISABLE_CHECK_XID
    -UDEBUG -UPERF_TEST -UDISABLE_U8ID_TR31
    -DU8ID_PROFILE=8 -UHAVE_CONFIG_H -UNO_UNITR39
);

# ── 1. Fixed preamble ─────────────────────────────────────────────────────────

print <<'PREAMBLE';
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

PREAMBLE

# ── Inline data arrays needed by the tail (from scripts.h, mark.h) ───────

sub extract_array {
    my ($file, $name) = @_;
    open my $fh, '<', "$srcdir/$file" or die "$file: $!";
    local $/;
    my $text = <$fh>;
    # Match: [U8ID_LOCAL] const type name[] = { ... };
    $text =~ /^(?:U8ID_LOCAL\s+)?(const\s+[\w\s*]*?\Q$name\E\[\]\s*=\s*\{.*?\n\};)/ms
        or die "Could not find $name in $file";
    return $1;
}

sub inline_array {
    my ($file, $name) = @_;
    my $def = extract_array($file, $name);
    # Strip U8ID_LOCAL prefix if present
    $def =~ s/^U8ID_LOCAL\s+//;
    print "$def\n\n";
}

print "/* ---- Inlined data from scripts.h, mark.h ---- */\n\n";
inline_array('scripts.h', 'bidi_list');
inline_array('scripts.h', 'greek_confus_list');
inline_array('scripts.h', 'latin_greek_confus_list');
inline_array('scripts.h', 'nonxid_script_list');
inline_array('scripts.h', 'scx_list');
inline_array('scripts.h', 'all_scripts');
inline_array('mark.h',   'nsm_letters');

# The gperf script name lookup, generated by mkscripts.pl without
# preprocessor conditionals
{
    open my $fh, '<', "$srcdir/scnames.h" or die "scnames.h: $!";
    local $/;
    print "/* ---- Inlined scnames.h ---- */\n", <$fh>, "\n";
}

print <<'PREAMBLE2';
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

PREAMBLE2

my %skip_fn = map { $_ => 1 } qw(
    u8ident_is_MEDIAL
    u8ident_is_MARK
    u8ident_get_tr39
    isALLOWED_start
    isALLOWED_cont
    isID_start
    isID_cont
    isXID_start
    isXID_cont
    isC11_start
    isC11_cont
    u8ident_get_gc
    u8ident_gc_name
    u8ident_get_idtypes
);

my $in_body    = 0;  # 1 once we're past the file header
my @skip_stack = (); # non-empty while inside a function we are skipping
my $depth      = 0;  # brace depth inside the skipped function
my $tr39cont   = 0;  # state: 0=before, 1=in isTR39_cont, 2=just closed it

# ── 2. Run unifdef over u8idscr.c to collapse preprocessor conditionals ─────
my $srcfile = "$srcdir/u8idscr.c";
my @cmd = ($UNIFDEF, @flags, $srcfile);
open my $up, '-|', @cmd or die "Cannot run @cmd: $!";
my @src = <$up>;
close $up;
# unifdef exits 1 when it removed lines (normal); only >1 is an error.
die "unifdef failed on $srcfile (exit @{[$? >> 8]})\n" if ($? >> 8) > 1;

for my $line (@src) {

    # ── Advance past the file header (license, includes, global state) ──────
    # Skip until we reach the comment before the contexts.
    # Print the trigger line itself so it appears in the output, then
    # continue processing normally.
    unless ($in_body) {
        if ($line =~ m{^// not yet thread-safe}) {
            $in_body = 1;
            print $line;   # emit the first line of the docstring
        }
        next;
    }

    # ── Stop before normalization helpers and trailing comment block ─────────
    last if $line =~ /^\/\* quickcheck these lists/;
    last if $line =~ /^U8ID_LOCAL bool u8ident_maybe_normalized\b/;
    last if $line =~ m{^// See also the Table 3};

    # ── Enter skip mode when we hit a function we don't want ─────────────────
    if (!@skip_stack) {
        for my $fn (keys %skip_fn) {
            if ($line =~ /\b\Q$fn\E\b/ && $line =~ /\(/) {
                push @skip_stack, $fn;
                $depth = ($line =~ tr/\{//) - ($line =~ tr/\}//);
                last;
            }
        }
        next if @skip_stack;
    }

    # ── While in skip mode, track braces ─────────────────────────────────────
    if (@skip_stack) {
        $depth += ($line =~ tr/\{//);
        $depth -= ($line =~ tr/\}//);
        if ($depth <= 0) { pop @skip_stack; $depth = 0; }
        next;
    }

    # ── Track isTR39_cont to inject pointer wrappers after it ────────────────
    if ($tr39cont == 0 && $line =~ /^U8ID_C_EXTERN bool isTR39_cont\b/) {
        $tr39cont = 1;
    } elsif ($tr39cont == 1 && $line =~ /^\}/) {
        $tr39cont = 2;
    }

    print $line;

    # ── Inject isTR39_start_p / isTR39_cont_p immediately after isTR39_cont ──
    if ($tr39cont == 2) {
        $tr39cont = 3;  # emit once only
        print <<'TR39_PTRS';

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

TR39_PTRS
    }
}

# ── 3. Fixed TR39 tail (init, check_buf, stubs) ───────────────────────────────
# Update this section when the core TR39 algorithm changes in u8ident.c.

print <<'TAIL';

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

TAIL
