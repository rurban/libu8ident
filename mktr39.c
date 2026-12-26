/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2021, 2022, 2025 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Create and test a secure variant of C11 identifiers, the TR39 profile:
   * TR39#5.2 Mixed-Scripts Moderately Restrictive (4), but allow Greek scripts
     (hence TR39_4),
   * Disallow all Limited_Use and Excluded scripts,
   * Only allow TR 39#1 Recommended, Inclusion, and not-confusable Technical
     Identifier Type properties,
     Forbid confusables in Technical, such as ǃ U+1C3 "LATIN LETTER ALVEOLAR
   CLICK" ǀ U+1C0 "LATIN LETTER DENTAL CLICK" and ǁ U+1C1 "LATIN LETTER LATERAL
   CLICK"
   * NFC normalization, only with the canonical compositions of the TR39
     characters (tr39_nfc_list).
   * Reject illegal mark sequences (Lm, Mn, Mc) with mixed-scripts (SCX) as
     ill-formed.

   See doc/c11.md and doc/D2528R1.md

   TODO:
   List of Lm chars in the resulting list, for P2528R0 7.3
   Number of Identifier_Type filtering (before, after).
   Number of Script filtering (before, after)
   Number of NFC filtering (before, after)
*/
#include "u8id_private.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <stdbool.h>
#ifdef HAVE_SYS_TYPES_H
#  include <sys/types.h>
#endif
#ifdef HAVE_SYS_STAT_H
#  include <sys/stat.h>
#endif
#ifdef HAVE_DIRENT_H
#  include <dirent.h>
#endif
#if defined HAVE_DIRENT_H && !defined _MSC_VER
#  include <dirent.h>
#endif
#ifdef _MSC_VER
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  define strtok_r strtok_s
#endif

#include "u8ident.h"
#include "u8idscr.h"
#define EXTERN_SCRIPTS
#include "unic11.h"

// Local SCX data, parsed directly from ScriptExtensions.txt and
// PropertyValueAliases.txt.  This avoids depending on scripts.h scx_list.
#define MAX_LOCAL_SCX 512
#define MAX_SCX_SCRIPTS 32

static struct {
  char short_name[32];
  char long_name[64];
} pva_map[256];
static int pva_count = 0;

static struct local_scx {
  uint32_t from;
  uint32_t to;
  char scx[MAX_SCX_SCRIPTS + 1];
} local_scx_list[MAX_LOCAL_SCX];
static int local_scx_count = 0;

// UCD_DIR: the UCD files, as /usr/share/unicode. Else the current directory.
static FILE *ucd_fopen(const char *name) {
  const char *dir = getenv("UCD_DIR");
  if (dir && *dir) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *fp = fopen(path, "r");
    if (fp)
      return fp;
  }
  return fopen(name, "r");
}

static int read_pva(void) {
  FILE *fp = ucd_fopen("PropertyValueAliases.txt");
  if (!fp) {
    fprintf(stderr, "Cannot open PropertyValueAliases.txt\n");
    return -1;
  }
  char line[256];
  while (fgets(line, sizeof(line), fp)) {
    char short_name[32], long_name[64];
    if (sscanf(line, "sc ; %31s ; %63s", short_name, long_name) == 2) {
      strcpy(pva_map[pva_count].short_name, short_name);
      strcpy(pva_map[pva_count].long_name, long_name);
      pva_count++;
    }
  }
  fclose(fp);
  return 0;
}

static const char *pva_lookup(const char *short_name) {
  for (int i = 0; i < pva_count; i++) {
    if (strcmp(pva_map[i].short_name, short_name) == 0)
      return pva_map[i].long_name;
  }
  return short_name;
}

static int script_name_to_enum(const char *name) {
  if (!name)
    return -1;
  for (int i = 0; i <= LAST_SCRIPT; i++) {
    if (!all_scripts[i])
      continue;
    if (strcmp(all_scripts[i], name) == 0)
      return i;
  }
  return -1;
}

static int read_scx(void) {
  FILE *fp = ucd_fopen("ScriptExtensions.txt");
  if (!fp) {
    fprintf(stderr, "Cannot open ScriptExtensions.txt\n");
    return -1;
  }
  char line[512];
  uint32_t prev_to = 0;
  const char *prev_scx_str = NULL;
  while (fgets(line, sizeof(line), fp)) {
    if (line[0] == '#' || line[0] == '\n')
      continue;
    if (strncmp(line, "# @", 3) == 0)
      continue;
    char *p = line;
    char *endptr;
    uint32_t from = strtoul(p, &endptr, 16);
    if (endptr == p)
      continue;
    p = endptr;
    uint32_t to = from;
    if (*p == '.' && p[1] == '.') {
      p += 2;
      to = strtoul(p, &endptr, 16);
      p = endptr;
    }
    while (*p == ' ' || *p == '\t')
      p++;
    if (*p != ';')
      continue;
    p++;
    while (*p == ' ' || *p == '\t')
      p++;
    char *scripts_start = p;
    char *hash = strchr(p, '#');
    if (!hash)
      continue;
    *hash = '\0';

    // UCD bug workaround for 0x0345
    if (from == 0x0345) {
      from = 0x342;
      prev_to = 0x341;
    }

    char scx_bytes[MAX_SCX_SCRIPTS + 1] = {0};
    int scx_len = 0;
    char *saveptr;
    char *tok = strtok_r(scripts_start, " \t\r\n", &saveptr);
    while (tok) {
      if (scx_len >= MAX_SCX_SCRIPTS) {
        fprintf(stderr, "Too many scripts at U+%04X (max %d); increase MAX_SCX_SCRIPTS\n",
                from, MAX_SCX_SCRIPTS);
        break;
      }
      int sc_enum = script_name_to_enum(tok);
      if (sc_enum < 0) {
        const char *long_name = pva_lookup(tok);
        sc_enum = script_name_to_enum(long_name);
      }
      if (sc_enum < 0) {
        fprintf(stderr, "Unknown script %s at U+%04X\n", tok, from);
      } else {
        scx_bytes[scx_len++] = (char)sc_enum;
      }
      tok = strtok_r(NULL, " \t\r\n", &saveptr);
    }
    scx_bytes[scx_len] = '\0';

    // Merge with previous range if contiguous and same scx
    if (prev_to + 1 == from && prev_scx_str && strEQ(prev_scx_str, scx_bytes) &&
        local_scx_count > 0) {
      local_scx_list[local_scx_count - 1].to = to;
    } else {
      if (local_scx_count >= MAX_LOCAL_SCX) {
        fprintf(stderr, "Too many SCX ranges\n");
        break;
      }
      local_scx_list[local_scx_count].from = from;
      local_scx_list[local_scx_count].to = to;
      memcpy(local_scx_list[local_scx_count].scx, scx_bytes, scx_len + 1);
      local_scx_count++;
    }
    prev_to = to;
    prev_scx_str = local_scx_list[local_scx_count - 1].scx;
  }
  fprintf(stderr, "read_scx: loaded %d ranges\n", local_scx_count);
  fclose(fp);
  return 0;
}

// The canonical compositions: NFC composes a and b to c.
#define MAX_NFC 1100
static struct nfc_pair {
  uint32_t b;
  uint32_t a;
  uint32_t c;
} nfc_list[MAX_NFC];
static int nfc_count = 0;

static int cmp_nfc(const void *p1, const void *p2) {
  const struct nfc_pair *x = (const struct nfc_pair *)p1;
  const struct nfc_pair *y = (const struct nfc_pair *)p2;
  if (x->b != y->b)
    return x->b < y->b ? -1 : 1;
  return x->a < y->a ? -1 : x->a > y->a;
}

// indices into nfc_list by c
static int cmp_nfd(const void *p1, const void *p2) {
  const uint32_t x = nfc_list[*(const uint16_t *)p1].c;
  const uint32_t y = nfc_list[*(const uint16_t *)p2].c;
  return x < y ? -1 : x > y;
}

// Reads the canonical decompositions into two characters from
// UnicodeData.txt. Only the ones which NFC composes again, the Primary
// Composites: not the Composition Exclusions. Sorted by b, a.
static int read_nfc(void) {
  FILE *fp = ucd_fopen("UnicodeData.txt");
  char line[512];
  if (!fp) {
    fprintf(stderr, "Cannot open UnicodeData.txt\n");
    return -1;
  }
  while (fgets(line, sizeof(line), fp)) {
    unsigned c, a, b;
    char tmp[8];
    size_t len;
    char *norm;
    // cp;name;gc;ccc;bidi;decomposition. Not the <compat> ones.
    if (sscanf(line, "%X;%*[^;];%*[^;];%*[^;];%*[^;];%X %X;", &c, &a, &b) != 3)
      continue;
    if (!enc_utf8(tmp, &len, c))
      continue;
    norm = u8ident_normalize(tmp, (int)len);
    if (norm && strEQ(tmp, norm)) {
      if (nfc_count >= MAX_NFC) {
        fprintf(stderr, "Too many compositions; increase MAX_NFC\n");
        free(norm);
        fclose(fp);
        return -1;
      }
      nfc_list[nfc_count++] = (struct nfc_pair){b, a, c};
    }
    free(norm);
  }
  fclose(fp);
  qsort(nfc_list, nfc_count, sizeof(*nfc_list), cmp_nfc);
  fprintf(stderr, "read_nfc: loaded %d compositions\n", nfc_count);
  return 0;
}

static const struct local_scx *local_get_scx(const uint32_t cp) {
  int n = local_scx_count;
  const char *p = (char *)local_scx_list;
  const size_t size = sizeof(local_scx_list[0]);
  while (n > 0) {
    const struct local_scx *pos = (const struct local_scx *)(p + size * (n / 2));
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

static inline struct sc *binary_search(const uint32_t cp, const char *list,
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

/* TR 39#1 Recommended, Inclusion, Technical Identifier Type properties */
static inline bool isSkipIdtype(const uint32_t cp) {
  struct range_short *s = (struct range_short *)binary_search(
      cp, (char *)idtype_list, ARRAY_SIZE(idtype_list), sizeof(*idtype_list));
  if (s)
    return s->types & (U8ID_Limited_Use | U8ID_Default_Ignorable |
                       U8ID_Deprecated | U8ID_Exclusion | U8ID_Not_NFKC |
                       U8ID_Not_XID | U8ID_Obsolete | U8ID_Uncommon_Use);
  else
    return false;
}

// allow U8ID_Exclusion for the _excl_ lists
static inline bool isExcludedIdtype(const uint32_t cp) {
  struct range_short *s = (struct range_short *)binary_search(
      cp, (char *)idtype_list, ARRAY_SIZE(idtype_list), sizeof(*idtype_list));
  if (s)
    return s->types &
           (U8ID_Limited_Use | U8ID_Default_Ignorable | U8ID_Deprecated |
            U8ID_Not_NFKC | U8ID_Not_XID | U8ID_Obsolete | U8ID_Uncommon_Use);
  else
    return false;
}

// disallow 0xFF00-0xFFEF, homoglyph with LATIN A-Z
static inline bool isHalfwidthOrFullwidth(const uint32_t cp) {
  return (cp >= 0xFF00 && cp <= 0xFFEF);
}

// disallow Arabic Presentation Forms-A and B
static inline bool isArabicPresentationForm(const uint32_t cp) {
  return (cp >= 0xFB50 && cp <= 0xFDFF) || (cp >= 0xFE70 && cp <= 0xFEFF);
}

// uint8_t[10FFFF/8]
#define BITGET(b, i) (b[i >> 3] & (1 << (7 - (i & 7)))) != 0
#define BITSET(b, i) b[i >> 3] |= (1 << (7 - (i & 7)))
#define BITCLR(b, i) b[i >> 3] &= ~(1 << (7 - (i & 7)))

struct stats {
  unsigned ranges, singles, codepoints;
} stats;

static char *cquote_new(const char *s) {
  long l = (strlen(s) * 4) + 1;
  char *ret = malloc(l);
  uint8_t *p = (uint8_t *)s;
  char *r = ret;
  while (*p) {
    assert(l > 0);
    snprintf(r, l, "\\x%02x", *p);
    p++;
    r += 4;
    l -= 4;
  }
  *r = '\0'; // terminate to avoid calloc
  return ret;
}

static const char *script_kind(const uint8_t s) {
  return s >= FIRST_LIMITED_USE_SCRIPT ? " (Limited)"
         : s >= FIRST_EXCLUDED_SCRIPT  ? " (Excluded)"
                                       : "";
}

// The ranges of the set u from start, with the script as comment.
static void emit_ranges(FILE *f, size_t start, uint8_t *u) {
  unsigned from = (unsigned)start;
  bool on = BITGET(u, from);
  for (unsigned i = start; i < 0x10ffff; i++) {
    if (BITGET(u, i)) {
      if (!on) { // now on, and was off
        from = i;
        on = true;
      }
    } else if (on) { // now off. emit the range
      if (from <= i - 1) {
        char tmp[32];
        size_t len;
        const unsigned to = i - 1;
        const uint8_t s = u8ident_get_script(from);
        enc_utf8(tmp, &len, from);
        fprintf(f, "    {0x%X, 0x%X}, // %s%s %s", from, to,
                u8ident_script_name(s), script_kind(s), tmp);
        if (from == to) {
          stats.singles++;
          fprintf(f, "\n");
        } else {
          stats.ranges++;
          enc_utf8(tmp, &len, to);
          fprintf(f, "..%s\n", tmp);
        }
        stats.codepoints += (i - from - 1);
      }
      from = i;
      on = false;
    }
  }
}

static bool is_mark_gc(const enum u8id_gc gc) {
  return gc == GC_Mn || gc == GC_Mc || gc == GC_Me;
}

static bool same_scx(const struct local_scx *s1, const struct local_scx *s2) {
  // if both are NULL or both are defined and equal, it's equal.
  return (!s1 && !s2) || (s1 && s2 && strEQ(s1->scx, s2->scx));
}

// The ranges of the set u from start as struct sc_tr39, with the script, the
// General_Category and the Script_Extensions. A range ends where the script
// or the Script_Extensions change, at a mark with another General_Category,
// and between marks and other characters.
// Other changes of the General_Category are only recorded as GC_L, if both
// are letters, or as GC_V.
static void emit_sc_ranges(FILE *f, const uint32_t start, const uint8_t *u) {
  for (uint32_t from = start; from < 0x110000; from++) {
    if (!(BITGET(u, from)))
      continue;
    const uint8_t s = u8ident_get_script(from);
    const enum u8id_gc gc = u8ident_get_gc(from);
    const struct local_scx *scx = local_get_scx(from);
    char gcname[3];
    char tmp[32];
    size_t len;
    uint32_t to = from;
    strcpy(gcname, u8ident_gc_name(gc));
    for (uint32_t i = from + 1; i < 0x110000 && BITGET(u, i); i++) {
      const enum u8id_gc gc2 = u8ident_get_gc(i);
      if (u8ident_get_script(i) != s || !same_scx(scx, local_get_scx(i)))
        break;
      if (gc2 != gc) {
        if (is_mark_gc(gc) || is_mark_gc(gc2))
          break;
        // we cannot represent L& as enum, so use just GC_L or GC_V
        if (gcname[0] != 'V' && gcname[0] == *u8ident_gc_name(gc2))
          gcname[1] = '\0';
        else
          strcpy(gcname, "V");
      }
      to = i;
    }
    fprintf(f, "    {0x%X, 0x%X, SC_%s, GC_%s", from, to,
            u8ident_script_name(s), gcname);
    if (scx) {
      char *q = cquote_new(scx->scx);
      fprintf(f, ", \"%s\"}, //", q);
      for (size_t i = 0; i < strlen(scx->scx); i++) {
        fprintf(f, "%s%s", i ? "," : "",
                u8ident_script_name((uint8_t)scx->scx[i]));
      }
      free(q);
    } else
      fprintf(f, ", NULL},");
    enc_utf8(tmp, &len, from);
    fprintf(f, " // %s %s", script_kind(s), tmp);
    if (from == to) {
      stats.singles++;
      fprintf(f, "\n");
    } else {
      stats.ranges++;
      enc_utf8(tmp, &len, to);
      fprintf(f, "..%s\n", tmp);
    }
    stats.codepoints += to - from + 1;
    from = to;
  }
}

// The Canonical_Combining_Class of the marks in the set u, if not 0.
static void emit_ccc_ranges(FILE *f, const uint8_t *u) {
  for (uint32_t from = 0x300; from < 0x110000; from++) {
    const uint8_t ccc = BITGET(u, from) ? u8ident_ccc(from) : 0;
    char tmp[32];
    size_t len;
    uint32_t to = from;
    if (!ccc)
      continue;
    for (uint32_t i = from + 1;
         i < 0x110000 && BITGET(u, i) && u8ident_ccc(i) == ccc; i++)
      to = i;
    enc_utf8(tmp, &len, from);
    fprintf(f, "    {0x%X, 0x%X, %u}, // %s %s\n", from, to, ccc,
            u8ident_script_name(u8ident_get_script(from)), tmp);
    if (from == to)
      stats.singles++;
    else
      stats.ranges++;
    stats.codepoints += to - from + 1;
    from = to;
  }
}

/* Show all insecure scripts in the C11 permitted range.
   C11/C++11 accepted all, ignoring all unicode security recommendations for
   identifiers.
 */
static void gen_c11_all(void) {
  // uint8_t o = 0, s;
  const char *header = "c11-all.h";
  uint8_t u[0x110000 >> 3];
  memset(u, 0, sizeof(u));
  memset(&stats, 0, sizeof(stats));
  for (size_t i = 0; i < ARRAY_SIZE(c11_start_list); i++) {
    struct range_bool r = c11_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      BITSET(u, cp);
    }
  }
#ifdef HAVE_SYS_STAT_H
  chmod(header, 0644);
#endif
  FILE *f = fopen(header, "w");
  fprintf(f,
          "/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */\n"
          "/* libu8ident - Check unicode security guidelines for identifiers.\n"
          "   Copyright 2021,2022,2025 Reini Urban\n"
          "   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later\n"
          "\n"
          "   Generated by mktr29 from unic11.h. Do not modify. Modify "
          "mktr39.c instead..\n"
          "   UNICODE version %d.%d\n"
          "*/\n",
          U8ID_UNICODE_MAJOR, U8ID_UNICODE_MINOR);
  fputs(
      "#include \"config.h\"\n"
      "static const struct range_bool c11_start_list[] = {\n"
      "#ifdef ALLOW_DOLLAR\n"
      "    {'$', '$'},\n"
      "#endif\n"
      "    {'A', 'Z'}, {'_', '_'}, {'a', 'z'},\n"
      "    {0x00A8, 0x00A8},   {0x00AA, 0x00AA},\n"
      "    {0x00AD, 0x00AD},   {0x00AF, 0x00AF},   {0x00B2, 0x00B5},\n"
      "    {0x00B7, 0x00BA},   {0x00BC, 0x00BE},   {0x00C0, 0x00D6},\n"
      "    {0x00D8, 0x00F6},   {0x00F8, 0x00FF},\n"
      "    // {0x0100, 0x02FF}, // Latin, 2B0-2FF: Modifiers (2EA Bopomofo)\n",
      f);
  emit_ranges(f, 0xff, u);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "c11_start_list",
         stats.ranges, stats.singles, stats.codepoints);

  memset(u, 0, sizeof(u));
  memset(&stats, 0, sizeof(stats));
  for (size_t i = 0; i < ARRAY_SIZE(c11_cont_list); i++) {
    struct range_bool r = c11_cont_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      BITSET(u, cp);
    }
  }
  fputs("static const struct range_bool c11_cont_list[] = {\n"
        "#ifdef ALLOW_DOLLAR\n"
        "    {'$', '$'},\n"
        "#endif\n"
        "    {'0', '9'},\n",
        f);
  emit_ranges(f, 0xff, u);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "c11_cont_list",
         stats.ranges, stats.singles, stats.codepoints);
  fclose(f);
#ifdef HAVE_SYS_STAT_H
  chmod(header, 0444);
#endif
  memset(&stats, 0, sizeof(stats));
  printf("%s created\n", header);
}

// XID, only recommended scripts and IdTypes, and stable with NFC. With the
// canonical compositions of these characters, to normalize them to NFC.
static void gen_unitr39(void) {
  const char *header = "unitr39.h";
#ifdef HAVE_SYS_STAT_H
  chmod(header, 0644);
#endif
  FILE *f = fopen(header, "w");
  int nfc = 0;
  static uint8_t u[0x110000 >> 3];
  char tmp[32];
  memset(u, 0, sizeof(u));
  memset(&stats, 0, sizeof(stats));
  fprintf(stderr, "Split some ranges with different scripts:\n");
  for (size_t i = 0; i < ARRAY_SIZE(xid_start_list); i++) {
    struct range_bool r = xid_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      uint8_t s = u8ident_get_script(cp);
      enum u8id_gc gc = u8ident_get_gc(cp);
      if (s < FIRST_EXCLUDED_SCRIPT && !u8ident_is_MARK(cp) && gc != GC_Mc &&
          !isSkipIdtype(cp) && !isHalfwidthOrFullwidth(cp) &&
          !isArabicPresentationForm(cp) && !u8ident_is_MEDIAL(cp)) {
        size_t len;
        if (enc_utf8(tmp, &len, cp)) {
          char *norm = u8ident_normalize(tmp, sizeof(tmp));
          if (!strEQ(tmp, norm)) {
            nfc++;
            continue; // skip
          }
        }
        BITSET(u, cp);
      }
    }
  }
  fprintf(
      f,
      "/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */\n"
      "/* libu8ident - Check unicode security guidelines for identifiers.\n"
      "   Copyright 2022,2025 Reini Urban\n"
      "   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later\n"
      "\n"
      "   Generated by mktr29, do not modify. Modify mktr39.c instead.\n"
      "   UNICODE version %d.%d\n"
      "   Filtered XID_Start/Continue with allowed scripts, safe IDTypes and "
      "NFC.\n"
      "   All characters are stable with NFC. A string of them is in NFC, if\n"
      "   its marks are sorted by their Canonical_Combining_Class, and if it\n"
      "   has no character which may be composed with the one before: no b\n"
      "   of the tr39_nfc_list.\n"
      "*/\n"
      "\n"
      "#include <stdint.h>\n"
      "#include <stdbool.h>\n"
      "\n"
      "#ifndef ARRAY_SIZE\n"
      "# define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))\n"
      "#endif\n"
      "#ifndef U8ID_SC_ENUM\n"
      "#define U8ID_SC_ENUM\n"
      "enum u8id_sc {\n",
      U8ID_UNICODE_MAJOR, U8ID_UNICODE_MINOR);
  for (int i = 0; i <= LAST_SCRIPT; i++) {
    if (i == FIRST_RECOMMENDED_SCRIPT)
      fputs("#define FIRST_RECOMMENDED_SCRIPT 0\n", f);
    else if (i == FIRST_EXCLUDED_SCRIPT)
      fprintf(f, "#define FIRST_EXCLUDED_SCRIPT %d\n", i);
    else if (i == FIRST_LIMITED_USE_SCRIPT)
      fprintf(f, "#define FIRST_LIMITED_USE_SCRIPT %d\n", i);
    fprintf(f, "  SC_%-10s = %d,\n", all_scripts[i], i);
  }
  fprintf(f, "#define LAST_SCRIPT %d\n", LAST_SCRIPT);
  fputs(
      "};\n"
      "#endif /* U8ID_SC_ENUM */\n"
      "\n"
      "#ifndef U8ID_GC_ENUM\n"
      "#define U8ID_GC_ENUM\n"
      "enum u8id_gc {\n"
      "  GC_Cc,\n"
      "  GC_Cf,\n"
      "  GC_Co,\n"
      "  GC_Cs,\n"
      "  GC_Ll,\n"
      "  GC_Lm,\n"
      "  GC_Lo,\n"
      "  GC_Lt,\n"
      "  GC_Lu,\n"
      "  GC_Mc,\n"
      "  GC_Me,\n"
      "  GC_Mn,\n"
      "  GC_Nd,\n"
      "  GC_Nl,\n"
      "  GC_No,\n"
      "  GC_Pc,\n"
      "  GC_Pd,\n"
      "  GC_Pe,\n"
      "  GC_Pf,\n"
      "  GC_Pi,\n"
      "  GC_Po,\n"
      "  GC_Ps,\n"
      "  GC_Sc,\n"
      "  GC_Sk,\n"
      "  GC_Sm,\n"
      "  GC_So,\n"
      "  GC_Zl,\n"
      "  GC_Zp,\n"
      "  GC_Zs,\n"
      "  GC_L,\n"
      "  GC_V,\n"
      "  GC_INVALID,\n"
      "};\n"
      "#endif /* U8ID_GC_ENUM */\n"
      "\n"
      "#ifndef _STRUCT_RANGE_BOOL_DEFINED\n"
      "#define _STRUCT_RANGE_BOOL_DEFINED\n"
      "struct range_bool {\n"
      "    uint32_t from;\n"
      "    uint32_t to;\n"
      "};\n"
      "#endif\n"
      "\n"
      "#ifndef _STRUCT_SC_DEFINED\n"
      "#define _STRUCT_SC_DEFINED\n"
      "struct sc {\n"
      "    uint32_t from;\n"
      "    uint32_t to;\n"
      "    enum u8id_sc scr;\n"
      "};\n"
      "#endif\n"
      "\n"
      "struct sc_tr39 {\n"
      "    uint32_t from;\n"
      "    uint32_t to;\n"
      "    enum u8id_sc sc;\n"
      "    enum u8id_gc gc;\n"
      "    // maxsize: Beng Deva Dogr Gong Gonm Gran Gujr Guru Knda Limb\n"
      "    //          Mahj Mlym Nand Orya Sind Sinh Sylo Takr Taml Telu Tirh\n"
      "    const char *scx;\n"
      "};\n"
      "\n"
      "struct range_ccc {\n"
      "    uint32_t from;\n"
      "    uint32_t to;\n"
      "    uint8_t ccc; // Canonical_Combining_Class\n"
      "};\n"
      "\n"
      "struct nfc_tr39 {\n"
      "    uint32_t b; // may be composed (NFC_Quick_Check=Maybe)\n"
      "    uint32_t a; // with this character before it\n"
      "    uint32_t c; // to their canonical composition\n"
      "};\n"
      "\n",
      f);
  fputs("// Filtering allowed scripts, XID_Start, Skipped Ids, !MEDIAL and "
        "NFC.\n",
        f);
  fputs("// Ranges split on GC and SCX changes\n", f);
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct sc_tr39 tr39_start_list[] = {\n"
        "#ifdef ALLOW_DOLLAR\n"
        "    {'$', '$', SC_Common, GC_Sc, NULL},\n" // 24
        "#endif\n"
        "    {'A', 'Z', SC_Latin, GC_Lu, NULL},\n"  // 41-5a
        "    {'_', '_', SC_Common, GC_Pc, NULL},\n" // 5f
        "    {'a', 'z', SC_Latin, GC_Ll, NULL},\n", // 61-7a
        f);
  emit_sc_ranges(f, 0x7b, u);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct sc_tr39 tr39_start_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "tr39_start_list",
         stats.ranges, stats.singles, stats.codepoints);

  memset(&stats, 0, sizeof(stats));
  static uint8_t c[0x110000 >> 3];
  memset(c, 0, sizeof(c));
  for (size_t i = 0; i < ARRAY_SIZE(xid_cont_list); i++) {
    struct range_bool r = xid_cont_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(u, cp))
        continue;
      uint8_t s = u8ident_get_script(cp);
      // With the combining marks. Also with the marks which may be composed
      // with their base (NFC_Quick_Check=Maybe), as U+301: see tr39_nfc_list.
      if (s < FIRST_EXCLUDED_SCRIPT && !isSkipIdtype(cp) &&
          !isArabicPresentationForm(cp) && !isHalfwidthOrFullwidth(cp)) {
        size_t len;
        if (enc_utf8(tmp, &len, cp)) {
          char *norm = u8ident_normalize(tmp, sizeof(tmp));
          if (!strEQ(tmp, norm)) {
            nfc++;
            continue; // skip
          }
        }
        BITSET(c, cp);
      }
    }
  }
  // plus we move the medial positions here, which were originally in start.
  // A TR31 XID oversight
  for (size_t i = 0; i < ARRAY_SIZE(xid_start_list); i++) {
    struct range_bool r = xid_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(c, cp))
        continue;
      uint8_t s = u8ident_get_script(cp);
      enum u8id_gc gc = u8ident_get_gc(cp);
      if (s < FIRST_EXCLUDED_SCRIPT && u8ident_is_MEDIAL(cp) &&
          !u8ident_is_MARK(cp) && gc != GC_Mc && !isHalfwidthOrFullwidth(cp) &&
          !isArabicPresentationForm(cp)) {
        BITSET(c, cp);
      }
    }
  }
  // Clear the unused catalan B7 MIDDLE DOT, another TR39 bug.
  // This should have an Uncommon_Use Type, not Inclusion.
  // https://en.wikipedia.org/wiki/Catalan_orthography#Punt_volat_(middot)
  BITCLR(c, 0xB7);

  fputs(
      "\n// Filtering allowed scripts, XID_Continue,!XID_Start, safe IDTypes, "
      "NFC\n"
      "// MEDIAL from XID_Start and !MARK. Split on GC and SCX\n",
      f);
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct sc_tr39 tr39_cont_list[] = {\n", f);
  emit_sc_ranges(f, 0x23, c);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct sc_tr39 tr39_cont_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "tr39_cont_list",
         stats.ranges, stats.singles, stats.codepoints);
  memset(&stats, 0, sizeof(stats));

  // All characters of the TR39 lists, and of their canonical decompositions
  static uint8_t m[0x110000 >> 3];
  for (size_t i = 0; i < sizeof(m); i++)
    m[i] = u[i] | c[i];
  for (bool more = true; more;) {
    more = false;
    for (int i = 0; i < nfc_count; i++) {
      const struct nfc_pair *p = &nfc_list[i];
      if (BITGET(m, p->c) && !(BITGET(m, p->a) && BITGET(m, p->b))) {
        BITSET(m, p->a);
        BITSET(m, p->b);
        more = true;
      }
    }
  }
  // Only the compositions with these. Some compose to a character which is
  // not in the TR39 lists: these must be composed too, to be rejected.
  {
    int n = 0;
    for (int i = 0; i < nfc_count; i++) {
      if (BITGET(m, nfc_list[i].b))
        nfc_list[n++] = nfc_list[i];
    }
    nfc_count = n;
  }
  for (uint32_t cp = 0x80; cp < 0x110000; cp++) {
    bool is_b = false, is_c = false;
    if (!(BITGET(m, cp)))
      continue;
    for (int i = 0; i < nfc_count; i++) {
      is_b |= nfc_list[i].b == cp;
      is_c |= nfc_list[i].c == cp;
    }
    // e.g. the Hangul Jamo, which are composed without a list
    if (u8ident_maybe_normalized(cp) && !is_b) {
      fprintf(stderr, "U+%04X may be composed, but is not in tr39_nfc_list\n",
              cp);
      exit(1);
    }
    if (is_b && is_c) {
      fprintf(stderr, "U+%04X of tr39_nfc_list is decomposed itself\n", cp);
      exit(1);
    }
  }

  fputs("\n// The Canonical_Combining_Class of the marks in tr39_cont_list, "
        "and in the\n"
        "// canonical decompositions of the TR39 characters, if not 0.\n"
        "// A sequence of marks must be sorted by it to be in NFC.\n",
        f);
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct range_ccc tr39_ccc_list[] = {\n", f);
  emit_ccc_ranges(f, m);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct range_ccc tr39_ccc_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "tr39_ccc_list",
         stats.ranges, stats.singles, stats.codepoints);
  memset(&stats, 0, sizeof(stats));

  fputs("\n// The canonical compositions of the TR39 characters, to normalize "
        "them to NFC:\n"
        "// b is composed with a to c. Sorted by b, a.\n"
        "// tr39_nfd_list are the indices into it sorted by c, for the "
        "canonical\n"
        "// decompositions of c to a and b.\n"
        "// Not needed with another normalization, as in libu8ident.\n",
        f);
  fputs("#ifndef NO_TR39_NFC\n", f);
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct nfc_tr39 tr39_nfc_list[] = {\n", f);
  for (int i = 0; i < nfc_count; i++) {
    size_t len;
    enc_utf8(tmp, &len, nfc_list[i].c);
    fprintf(f, "    {0x%X, 0x%X, 0x%X}, // %s\n", nfc_list[i].b, nfc_list[i].a,
            nfc_list[i].c, tmp);
  }
  fprintf(f, "}; // %d compositions\n", nfc_count);
  {
    static uint16_t nfd_list[MAX_NFC];
    for (int i = 0; i < nfc_count; i++)
      nfd_list[i] = (uint16_t)i;
    qsort(nfd_list, nfc_count, sizeof(*nfd_list), cmp_nfd);
    fputs("const uint16_t tr39_nfd_list[] = {", f);
    for (int i = 0; i < nfc_count; i++)
      fprintf(f, "%s%u,", i % 12 ? " " : "\n    ", nfd_list[i]);
    fputs("\n};\n", f);
  }
  fputs("#else\n", f);
  fprintf(f, "extern const struct nfc_tr39 tr39_nfc_list[%d];\n", nfc_count);
  fprintf(f, "extern const uint16_t tr39_nfd_list[%d];\n", nfc_count);
  fputs("#endif\n", f);
  fputs("#endif\n", f);
  printf("%s:\n  %d compositions\n", "tr39_nfc_list", nfc_count);

  // now more scripts
  fputs("\n\n//---------------------------------------------------\n", f);
  fputs("\n// Only excluded scripts, XID_Start, more IDTypes, NFC, !MEDIAL "
        "and !MARK\n",
        f);
  memset(u, 0, sizeof(u));
  for (size_t i = 0; i < ARRAY_SIZE(xid_start_list); i++) {
    struct range_bool r = xid_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      uint8_t s = u8ident_get_script(cp);
      enum u8id_gc gc = u8ident_get_gc(cp);
      if (s >= FIRST_EXCLUDED_SCRIPT && s < FIRST_LIMITED_USE_SCRIPT &&
          !u8ident_is_MARK(cp) && gc != GC_Mc && !isExcludedIdtype(cp) &&
          !isHalfwidthOrFullwidth(cp) && !isArabicPresentationForm(cp) &&
          !u8ident_is_MEDIAL(cp)) {
        size_t len;
        if (enc_utf8(tmp, &len, cp)) {
          char *norm = u8ident_normalize(tmp, sizeof(tmp));
          if (!strEQ(tmp, norm)) {
            continue; // skip
          }
        }
        BITSET(u, cp);
      }
    }
  }
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct sc_tr39 tr39_excl_start_list[] = {\n", f);
  emit_sc_ranges(f, 0x7a, u);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct sc_tr39 tr39_excl_start_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n",
         "tr39_excl_start_list", stats.ranges, stats.singles, stats.codepoints);
  memset(&stats, 0, sizeof(stats));

  fputs(
      "\n// Only excluded scripts, XID_Continue,!XID_Start, more IDTypes, NFC "
      "and !MARK\n",
      f);
  memset(c, 0, sizeof(c));
  for (size_t i = 0; i < ARRAY_SIZE(xid_cont_list); i++) {
    struct range_bool r = xid_cont_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(u, cp))
        continue;
      uint8_t s = u8ident_get_script(cp);
      enum u8id_gc gc = u8ident_get_gc(cp);
      if (s >= FIRST_EXCLUDED_SCRIPT && s < FIRST_LIMITED_USE_SCRIPT &&
          !u8ident_is_MARK(cp) && gc != GC_Mc && !isExcludedIdtype(cp) &&
          !isHalfwidthOrFullwidth(cp) && !isArabicPresentationForm(cp)) {
        size_t len;
        if (enc_utf8(tmp, &len, cp)) {
          char *norm = u8ident_normalize(tmp, sizeof(tmp));
          if (!strEQ(tmp, norm)) {
            continue; // skip
          }
        }
        BITSET(c, cp);
      }
    }
  }
  // plus we move the medial positions here, which were originally in start.
  // A TR31 XID oversight
  for (size_t i = 0; i < ARRAY_SIZE(xid_start_list); i++) {
    struct range_bool r = xid_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(c, cp))
        continue;
      uint8_t s = u8ident_get_script(cp);
      enum u8id_gc gc = u8ident_get_gc(cp);
      if (s >= FIRST_EXCLUDED_SCRIPT && s < FIRST_LIMITED_USE_SCRIPT &&
          u8ident_is_MEDIAL(cp) && !u8ident_is_MARK(cp) && gc != GC_Mc &&
          !isExcludedIdtype(cp) && !isHalfwidthOrFullwidth(cp) &&
          !isArabicPresentationForm(cp)) {
        BITSET(c, cp);
      }
    }
  }

  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct sc_tr39 tr39_excl_cont_list[] = {\n", f);
  emit_sc_ranges(f, 0x23, c);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct sc_tr39 tr39_excl_cont_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "tr39_excl_cont_list",
         stats.ranges, stats.singles, stats.codepoints);
  memset(&stats, 0, sizeof(stats));

  // get tr39_medial. Empty for v14
  memset(c, 0, sizeof(c));
  for (size_t i = 0; i < ARRAY_SIZE(xid_start_list); i++) {
    struct range_bool r = xid_start_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(c, cp))
        continue;
      if (u8ident_is_MEDIAL(cp)) {
        uint8_t s = u8ident_get_script(cp);
        enum u8id_gc gc = u8ident_get_gc(cp);
        if (s < FIRST_LIMITED_USE_SCRIPT && !u8ident_is_MARK(cp) &&
            gc != GC_Mc && !isExcludedIdtype(cp) &&
            !isHalfwidthOrFullwidth(cp)) {
          BITSET(c, cp);
        }
      }
    }
  }
  for (size_t i = 0; i < ARRAY_SIZE(xid_cont_list); i++) {
    struct range_bool r = xid_cont_list[i];
    for (uint32_t cp = r.from; cp <= r.to; cp++) {
      if (BITGET(c, cp))
        continue;
      if (u8ident_is_MEDIAL(cp)) {
        uint8_t s = u8ident_get_script(cp);
        enum u8id_gc gc = u8ident_get_gc(cp);
        if (s < FIRST_LIMITED_USE_SCRIPT && !u8ident_is_MARK(cp) &&
            gc != GC_Mc && !isExcludedIdtype(cp) &&
            !isArabicPresentationForm(cp) && !isHalfwidthOrFullwidth(cp)) {
          BITSET(c, cp);
        }
      }
    }
  }
  BITCLR(c, 0xB7);

  //fputs("\n// Currently empty MEDIAL list for tr39.\n", f);
  fputs("// tr39_start/cont + MEDIAL\n", f);
  //fputs("#if 0\n", f);
  fputs("#ifndef EXTERN_SCRIPTS\n", f);
  fputs("const struct range_bool tr39_medial_list[] = {\n", f);
  emit_ranges(f, 0x27, c);
  fprintf(f, "}; // %u ranges, %u singles, %u codepoints\n", stats.ranges,
          stats.singles, stats.codepoints);
  fputs("#else\n", f);
  fprintf(f, "extern const struct range_bool tr39_medial_list[%u];\n",
          stats.ranges + stats.singles);
  fputs("#endif\n", f);
  //fputs("#endif\n", f);
  printf("%s:\n  %u ranges, %u singles, %u codepoints\n", "tr39_medial_list",
         stats.ranges, stats.singles, stats.codepoints);

  fclose(f);
#ifdef HAVE_SYS_STAT_H
  chmod(header, 0444);
#endif
  memset(&stats, 0, sizeof(stats));
  fprintf(stderr, "%d codepoints not NFC safe\n", nfc);
  printf("%s created\n", header);
}

int main(/*int argc, char **argv*/) {
  u8ident_init(U8ID_PROFILE_TR39_4, U8ID_NFC, 0);

  gen_c11_all();
  if (read_pva() != 0 || read_scx() != 0 || read_nfc() != 0) {
    fprintf(stderr, "Run: wget -N https://www.unicode.org/Public/UNIDATA/PropertyValueAliases.txt"
                    " https://www.unicode.org/Public/UNIDATA/ScriptExtensions.txt"
                    " https://www.unicode.org/Public/UNIDATA/UnicodeData.txt\n");
    u8ident_free();
    return 1;
  }
  // The lists are filtered and created with the NFC normalization: not
  // with another U8ID_NORM, nor with U8ID_TR31=TR39.
  {
    char *norm = u8ident_normalize("e\xcc\x81", 3);
    const bool is_nfc = norm && strEQc(norm, "\xc3\xa9");
    free(norm);
    if (!is_nfc) {
      fprintf(stderr, "mktr39 needs libu8ident with the NFC normalization\n");
      u8ident_free();
      return 1;
    }
  }
  gen_unitr39();

  u8ident_free();
  return 0;
}
