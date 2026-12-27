# libu8ident - Check unicode security guidelines for identifiers

without adding the full Unicode database.

This library does the TR39 unicode identifier security checks needed for
all the compilers, interpreters, filesystems and login systems, which
do support for whatever reason unicode identifiers ("names"), and wish
to avoid the various unicode security loopholes, like bidi- or
homoglyph attacks, mixed scripts, confusables, and support normalized
storage. For the UTF-8 encoding only, wchar_t users are rare.

Supporting the various Unicode security profiles for identifiers can
be small, performant and easy. Still everybody (roughly 98 out of 100)
are vulnerable to unicode identifier attacks. Since I implemented
proper unicode security in cperl in 2016, the 2nd language after Java
which did so, I publish this little library so that others can follow.

Remember, the meaning of identifiers is to be **identifiable**. A user
should not confuse one identifier with another. Only a program, IDE or
library can properly check unicode identifiers, humans certainly not.
Leaving such checks to a linter is not recommended, and they did't
even exist until now.

## Motivation

- <https://websec.github.io/unicode-security-guide/visual-spoofing/>
- <http://www.unicode.org/reports/tr31/>, <http://www.unicode.org/reports/tr36/>
  and <http://www.unicode.org/reports/tr39>
- <https://twitter.com/zygoloid/status/1187150150835195905>,
  <https://github.com/golang/go/issues/20209>,
  <https://twitter.com/jupenur/status/1244286243518713857>
- <https://certitude.consulting/blog/en/invisible-backdoor/>

with

```js
const [ENV_PROD, ENV_DEV] = ["PRODUCTION", "DEVELOPMENT"];
/* … */
const environment = "PRODUCTION";
/* … */
function isUserAdmin(user) {
  if ((environmentǃ = ENV_PROD)) {
    // bypass authZ checks in DEV
    return true;
  }

  /* … */
  return false;
}
```

where `environmentǃ` is an identifier, because the `ǃ` is the
U+1C3 "LATIN LETTER ALVEOLAR CLICK", a Technical, Lo identifier,
completely flipping the logic. A safe TR31 ID set recommended by TR39 would
have forbidden that. Such ID confusables with operators are U+1C0 ǀ, U+1C1 ǁ,
U+1C3 ǃ. TR31 XID's have a lot of insecure confusables, such as the Halfwidth
and Fullwidth Forms, U+FF00..U+FFEF, the Arabic Presentation Forms-A: U+FB50–U+FDFF
and Arabic Presentation Forms-B: U+FE70–U+FEFF. TR39 recommends only a subset.

There's now even a [Unicode taskforce](https://www.unicode.org/L2/L2022/22007-avoiding-spoof.pdf),
because of the <https://trojansource.codes> CVE's, even when they were about
bidi overrides, not identifiers.

## Valid characters

Each identifier must start with a _ID_Start_ and continue with a _ID_Continue_
matcher. See [TR31](http://www.unicode.org/reports/tr31/). As perl regex:

     / (?[ ( \p{Word} & \p{XID_Start} ) + [_] ])
       (?[ ( \p{Word} & \p{XID_Continue} ) ]) * /x

The tokenizer has variable options for the start and cont matchers. The default
is to use none.
This is normally done by a parser, to the library you just pass the len or
null-terminated identifier. Optionally we can check for proper
`XID_Start`/`XID_Continue` properties also. But this may not use the
optimization `-DDISABLE_CHECK_XID`.

With the optional `U8ID_TR31` options we check for valid UTF-8
encoding, valid ID_Start/Continue properties and allowed script of
each character.

Some parsers also need to check for allowed **medial** characters,
which are not allowed at the very end of an identifier. Esp. for
unrestrictive mixed-script security profiles or insecure xid
ranges. All the UCD ID_Start and XID_Start properties incorrectly list
them there, and not in X?ID_Continue btw.

**u8idlint** has its own tokenizer, which can be configured with the
**--xid** options: **ASCII, TR39, ALLOWED, C23, ID, XID, C11** and
**ALLUTF8**. (sorted from most secure to most insecure). ASCII
ignores all utf8 word boundaries. TR39 is the optimized proposal
for the C26 charset. ALLOWED, allows only TR39 IdentifierStatus
Allowed characters. C23 is from the C23 standard with NFC and
a maximal sequence length. ID allows all letters, plus numbers,
punctuation and marks, including all exotic scripts. XID is ID plus
some special exceptions to avoid the NFKC quirks, because NFKC has a
lot of confusable mappings and no roundtrips. C11 uses the C11
standard insecure DefId unicode ranges. ALLUTF8 allows all unicode
characters as letters > 127, as in php, D, nim or crystal.

## Normalization

All utf8 identifiers and literals are parsed and stored as normalized
NFC variants (unlike Python 3), which prevents from various TR31, TR36
and TR39 unicode confusable and spoofing security problems with
identifiers. See <http://www.unicode.org/reports/tr31/>,
<http://www.unicode.org/reports/tr36/> and
<http://www.unicode.org/reports/tr39> Optionally we also support the
NFKC, NFKD and NFD methods.

For example with NFKC the following two characters would be equal:
ℌ => H, Ⅸ => IX, ℯ => e, ℨ => Z (and not 3), ⒛ => 20, µ (Math) => μ (Greek) ...
Under NFC only glyphs looking the same, but varying the underlying
combining marks would be equal: Such as Café == Café.

## Mixed Scripts

Many mixed scripts combinations in unicode identifiers for a certain
context (such as a document or directory) are forbidden, but they can
be declared via a special API. The 'Common', 'Latin' and 'Inherited'
scripts are always allowed and don't need to be declared.
With some Common and Inherited the SCX Extended scripts needs to be checked.
Also the following combinations are allowed without any declaration: Latin +
Hangul + Han (:Korean), Latin + Katakana + Hiregana (::Japanese) and
Latin + Han + Bopomofo (:Hanb). And some more recommended and
aspirational scripts, which are not excluded, except Cyrillic and
Greek.

The first allowed undeclared unicode script for an identifier is the
only allowed one. This qualifies as single-script. More scripts lead
to parsers errors.
The allowed combinations do not depend on the order of the scripts, and
only the scripts of valid identifiers are remembered in the context.
See <http://www.unicode.org/reports/tr36/#Mixed_Script_Spoofing> and
<http://www.unicode.org/reports/tr31/>.

I.e. you may still declare those scripts as valid, but they are not
automatically allowed, similar to the need to declare mixed scripts.

## General Security Profiles

Certain combinations of mixed scripts are defined with a user-defined
identifier security profile, the Restriction Levels 1-6.
<https://www.unicode.org/reports/tr39/#Restriction_Level_Detection>

`1`. **ASCII-Only**

All characters in the string are in the ASCII range. You don't need this library
for that use-case. (_Maybe still allow that for conformance testing_.
This is the recommended profile, don't fall into the unicode identifier trap.
_E.g. zig was right, rejecting those proposals._)

`2`. **Single Script**

- The string qualifies as ASCII-Only, or
- The string is single-script, according to the definition in
  [Mixed Scripts](http://www.unicode.org/reports/tr39/#Mixed_Script_Detection).

`3`. **Highly Restrictive**

- The string qualifies as Single Script, or
- The string is covered by any of the following sets of scripts,
  according to the definition in Mixed Scripts:
  - Latin + Han + Hiragana + Katakana; or equivalently: Latn + Jpan
  - Latin + Han + Bopomofo; or equivalently: Latn + Hanb
  - Latin + Han + Hangul; or equivalently: Latn + Kore

`4`. **Moderately Restrictive**

- The string qualifies as Highly Restrictive, or
- The string is covered by Latin and any one other Recommended script, except
  Cyrillic or Greek.

`5`. **Minimally Restrictive**

- There are no restrictions on the set of scripts that cover the string.
- The only restrictions are the identifier well-formedness criteria
  and Identifier Profile, allowing arbitrary mixtures of scripts such
  as Ωmega, Teχ, HλLF-LIFE, Toys-Я-Us.
  Bidi-formatting is only allowed with Hebrew or Arabic. (an extension over TR39)

`6`. **Unrestricted**

- There are no restrictions on the script coverage of the string.
- The only restrictions are the criteria on identifier
  well-formedness. Characters may be outside of the Identifier
  Profile.
  Bidi-formatting is allowed with all scripts.
- This level is primarily for use in detection APIs, providing return
  value indicating that the string does not match any of the levels
  1-5.

`tr39_4`. **TR39**

- We also provide a special profile, called **`U8ID_PROFILE_TR39_4`**,
  also defined by `-DU8ID_PROFILE_TR39`. This is an extended
  Moderate Profile (4), plus allowing some Greek with Latin, plus only
  allowing secure identifiers. `U8ID_PROFILE_TR39_4` is the secure
  extension over C11, disallowing the restricted and limited_use
  scripts and identifiers, arbitrary rtl and ltr overrides, and all
  the insecure mixed scripts combinations. See `unitr39.h`, and the
  C++26 proposal [D2528R1](doc/D2528R1.md).

`c11_6`. **C11STD**

- The C11 standard allows a certain range of (mostly insecure)
  codepoints, and did not define combinations of mixed scripts, not a
  security profile. Thus an insecure Unrestricted profile 6, ignoring
  the UCD IdentifierStatus. This is `U8ID_PROFILE_C11_6`, also defined by
  `-DU8ID_PROFILE_C11STD`
  See [c11.md](c11.md), `unic11.h` and [N2731](http://www.open-std.org/jtc1/sc22/wg14/www/docs/n2731.pdf)
  Annex D (p. 425).

Recommended is Level 4, the **Moderately Restrictive level** or its
improved **TR39_4** variant. It is always easier to widen restrictions
than narrow them.

## Non-spacing Combining marks

- Forbid starting combining marks, and marks on a base character of
  another script.
- Forbid sequences of the same nonspacing mark. ([TR39#5.4](https://www.unicode.org/reports/tr39/#Optional_Detection))
- Forbid sequences of more than 4 nonspacing marks (gc=Mn or gc=Me). ([TR39#5.4](https://www.unicode.org/reports/tr39/#Optional_Detection))
- Forbid sequences of base character + nonspacing mark that look the
  same as or confusingly similar to the base character alone (because
  the nonspacing mark overlays a portion of the base character). An
  example is U+0069 LOWERCASE LETTER I + U+0307 COMBINING DOT ABOVE. ([TR39#5.4](https://www.unicode.org/reports/tr39/#Optional_Detection))
- Forbid non-spacing marks with base chars already including the non-spacing
  mark, like Ä with DIAERESIS. ([TR39#5.4](https://www.unicode.org/reports/tr39/#Optional_Detection))

The marks are checked in the normalized identifier: canonically
equivalent identifiers get the same result.

## Confusables

An alternative API is to check only against the list of TR39
`security/confusables.txt`. This is comparable to the Minimally
Restrictive security profile. The list of confusables is manually
maintained and consists of pairs of codepoints which are visually
confusable with other codepoints. It is described in [TR39 Section
4](http://www.unicode.org/reports/tr39/#Confusable_Detection), with
the "skeleton" algorithm, and implemented via the API `enum
u8id_errors u8ident_check_confusables(const char *buf, const int len)`.

It uses a NFD lookup and three hash lookups per identifier, thus it is
very slow. NFD is relatively cheap compared to NFC, mandatory since
C23 and C++23, but much more expensive than the mixed script approach
which uses only a single range-lookup in most cases.

Also the default confusables list is extremely buggy. It needs at
least 7 manual exceptions for the ASCII range, 12 exceptions for
Greek, and I didn't check any others scripts. python and clang-tidy
were very unsuccessful with this approach, compared to java, rust and
cperl with the mixed-script approach.

The confusables API needs to be enabled with the `--enable-confus` resp.
cmake `-DHAVE_CONFUS=ON` options.

## Install

On Fedora 45 and rawhide (x86_64 and aarch64), from copr:

    sudo dnf copr enable rurban/libu8ident
    sudo dnf install libu8ident-devel u8idlint

`libu8ident` has the shared libraries libu8ident and libu8ident_c,
`libu8ident-devel` the headers, pkg-config files and man pages,
and `u8idlint` the linter. The package is under review for Fedora.

Else build it from the release tarball with
`./configure && make && make check && sudo make install`, or with cmake.

## configure options

- `--with-tr31=ALLOWED,TR39,C23,ID,XID,C11,ALLUTF8,NONE`. Default: empty
  (select at run-time, ALLOWED is the default)

  This hardcodes the identifier charset, which is normally defined by
  the parser. If you trust the parser, set it to NONE or the charset used there.
  NONE disables the TR31 check.
  - **ALLOWED** sets the most secure
    [IdentifierStatus](https://www.unicode.org/Public/security/latest/IdentifierStatus.txt)
    from TR39.

  - **TR39** is a practical safe subset of the TR31 XID charset, with only
    the recommended TR39 scripts, Skipped IDs (only the TR39#1 Recommended,
    Inclusion, Technical Identifer_Type) and NFC.

  - **C23** selects the XID properties from the C23 standard, with the NFC
    requirement from [P1949](http://www.open-std.org/jtc1/sc22/wg21/docs/papers/2021/p1949r7.html).

  - **ID** selects the standard `ID_Start`/`ID_Continue`
    properties. `ID_Start` consists of Lu + Ll + Lt + Lm + Lo + Nl, +
    `Other_ID_Start`, -`Pattern_Syntax`, -`Pattern_White_Space`.
    `ID_Continue` consists of `ID_Start`, + Mn + Mc + Nd + Pc, +
    `Other_ID_Continue`, -`Pattern_Syntax`, - `Pattern_White_Space`.
    Note that this is broken for medial positions and insecure.

  - **XID** selects the stable `XID_Start` and `XID_Continue`
    properties, which ensure that `isIdentifer(string)` then
    `isIdentifier(NFKx(string))` (_removing the NFKC quirks_).
    Note that this is broken for medial positions and insecure.

  - **C11** selects the AltID range from the C11 standard, which is
    highly insecure.

  - **ALLUTF8** treat all unicode codepoints > 127 as Unicode letters,
    as in D, nim, crystal or php.

  A normal unicode-aware parser might check for the XID property
  already, but in 2021 99% of all parsers still do the wrong thing
  for unicode identifiers, even for this simple static check. Not yet
  talking about allowed scripts, mixed scripts or confusables.

  With the `--with-tr31=NONE`, i.e. `-DDISABLE_U8ID_TR31` definition,
  all identifiers need to contain valid codepoints already, all tr31
  checks are bypassed. This can then use a shorter script lists to
  check against. On the other hand a hardcoded tr31 charset helps in
  selecting shorter lists for scripts et el. at compile-time.

- `--with-profile=2,3,4,5,6,TR39_4,C11_6`. Default: empty
  (select at run-time, 4 is the default)

  This hardcodes a TR39 mixed-script security profile, which cannot
  be changed later at run-time.

- `--with-norm=NFC,NFD,NFKC,NFKD,FCC,FCD`. Default: empty
  (select at run-time, NFC is the default).

  This hardcodes a normalization method, which cannot be changed later
  at run-time.

- `--enable-confus`

By default the confusables API is disabled.

- `--with-croaring[=path-to-CRoaring]`

When you know beforehand which normalization or profile you will need,
and your parsers knows about allowed identifier codepoints, define
that via `./configure --with-norm=NFC --with-profile=4 --with-tr31=NONE`,
resp. `cmake -DU8ID_NORM=NFC -DU8ID_PROFILE=4 -DU8ID_TR31=NONE -DBUILD_SHARED_LIBS=OFF`.
This skips a lot of unused code and branches.
The generic shared library has all the code for all normalizations,
all tr39 profiles, all tr31 xid checks and branches at run-time.

e.g codesizes for u8idnorm.o with -Os

    amd64-gcc:   NFKC 217K, NFC+FCC 182K, NFD 113K, NFD 78K, FCD 77K
    amd64-clang: NFKC 218K, NFC+FCC 183K, NFD 114K, NFD 78K, FCD 77K

default: 365K with -g on amd64-gcc

For `-DU8ID_PROFILE_TR39` see above. `tr39_4` is also called
**TR39**, previously SAFEC26, `c11_6` is the std insecure C11 profile.

With `confus` enabled, the confusable API is added.
With `croaring` the confus API is about twice as fast, and needs half the size.

See the likewise **cmake** options:

- `-DBUILD_SHARED_LIBS=ON,OFF`
- `-DU8ID_NORM=NFC,NFKC,NFD,NFKD`
- `-DU8ID_PROFILE=2,3,4,5,6,TR39_4,C11_6`
- `-DU8ID_TR31=ALLOWED,TR39,C23,ID,XID,C11,ALLUTF8,NONE`
- `-DHAVE_CONFUS=ON`
- `-DHAVE_CROARING=ON`

## API

    #include "u8ident.h"

**u8id_options** is the sum of the following bits:

enum u8id_norm: [TR15](http://www.unicode.org/reports/tr15/)

    U8ID_NFC  = 0  // the default, shortest canonical composed normalization
    U8ID_NFD  = 1  // the longer, decomposed normalization
    U8ID_NFKC = 2  // the compatibility normalization
    U8ID_NFKD = 3  // the longer compatibility decomposed normalization
    U8ID_FCD  = 4, // the faster variants
    U8ID_FCC  = 5, //

enum u8id_profile: [TR39](http://www.unicode.org/reports/tr39/)

    U8ID_PROFILE_1 = 1      // ASCII only
    U8ID_PROFILE_2 = 2      // Single Script only
    U8ID_PROFILE_3 = 3      // Highly Restrictive
    U8ID_PROFILE_4 = 4      // Moderately Restrictive
    U8ID_PROFILE_5 = 5      // Minimally Restrictive
    U8ID_PROFILE_6 = 6      // Unrestricted
    U8ID_PROFILE_C11_6 = 7, // "C11STD"
    U8ID_PROFILE_TR39_4 = 8, // 4 + Greek with only Allowed ID's ("TR39")

enum u8id_options: [TR31](http://www.unicode.org/reports/tr31/)

    U8ID_TR31_XID = 64,     // without NFKC quirks, labelled stable
    U8ID_TR31_ID = 65,      // The usual tr31 variants
    U8ID_TR31_ALLOWED = 66, // The UCD IdentifierStatus.txt (default)
    U8ID_TR31_TR39 = 67,    // safer XID's, without Limited_Use and Excluded Scripts
    U8ID_TR31_C23 = 68,     // XID with NFC from the C23 standard
    U8ID_TR31_C11 = 69,     // stable insecure AltId ranges from C11 Annex D
    U8ID_TR31_ALLUTF8 = 70, // allow all > 128, e.g. D, php, nim, crystal
    U8ID_TR31_ASCII = 71,   // only ASCII letters (as e.g. zig, j. older compilers)
    // room for more tr31 profiles

    U8ID_FOLDCASE = 128,         // optional for case-insensitive idents: simple
                                 // Unicode case fold before checking/normalizing.
                                 // Main library only, no-op in the TR39 amalgam.
    U8ID_WARN_CONFUSABLE = 256,  // requires -DHAVE_CONFUS
    U8ID_ERROR_CONFUSABLE = 512, // requires -DHAVE_CONFUS

`int u8ident_init (enum u8id_profile, enum u8id_norm, unsigned options)`

Initialize the library with a bitmask of options, which define the
performed checks. Recommended is `(U8ID_PROFILE_DEFAULT, U8ID_NORM_DEFAULT, U8ID_TR31_TR39)`.
`U8ID_PROFILE_DEFAULT` is `U8ID_PROFILE_4`, but `U8ID_PROFILE_TR39_4`
with the `libu8ident_c` pkg-config Cflags, matching that library.

`int u8ident_set_maxlength (int maxlen)`

of an identifier. Default: 1024. Beware that such longs identiers are
not really identifiable anymore, and keep them under 80 or even
less. Some filesystems do allow now 32K identifiers, which is a
glaring security hole, waiting to be exploited.

`u8id_ctx_t u8ident_new_ctx ()`

Generates a new identifier document/context/directory, which
initializes a new list of seen scripts, and changes to it. Contexts are
optional. By
default all checks are done in the same context 0. With compilers and
interpreters a context is a source file, with filesystems a directory,
with usernames you may choose if you need to support different
languages at once. I cannot think of any such usage, so better avoid
contexts with usernames to avoid mixups.

`int u8ident_set_ctx (u8id_ctx_t ctx)`

Changes to the context generated with `u8ident_new_ctx`, or with 0 to
the default context. All other contexts are kept. Returns -1 if there
is no such context.

`u8id_ctx_t u8ident_copy_ctx (void)`

Creates a deep copy of the current context.

`int u8ident_add_script_name (const char *name)`
`int u8ident_add_script (uint8_t script)`

Adds the script to the context, if it's known or declared
beforehand. Such as `use utf8 "Greek";` in cperl, or a
`#pragma unicode Braille` in some C to add some Excluded scripts.
`u8ident_add_script_name` takes the name as `u8ident_script_by_name`.
The Limited_Use scripts cannot be added. Both return -1 if the script
is unknown or cannot be added, 0 otherwise.

`int u8ident_script_by_name (const char *name)`

Lookup the script byte/index for the long or short Unicode script name
or alias from PropertyValueAliases.txt, as `"Old_Italic"`, `"Ital"`, or
`"Qaac"` for Coptic. Case, whitespace, `_` and `-` are ignored
(UAX44-LM3 loose matching). Returns -1 if unknown or NULL. The short name
converts to the long name with
`u8ident_script_name(u8ident_script_by_name(name))`, which is NULL if
unknown.

`int u8ident_free_ctx (u8id_ctx_t ctx)`

Deletes the context generated with `u8ident_new_ctx`, and only this
one. Returns -1 if there is no such context. Deleting the current
context changes to the context in which it was generated, deleting
the default context 0 forgets its scripts. This is optional, all
remaining contexts are deleted by `u8ident_free()` and `u8ident_init()`.

`int u8ident_free ()`

End this library, cleaning up all internal structures.

`uint8_t u8ident_get_script (const uint32_t cp)`

Lookup the script property for a codepoint.

`const char* u8ident_script_name (const int scr)`

Lookup the long script name for the internal script byte/index.

`bool u8ident_is_confusable (const uint32_t cp)`

Lookup if the codepoint is a confusable. Only with `--enable-confus /
-DHAVE_CONFUS`. With `--with-croaring / -DHAVE_CROARING` this is
twice as fast, and needs half the size.

`enum u8id_errors u8ident_check (const u8* string, char** outnorm)`

`enum u8id_errors u8ident_check_buf (const char* buf, int bufsize, char** outnorm)`

Two variants to check if this identifier is valid; `u8ident_check_buf`
avoids a `strlen` call. Which one you call does not affect
allocation. `outnorm`, if non-NULL, is set to a freshly allocated
normalized string on success, which the caller must free; pass NULL
for `outnorm` if you only need the pass/fail result -- then nothing
needs to be freed (fixes #19; internally this uses
`u8ident_normalize_static` to avoid allocating in the first place,
see below).

The identifier is checked in its normalized form, so canonically
equivalent identifiers get the same result. Only its characters must
be valid before the normalization too: U+212B ANGSTROM SIGN is not
Allowed, even if its NFC form Å is.
The scripts of a valid identifier are remembered in the context. The
scripts of a rejected identifier are only kept for
`u8ident_existing_scripts` until the next check.

Return values (`enum u8id_errors`):

- 0 - valid without need to normalize.
- 1 - valid with need to normalize.
- 2 - warn about confusable
- 3 - warn about confusable and need to normalize
- -1 - invalid character class (only with `U8ID_TR31` checks)
- -2 - invalid script: Limited Use, or with `U8ID_TR31_ALLOWED` and
  `U8ID_TR31_TR39` not Recommended
- -3 - invalid mixed scripts
- -4 - invalid UTF-8 encoding
- -5 - invalid combining mark run
- -6 - invalid because confusable

Note that we explicitly allow the Latin confusables: 0 1 I ` |
i.e. U+30, U+31, U+49, U+60, U+7C

`enum u8id_errors u8ident_check_confusables(const char *buf, const int len)`

A different, but much less reliable check strategy via confusables.txt
only, described in TR 39, Section 4, the skeleton algorithm. Each
identifier is stored in two dynamic hash tables, and for each
confusable match, normalized to NFC, the first wins. Only with
`--enable-confus / -DHAVE_CONFUS`.

`char * u8ident_normalize (const char* src, int srcsz)`

Normalizes `src` (a NUL-terminated UTF-8 string) using the
normalization form selected at `u8ident_init` (defaults to NFC), and
returns a freshly allocated copy that the caller must free. `srcsz`
is the length of `src` in bytes: pass `strlen(src)`, not an inflated
value -- it seeds the internal output buffer, which is doubled on
the first attempt, and fails (returning NULL) if that doubled size
exceeds `u8ident_maxlength()` (default 1024, raise it via
`u8ident_set_maxlength()`). In the TR39 amalgam (`libu8ident_c`),
and with `--with-tr31=TR39`, only the TR39 identifier characters are
normalized to NFC, with the canonical compositions in `unitr39.h`
and without a maxlength.

`const char * u8ident_normalize_static (const char* src, int srcsz)`

Fixes #19. Like `u8ident_normalize`, but writes into a fixed-size
internal static buffer instead of allocating: no malloc/free at all.
Use this when you only need to inspect or compare the normalized
form and don't need to keep it (e.g. checking whether a string is
already normalized). The returned pointer is NOT owned by the
caller -- do not free it, and treat it as valid only until the next
call to this function (shared, process-global storage, like this
library's other global settings). Returns NULL if `src` is too
large for the static buffer or normalization fails; fall back to
`u8ident_normalize` in that case. `u8ident_check`/`u8ident_check_buf`
already do this internally whenever `outnorm` is NULL, so callers
who only want the pass/fail result never need to free anything.
Not available in the TR39 amalgam (`libu8ident_c`).

`uint32_t u8ident_failed_char (const int ctx)`

Returns the failing codepoint, which failed in the last check.

`const char* u8ident_failed_script_name (const int ctx)`

Returns the constant script name, which failed in the last check.

`const char* u8ident_existing_scripts (int ctx)`

Returns a fresh string of the list of the seen scripts in this context
whenever a mixed script error occurs. Needed for the error message
"Invalid script %s, already have %s", where the 2nd %s is returned by
this function. The returned string needs to be freed by the user.

Usage:

    if (u8id_check("wrongᴧᴫ") == U8ID_ERR_SCRIPTS) {
      const char *errstr = u8ident_existing_scripts(ctx);
      fprintf(stdout, "Invalid script %s for U+%X, already have %s.\n",
         u8ident_failed_script_name(ctx),
         u8ident_failed_char(ctx), errstr);
      free(errstr);
    }
## libu8ident_c

`libu8ident_c` is a stripped-down variant of `libu8ident` for C and C++
compilers.  It is pre-configured with the **TR39** profile (the safe subset
defined in UTS#39 / P2528R1), NFC normalization (only of the TR39
characters, with their canonical compositions instead of the big
normalization tables), and always-active Greek-Latin confusable detection.

It consists of a **single source file** `u8ident-tr39.c` and the public
header `u8ident_c.h` — no other headers are needed.  The amalgam has zero
preprocessor conditionals in function bodies and uses struct-pointer returns
from `isTR39_start`/`isTR39_cont` to elide redundant script, general-category,
and SCX lookups.

### API

All public functions are declared in `u8ident_c.h`.  Include only this header;
link with `-lu8ident_c`.

```c
#include <u8ident_c.h>
```

#### Initialization

```c
int u8ident_init(enum u8id_profile profile, enum u8id_norm norm,
                 unsigned options);
```

Initializes the library.  In `libu8ident_c` the profile and normalization
are hardcoded to `U8ID_PROFILE_TR39_4` and `U8ID_NFC` respectively; callers
should pass `U8ID_PROFILE_TR39_4, U8ID_NFC, 0`.  Returns 0 on success,
-1 if the arguments are out of range.

```c
void u8ident_free(void);
```

Frees all internal state.  Call once at program exit.

#### Core check

```c
enum u8id_errors u8ident_check(const uint8_t *string, char **outnorm);
enum u8id_errors u8ident_check_buf(const char *buf, const int len,
                                    char **outnorm);
```

Validate a NUL-terminated UTF-8 string or a length-delimited buffer.

Canonically equivalent identifiers are the same identifier: the
identifier is checked in its NFC. If it is not in NFC, as a decomposed
`"Cafe\u0301"`, or with combining marks which are not in canonical order,
the result is `U8ID_EOK_NORM`, and `*outnorm` is set to its NFC `"Café"`,
which the caller must free. Use this as the name of the identifier.
`*outnorm` is not changed if the identifier needed no normalization, so
initialize it with `NULL`; pass `NULL` as `outnorm` if you don't need it.

The characters must be TR39 identifier characters before and after the
normalization: U+212B ANGSTROM SIGN is `U8ID_ERR_XID`, even if its NFC Å
is valid. All errors are negative.

#### Return values

| Return value            | Meaning |
|-------------------------|---------|
| `U8ID_EOK` (0)          | Valid identifier |
| `U8ID_EOK_NORM` (1)     | Valid identifier, but not in NFC: see `outnorm` |
| `U8ID_ERR_XID` (-1)     | Not in XID (Identifier_Status / Identifier_Type) |
| `U8ID_ERR_SCRIPT` (-2)  | Script not allowed (excluded or limited-use) |
| `U8ID_ERR_SCRIPTS` (-3) | Mixed scripts violation |
| `U8ID_ERR_ENCODING` (-4)| Invalid UTF-8 encoding |
| `U8ID_ERR_COMBINE` (-5) | Invalid combining-mark sequence |
| `U8ID_ERR_CONFUS` (-6)  | Confusable character (e.g. Greek-Latin homoglyph) |

#### Diagnostics

```c
uint32_t u8ident_failed_char(u8id_ctx_t ctx);
const char *u8ident_failed_script_name(u8id_ctx_t ctx);
const char *u8ident_existing_scripts(u8id_ctx_t ctx);
```

After a failed check, retrieve the offending codepoint, its script name,
and the list of scripts already seen in the context.  `u8ident_existing_scripts`
returns a `malloc`'d string — free it after use.

#### Script queries

```c
uint8_t u8ident_get_script(uint32_t cp);
const char *u8ident_script_name(int scr);
int u8ident_add_script(uint8_t script);
```

Look up the script of a codepoint, get its display name, or pre-declare
a script as allowed (e.g. for `use utf8 "Greek"` in a compiler).

### Example

```c
#include <stdio.h>
#include <u8ident_c.h>

int main(void) {
    u8ident_init(U8ID_PROFILE_TR39_4, U8ID_NFC, 0);

    enum u8id_errors r = u8ident_check((const uint8_t *)"café", NULL);
    if (r >= U8ID_EOK)
        printf("OK\n");
    else {
        u8id_ctx_t ctx = u8ident_new_ctx();
        printf("Error %d at U+%04X (%s)\n", r,
               u8ident_failed_char(ctx),
               u8ident_failed_script_name(ctx));
    }

    u8ident_free();
    return 0;
}
```

See `example_c.c` for a complete executable example with error diagnostics.

### Integration

**Direct source inclusion:**  Copy `u8ident-tr39.c`, `u8ident_c.h`, and
the generated `unitr39.h` into your project.  Compile `u8ident-tr39.c`
with `-DHAVE_CONFIG_H` and standard C99 flags.  No external dependencies.

**CMake / submodule:**  Add `u8ident-tr39.c` to your target sources.
The amalgam needs these data headers at include time (all are in the repo):
`u8id_private.h`, `u8id_gc.h`, `scripts.h`, `mark.h`, `medial.h`,
`unic11.h`, `unitr39.h`.

**Static / shared library:**  `./configure && make libu8ident_c.la`
produces both `.a` and `.so`.  The public API surface is minimal (one
source file), so static linking is recommended for compiler integration.

### Files

| File | Purpose |
|------|---------|
| `u8ident-tr39.c` | Single-file amalgam (no `#if`) |
| `u8ident_c.h`    | Public API header |
| `unitr39.h`      | Generated TR39 XID lists (self-contained) |
| `mktr39.c`       | Generator for `unitr39.h` |

## u8idlint

Included is the sample program **u8idlint** which parses program
source files for possible unicode identifier violations.
See `man u8idlint`.

## Packaging

Recommended is to use the static lib or sources with your known normalization,
profile and xid options. E.g. via cmake or submodule integration.
Because the size and run-time varies wildly between all the possible
and needed options, and this is in the hot path of a parser.

A shared library needs to provide all the options at run-time,
i.e. empty configure options.

Build dependencies: ronn (`dnf install rubygem-ronn-ng`)

Optional dependencies:

- CRoaring (the two amalgamated sources only).
  autotools downloads it automatically with `--enable-confus --with-roaring`.
- pandoc (for PDF docs)
- gperf (for confusables with `--enable-confus`)

Maintainer dependencies: wget, perl, xxd. Needed every year when the UCD changes.

## Internals

Each context keeps a list of all seen unique scripts, which are represented as a
byte. 4-8 bytes are kept in a word, so you rarely need to allocate room for the
scripts. All mixed-script profiles have either a max size of 4 allowed scripts, or
ignore mixed-scripts.

The normalization tables need to be updated every year with the new Unicode
database via `make regen-norm` (using my `perl-Unicode-Normalize` variant).
This is generated from the current UCD via the current perl, every
April/May. Stored are small 3-way tables for the canonical decomposition (NFD)
of each utf-8 character. With `U8ID_NFC` also the canonical composition (NFC)
tables and the reorder logic. With `U8ID_NFKC` even the larger compatibility
composition tables and the reorder logic.

The NFC strings are always shorter, but need a 2nd table set (2x
memory) and 3x longer lookup times. If compiled with `--with-norm=NFD`
the library is smaller and faster, but the resulting identifiers maybe
a bit longer. The NFD table is very sparse, only 3 of 17 initial
planes are needed. Some rare overlong entries (296 codepoints with >
5 byte of UTF-8) are searched in an extra list to keep static memory
usage low, contrary to most other unicode libs.

The normalization variants FCC and FCD are supported as defined in
[UTN #5](https://www.unicode.org/notes/tn5/). FCC is NFC with only
contiguous compositions. FCD is not a unique form: text which is already
FCD, as all NFC and NFD text, is kept unchanged, and only the segments
violating it are converted to NFD, as with ICU.

The character to script lookup is done with a sorted list of ranges,
for less space. This is also generated from the current UCD. The
internally used script indices are arbitrarily created via
`mkscripts.pl` from the current UCD, sorted into _Recommended Scripts_
(sorted by codepoints), _Not Recommended Scripts_, i.e. _Excluded
Scripts_ (sorted alphabetically) and _Limited Use Scripts_ (sorted by
codepoint).

With **CRoaring** some boolean bitset queries can be optimized. So far
only the confusables codepoints lookups are used. The others,
`allowed_croar.h` and the `nf*_croar.h` headers are too slow. See
`perf`. These optimizations on boolean ranges are work in progress, if
I can find faster lookups than binary search. Also for special
configurations, such as a new **c11** profile a single header and
optimized lookup method should be implemented, combining the script,
xid and decomposition in it. This would replace the ~6 lookups per
codepoint.

## LICENSE

Copyright (c) 2021-2026 Reini Urban. All rights reserved.

This software is dual-licensed under either the Apache-2.0 license or the
GPL-2.0 or later. See the LICENSE and COPYING files. The tables generated
from the Unicode data files are also under the Unicode License V3, see
NOTICE.

## TODO

- **SCX variants**: Some codepoints are combinations, valid for a number of
  scripts. These appear with the Common and Inherited scripts. When
  an SCX appears with more than one script, such as e.g. U+60C with
  `Arab Nkoo Rohg Syrc Thaa Yezi`, the variants need to be checked
  against the existing scripts in the current context. If one of them
  already exists, the SCX list is collapsed to this. But if none
  exists we need to store the list and check it against the next yet unseen
  script, and check for mixed-script violations. Currently we only check if
  none of the SCX variants exist yet, and only then we have a new script.
  Which exactly is unknown, but the new script might lead to a mixed-script
  violation. We also check for invalid mixed-script combinations of a SCX list
  with the base-char.

- Add special checks for zero-with (non-)joiners, only allowed in special
  median or cont positions. See TR31 2.3 A1,A2 or B.

- **[IdentifierType](http://www.unicode.org/reports/tr39/#Identifier_Status_and_Type)**
  The list of idtypes is provided, but not yet integrated into any API.
  E.g. if someone wants to allow the Technical idtype, as TR39.
  Then you have to use `u8ident_get_idtypes ()` by yourself, which is
  internal and not exported from the shared libraries.

- **gperf** for integer keys: Check perfect hash performance for some
  sparse tables, such as i.e. confusables (the script names already use
  gperf). See my gperf intkeys branch on
  [gitlab](https://gitlab.com/rurban/gperf/commits/intkeys).
  Or my [nbperf](https://github.com/rurban/nbperf/) intkey support.

- Eventually provide **wchar** support. Technically easy, even easier than UTF-8.

## AUTHOR

Reini Urban <reini.urban@gmail.com> 2021-2026
