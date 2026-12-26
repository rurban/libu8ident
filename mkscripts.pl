#!/usr/bin/env perl
# libu8ident - Check unicode security guidelines for identifiers.
# Copyright 2014, 2021, 2022 Reini Urban
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
#
# Classify and search for the script property https://www.unicode.org/reports/tr24/tr24-32.html
# Implement http://www.unicode.org/reports/tr39/#Mixed_Script_Detection
# Generates the following lists: all_scripts as strings and defines, xid_script,
# nonxid_script, scx, allowed_id, idtype, NF{K,}{C,D}_N, NF{K,}C_M, bidi.
#
# TODO https://www.unicode.org/reports/tr31/
# * More uax31_d1, uax31_r1, uax31_r1b.
#   xid is relevant for NFKC languages (ie python 3), the rest should use id_{start,cont} or
#   better allowed_id, which keeps only recommended scripts.
# * An optimized all-in-one start/cont list for TR39, without Excluded and Limited_Use scripts,
#   with only allowing NFC, with SC and SCX combined. This should be default without
#   user-added scripts (#pragma unicode Braille). Then you need to fallback to the slow lists.
# * More statistics, to check against perf results. E.g. why croaring or eytzinger is not good enough.
#
# Implementation:
# Almost all lists are sorted range lists. musl seperates into range
# and single cp lists. First search in the ranges, and if not found
# search the singles. icu does 2-or 3-way tables as with our norm headers, and special tries.
# libunicode uses perfect hashes (?). glibc uses a huge array with all properties at once.
# hybrid search with linear search for the most commen ranges, and bsearch for the rest
# is done here. hybrid16 with seperated searches for 16 and 32bit ranges is not much better.
# Eytzinger is an idea, but does not gain much here.

use strict;
my $scripts_h = "scripts.h";
my $scn = "Scripts.txt";
my $scxn = "ScriptExtensions.txt";
my $pva = "PropertyValueAliases.txt";
my $normp = "DerivedNormalizationProps.txt";
my $corep = "DerivedCoreProperties.txt";
# --
my $idtype = "IdentifierType.txt";
my $idstat = "IdentifierStatus.txt";
my $confus = "confusables.txt";
# UCD_DIR: the UCD files, as /usr/share/unicode. Else the current directory.
# The security files IdentifierType.txt, IdentifierStatus.txt and
# confusables.txt are no UCD files, they are in the current directory.
for ($scn, $scxn, $pva, $corep, $normp) {
  $_ = "$ENV{UCD_DIR}/$_" if $ENV{UCD_DIR} && -e "$ENV{UCD_DIR}/$_";
}

# The UCD files, as Debian's unicode-data with UCD_DIR, must be the Unicode
# version of the distributed security files.
sub ucd_file_version {
  my $f = shift;
  open my $fh, "<", $f or return;
  while (my $l = <$fh>) {
    return $1 if $l =~ /^# \S+-(\d+\.\d+\.\d+)\.txt/
              || $l =~ /^# Version: (\d+\.\d+\.\d+)/;
    last if $. > 20;
  }
  return;
}
{
  my %v;
  for my $f ($scn, $scxn, $pva, $corep, $normp, $idtype, $idstat, $confus) {
    my $v = ucd_file_version($f) or next;
    push @{ $v{$v} }, $f;
  }
  die "Unicode version mismatch of the data files:\n"
    . join("", map { "  $_: @{$v{$_}}\n" } sort keys %v)
    . "Use UCD_DIR with the Unicode version of the security files.\n"
    if keys %v > 1;
}
for ($scn, $scxn, $pva, $corep, $normp) {
  if (!-e $_) {
    system("wget -N https://www.unicode.org/Public/UNIDATA/$_");
    if (!-e $_ && -e $scripts_h) {
        die "Cannot download $_, but have $scripts_h\n";
    }
  }
}
for ($idtype, $idstat, $confus) {
  if (!-e $_) {
    system("wget -N https://www.unicode.org/Public/security/latest/$_");
    if (!-e $_ && -e $scripts_h) {
        die "Cannot download $_, but have $scripts_h\n";
    }
  }
}

my (@ucd_version, $from, $to, $sc, $oldto, $oldsc,
    @SC, @SCR, @SCRF, @SCXR, %SC, %scripts, %GC, $id);
my ($started, @IDTYPES, @ALLOWED, @IDSTART, @IDCONT, @XIDSTART, @XIDCONT,
    @TR39START, @TR39CONT, %GCONFUS, @GCONFUS, %LCONFUS, @LCONFUS);

open my $CONFUS, "<", $confus or die "$confus $!";
while (<$CONFUS>) {
  next if /^#/;
  if (/ GREEK / and / LETTER / and / LATIN /) {
    if (/^([0-9A-F]{4,5})\s+;.+?\tMA\t#\*?\s+(.+)\t#/) {
      $from = $1;
      my $comment = $2;
      if ($comment =~ / → GREEK /) {
        # switched Latin -> Greek
        # e.g. A7B7 ;	03C9 ;	MA	# ( ꞷ → ω ) LATIN SMALL LETTER OMEGA → GREEK SMALL LETTER OMEGA
        if (/^([0-9A-F]{4,5})\s+;\s+([0-9A-F]{4,5})\s+;/) {
          $from = $2;
          $GCONFUS{hex($from)} = $comment;
          push @{$LCONFUS{hex($1)}}, [ hex($from), $comment ];
        } else {
          warn $_;
        }
      } elsif ($from !~ /^(037A|0381|0398|03B1|03B5|03B7|03B8|03B9|03BD|03C3|03D1|03F1|03F4)$/) {
        # 13 allowed exceptions (which are not really that confusable).
        # CONFUS_BUG: 03B1 α does not look like a.
        $GCONFUS{hex($from)} = $comment;
        # the Latin letter it looks like, if a single one
        push @{$LCONFUS{hex($1)}}, [ hex($from), $comment ]
          if /^[0-9A-F]{4,5}\s+;\s+([0-9A-F]{4,5})\s+;/;
      }
    }
    else {
      warn $_;
    }
  }
}
close $CONFUS;

open my $IDTYPE, "<", $idtype or die "$idtype $!";
while (<$IDTYPE>) {
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; ([\w ]+?)\s+#/) {
    ($from, $to, $id) = (hex($1), hex($2), $3);
    # IdType bugs with confusable Technical ǀ ǁ ǂ ǃ => Exclusion
    if ($from == 0x1C0 && $to == 0x1C3) {
      $id = 'Technical Exclusion';
      warn "$1, $2, $id";
    }
    if ($id eq 'Technical') {
      for my $cp ($from..$to) {
        if ($GCONFUS{$cp}) {
          $id = 'Technical Exclusion';
          warn "TODO: SPLIT $from, $to, $id";
        }
      }
    }
    push @IDTYPES, [$from, $to, $id];
    # TODO match from-to with @SC ranges
  }
  elsif (/^([0-9A-F]{4,5})\s+; ([\w ]+?)\s+#/) {
    ($from, $id) = (hex($1), $2);
    if ($id eq 'Technical' && $GCONFUS{$from}) {
      $id = 'Technical Exclusion';
      warn "TODO: $1, $id";
    }
    push @IDTYPES, [$from, $from, $id];
  }
}
close $IDTYPE;
# Collapse neighbors. sort the list by ->from
my (@_ID, $oldid);
$oldto = 0;
my %idtype_values = map { $_->[2] => 1 } @IDTYPES;
for my $r (sort { $a->[0] <=> $b->[0] } @IDTYPES) {
  my ($from, $to, $id) = ($r->[0], $r->[1], $r->[2]);
  if (($from != $oldto + 1) or ($oldid ne $id)) { # honor holes
    push @_ID, [$from, $to, $id];
    # $oldsc = $sc;
  } else { # update the range
    my $range = $_ID[$#_ID];
    $range->[1] = $to;
    $_ID[$#_ID] = $range;
  }
  # check if the entry can be merged into the previous. The UCD tracks the history, we don't care
  if ($#_ID - 1 >= 0) {
    my $prev = $_ID[$#_ID - 1];
    my $last = $_ID[$#_ID];
    if ($prev->[1] + 1 >= $last->[0] and $prev->[2] eq $last->[2]) {
      $prev->[1] = $last->[1];
      $prev->[2] = $last->[2];
      pop @_ID;
    }
  }
}
@IDTYPES = @_ID;
undef @_ID;

open my $COREP, "<", $corep or die "$corep $!";
$started = 0;
my ($ref, $is_ID, $is_XID, @LM, @LMX);
while (<$COREP>) {
  if (/^# Derived Property: (\w+)/) {
    if ($1 eq 'ID_Start') {
      #      Lu + Ll + Lt + Lm + Lo + Nl
      #    + Other_ID_Start
      #    - Pattern_Syntax
      #    - Pattern_White_Space
      $ref = \@IDSTART;
      $started = 1;
    }
    elsif ($1 eq 'ID_Continue') {
      # ID_Start
      #    + Mn + Mc + Nd + Pc
      #    + Other_ID_Continue
      #    - Pattern_Syntax
      #    - Pattern_White_Space
      $ref = \@IDCONT;
      $started = 1;
      # ID_Continue includes ID_Start, so all identifier chars
      $is_ID = 1;
    }
    elsif ($1 eq 'XID_Start') {
      # if isIdentifer(string) then isIdentifier(NFKx(string))
      $ref = \@XIDSTART;
      $started = 1;
    }
    elsif ($1 eq 'XID_Continue') {
      # if isIdentifer(string) then isIdentifier(NFKx(string))
      $ref = \@XIDCONT;
      $started = 1;
      $is_XID = 1;
    }
    else {
      $started = 0; # another property we are not interested in
    }
  }
  next unless $started;
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; [\w ]+\s+# (\w.) /) {
    ($from, $to) = (hex($1), hex($2));
    push @$ref, [$from, $to];
    if ($3 eq 'Lm') {
      push @LM, [$from, $to] if $is_ID;
      push @LMX, [$from, $to] if $is_XID;
    }
  }
  elsif (/^([0-9A-F]{4,5})\s+; [\w ]+\s+# (\w.) /) {
    $from = hex($1);
    push @$ref, [$from, $from];
    if ($3 eq 'Lm') {
      push @LM, [$from, $to] if $is_ID;
      push @LMX, [$from, $to] if $is_XID;
    }
  }
}
close $COREP;

open my $IDSTAT, "<", $idstat or die "$idstat $!";
$started = 0;
# already sorted, as there is only one value
while (<$IDSTAT>) {
  if (/^#\tIdentifier_Status:/) { $started++; }
  next unless $started;
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; Allowed\s+#/) {
    push @ALLOWED, [hex($1), hex($2)];
  }
  elsif (/^([0-9A-F]{4,5})\s+; Allowed\s+#/) {
    push @ALLOWED, [hex($1), hex($1)];
  }
  # check if the entry can be merged into the previous. The UCD tracks the history, we don't care
  if ($#ALLOWED - 1 >= 0) {
    my $prev = $ALLOWED[$#ALLOWED - 1];
    my $last = $ALLOWED[$#ALLOWED];
    if ($prev->[1] + 1 >= $last->[0]) {
      $prev->[1] = $last->[1];
      pop @ALLOWED;
    }
  }
}
close $IDSTAT;

sub search {
  my ($cp, $listref) = @_;
  for my $r (@$listref) {
    if ($cp >= $r->[0] and $cp <= $r->[1]) {
      return $r;
    }
  }
  return 0; # not found
}

sub is_allowed {
  my $cp = shift;
  for my $r (@ALLOWED) {
    if ($cp >= $r->[0] and $cp <= $r->[1]) {
      return 1;
    }
  }
  return 0; # not allowed
}

# Restricted: skip Limited_Use, Obsolete, Exclusion, Not_XID, Not_NFKC, Default_Ignorable, Deprecated
# Allowed: keep Recommended, Inclusion
# Maybe allow by request non-confusable Technical
sub ok_idtype_cp {
  my $cp = shift;
  for my $r (@IDTYPES) {
    if ($cp >= $r->[0] and $cp <= $r->[1]) {
      return 0 if $r->[2] =~ /\b(Limited_Use|Obsolete|Exclusion|Not_XID|Not_NFKC|Uncommon_Use|Default_Ignorable|Deprecated)\b/;
      return 1 if $r->[2] =~ /\b(Recommended|Inclusion|Technical)\b/;
      return 0; # unknown identifier type
    }
  }
  return 0; # not a character
}

sub ok_idtype {
  my $id = shift;
  return 0 if $id =~ /\b(Limited_Use|Obsolete|Exclusion|Not_XID|Not_NFKC|Uncommon_Use|Default_Ignorable|Deprecated)\b/;
  return 1 if $id =~ /\b(Recommended|Inclusion|Technical)\b/;
  return 0; # unknown identifier type
}

sub notok_idtype {
  my $cp = shift;
  for my $r (@IDTYPES) {
    if ($cp >= $r->[0] and $cp <= $r->[1]) {
      return $r->[2] if $r->[2] =~ /\b(Limited_Use|Obsolete|Exclusion|Not_XID|Not_NFKC|Uncommon_Use|Default_Ignorable|Deprecated)\b/;
      return '' if $r->[2] =~ /\b(Recommended|Inclusion|Technical)\b/;
      return ''; # unknown identifier type
    }
  }
  return ''; # not a character
}

# TOOD: generate these 2 lists from the IDTYPES or the webpage.
# http://www.unicode.org/reports/tr31/#Table_Recommended_Scripts
my @recommended = qw(
  Common Inherited Latin Arabic Armenian Bengali Bopomofo Cyrillic
  Devanagari Ethiopic Georgian Greek Gujarati Gurmukhi Hangul Han Hebrew
  Hiragana Katakana Kannada Khmer Lao Malayalam Myanmar Oriya
  Sinhala Tamil Telugu Thaana Thai Tibetan);
#All Limited Use Scripts are disallowed:
#http://www.unicode.org/reports/tr31/#Table_Limited_Use_Scripts
my @limited = qw(
  Adlam Balinese Bamum Batak Canadian_Aboriginal Chakma Cham Cherokee
  Hanifi_Rohingya Javanese Kayah_Li Lepcha Limbu Lisu Mandaic
  Meetei_Mayek Miao New_Tai_Lue Newa Nko Nyiakeng_Puachue_Hmong Ol_Chiki
  Osage Saurashtra Sundanese Syloti_Nagri Syriac Tai_Le Tai_Tham
  Tai_Viet Tifinagh Vai Wancho Yi Unknown);

open my $SC, "<", $scn or die "$scn $!";
$started = 0; $oldsc = '';
my $gc;
while (<$SC>) {
  if (!$started && /^# Scripts-(\d+)\.(\d+)\.(\d+)\.txt/) {
    @ucd_version = ($1, $2, $3);
  }
  if (/^0000/) { $started++; }
  next unless $started;
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; (\w+) # (\w.) /) {
    ($from, $to, $sc, $gc) = (hex($1), hex($2), $3, $4);
    $GC{$gc}++;
  }
  elsif (/^([0-9A-F]{4,5})\s+; (\w+) # (\w.) /) {
    ($from, $to, $sc, $gc) = (hex($1), hex($1), $2, $3);
    $GC{$gc}++;
  } else {
    #warn $_;
    next;
  }
  # only if the Sc is new or there is a hole
  if (($from != $oldto + 1) or ($oldsc ne $sc)) {
    push @SCR, [$from, $to, $sc];
    $scripts{$sc}++;
    $oldsc = $sc;
  } else { # update the range
    my $range = $SCR[$#SCR];
    $range->[1] = $to;
    $SCR[$#SCR] = $range;
  }
  $oldto = $to;
}
close $SC;

# PropertyValueAliases.txt needed for the SCX short -> name lookup
my %PVA;
$started = 0;
open my $PVA, "<", $pva or die "$pva $!";
while (<$PVA>) {
  if (/^# Script \(sc\)/) { $started++; }
  if (/^sc\s;\s(\w+?)\s+; (\w+)/) {
    $PVA{$1} = $2; # Zinh is not in SCX
  }
}
close $PVA;

$started = 0;
$oldto = 0; $oldsc = "";
open my $SCX, "<", $scxn or die "$scxn $!";
my $scl;
while (<$SCX>) {
  if (/^# Script_Extensions=/) { $started++; }
  if (/^# \@/) { $started++; }
  next unless $started;
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; ([\w ]+) # ?(\w.) /) {
    ($from, $to, $scl, $gc) = (hex($1), hex($2), $3, $4);
    $GC{$gc}++;
  }
  elsif (/^([0-9A-F]{4,5})\s+; ([\w ]+) # ?(\w.) /) {
    ($from, $to, $scl, $gc) = (hex($1), hex($1), $2, $3);
    $GC{$gc}++;
    if ($from == 0x0345) { # UCD bug
      $from = 0x342;
      $oldto = 0x341; # update the prev. range
    }
  } else {
    #warn $_;
    next;
  }
  # only if the Sc is new or there is a hole
  if (($from != $oldto + 1) or ($oldsc ne $scl) or !@SCXR) {
    # scl is a string, list of short script names
    push @SCXR, [$from, $to, $scl, $gc];
    $oldsc = $scl;
  } else { # update the range
    my $range = $SCXR[$#SCXR];
    $range->[1] = $to;
    $SCXR[$#SCXR] = $range;
  }
  $oldto = $to;
}
close $SCX;
# special-case (scx bug in 14), but handled above
#push @SCXR, [0x343, 0x344, 'Grek']; # not Inherited

my $num_scripts = scalar keys %scripts;
printf "%d SC ranges, %d unique scripts", scalar @SCR, $num_scripts;
printf ", %d SCX ranges\n", scalar @SCXR;
die if $num_scripts > 255;

$started = 0;
open my $NORMP, "<", $normp or die "$normp $!";
my ($list, $yes_maybe, @NORM_QC,
    @NFD_QC_N, @NFC_QC_N, @NFC_QC_M, @NFKD_QC_N, @NFKC_QC_N, @NFKC_QC_M);
while (<$NORMP>) {
  # first list
  if (/^# NFD_Quick_Check=No/) { $started++; }
  next unless $started;
  if (/^([0-9A-F]{4,5})\.\.([0-9A-F]{4,5})\s+; (NF\w+_QC); ([NMY]) #/) {
    ($from, $to, $list, $yes_maybe) = (hex($1), hex($2), $3, $4);
  }
  elsif (/^([0-9A-F]{4,5})\s+; (NF\w+_QC); ([NMY]) #/) {
    ($from, $to, $list, $yes_maybe) = (hex($1), hex($1), $2, $3);
  } else {
    #warn $_;
    next;
  }
  no strict 'refs';
  my $name = $list . "_" . $yes_maybe;
  unless (@{$name}) {
    push @NORM_QC, $name;
    print "$name\n";
  }
  push @{$name}, [$from, $to];
}
close $NORMP;

# @SCR bug in merge. Not needed anymore
# push @SCR, [0x1e00, 0x1eff, 'Latin'];

# sort the scripts by ->from
@SCR = sort { $a->[0] <=> $b->[0] } @SCR;
@SCXR = sort { $a->[0] <=> $b->[0] } @SCXR;
for my $k (sort keys %GCONFUS) {
  push @GCONFUS, [ $k, $GCONFUS{$k}];
}
@GCONFUS = sort { $a->[0] <=> $b->[0] } @GCONFUS;
# only the Latin letters which look like an allowed Greek letter, not as
# 𝈪 GREEK INSTRUMENTAL NOTATION SYMBOL-49 → L
for my $k (sort keys %LCONFUS) {
  my ($g) = grep { is_allowed($_->[0]) } @{$LCONFUS{$k}};
  push @LCONFUS, [ $k, $g->[1] ] if $g and is_allowed($k);
}
@LCONFUS = sort { $a->[0] <=> $b->[0] } @LCONFUS;

# splice l2 into l1
sub merge {
  my ($l1, $l2) = @_;
  my @r = ();
  while (@$l1) {
    my $e1 = $l1->[0];
    if (!@$l2) {
      push @r, $e1;
      shift @$l1;
      next;
    }
    my $e2 = $l2->[0];
    if ($e1->[0] < $e2->[0]) {
      # [0,10,a] + [1,9,b]  => [0,1,a], [1,9,b], [9,10,a]
      # [0,9,a]  + [1,10,b] => [0,1,a], [1,10,b]
      if ($e1->[1] < $e2->[1]) {
        if (@r > 0 and $r[$#r][2] eq $e1->[2] and $r[$#r][1] == $e1->[0] - 1) {
          warn "combine 1 $r[$#r][1] with $e1->[1] $e1->[2]";
          $r[$#r][1] = $e1->[1]; # we can combine it with the last
        } else {
          push @r, $e1;
        }
        shift @$l1;
      } else { # splice e2 int e1
        push @r, [$e1->[0], $e2->[0] - 1, $e1->[2]] if $e1->[0] <= $e2->[0] - 1;
        push @r, [$e2->[0], $e2->[1], $e2->[2], $e1->[2]] if $e2->[0] <= $e2->[1]; # add the old SC also
        if ($e2->[1] + 1 <= $e1->[1]) {
          $l1->[0] = [$e2->[1] + 1, $e1->[1], $e1->[2]];
         } else {
           shift @$l1;
        }
        shift @$l2;
      }
    } else {
      if ($e1->[1] >= $e2->[1]) {
        if ($r[$#r][2] eq $e2->[2] and $r[$#r][1] == $e2->[0] - 1) {
          warn "combine 2 $r[$#r][1] with $e2->[1] $e2->[2]";
          $r[$#r][1] = $e2->[1]; # we can combine it with the last
        } else {
          push @r, $e2;
        }
        shift @$l2;
        shift @$l1; # replace
      } else { # splice
        # [2,10,a] + [1,9,b]  => [0,1,a], [1,9,b], [9,10,a]
        push @r, [$e2->[0], $e2->[1], $e2->[2], $e1->[2]];
        push @r, [$e2->[1] + 1, $e1->[1], $e1->[2]] if $e2->[1] + 1 <= $e1->[1];
        shift @$l1;
        shift @$l2;
      }
    }
    # can we merge the last two? (1DBF, 303C)
    if (@r > 1 && $r[$#r-1][2] eq $r[$#r][2] && $r[$#r-1][1] == $r[$#r]->[0] + 1) {
      warn "combine end $r[$#r-1][1] with $r[$#r][0] $r[$#r][2]";
      $r[$#r-1][1] = $r[$#r]->[1];
      shift @r;
    }
  }
  while (my $e2 = shift @$l2) {
    push @r, $e2;
  }
  return @r;
}

$oldto = 0;
# Collapse neighbors, generate a fast SCRF variant without holes.
my @_SCR;
undef $oldsc;
my $oldscf = '';
for my $r (@SCR) {
  ($from, $to, $sc) = ($r->[0], $r->[1], $r->[2]);
  # the full list, with all holes.
  if (($from != $oldto + 1) or ($oldsc ne $sc)) { # honor holes
    push @_SCR, [$from, $to, $sc];
    $oldsc = $sc;
  } else { # update the range
    my $range = $_SCR[$#_SCR];
    $range->[1] = $to;
    $_SCR[$#_SCR] = $range;
  }
  $oldto = $to;
  # now the faster variant
  if ($oldscf ne $sc or !@SCRF) { # ignore holes
    push @SCRF, [$from, $to, $sc];
    $oldscf = $sc;
  } else { # update the range
    my $range = $SCRF[$#SCRF];
    $range->[1] = $to;
    $SCRF[$#SCRF] = $range;
  }
}
@SCR = @_SCR;

my $i = 0;
my %scname;
for my $sc (@recommended) {
  $SC{$sc} = $i;
  $scname{$i} = $sc;
  $i++;
}
my %other = map {$_ => 1} @recommended, @limited;
for my $sc (sort keys %scripts) {
  unless ($other{$sc}) {
    $SC{$sc} = $i;
    $scname{$i} = $sc;
    $i++;
  }
}
for my $sc (@limited) {
  $SC{$sc} = $i;
  $scname{$i} = $sc;
  $i++;
}
$i--;
# find single script SCX's (e.g. Han as Common)
#my @single_scx = grep {$_->[2] !~ / /} @SCXR;
for (@SCXR) {
  if ($_->[2] !~ / /) {
    $_->[2] = $scname{$SC{$PVA{$_->[2]}}}; # expand short to long script name
  }
}
## and merge them into @SC, replacing Common or Inherited
#if (@single_scx) {
#  @SCR = merge(\@SCR, \@single_scx);
#  @SCRF = merge(\@SCRF, \@single_scx);
#}

# We'd need optimized TR39 start/cont lists, with enforced
# NFC. i.e. disallow scripts, and combining marks which do not compose
# to NFC. Combine SC with SCX.  This is done in mkc23.c, not here.
my $scripts16_h = "scripts16.h";
# Written to temporary files, which replace the headers only when they
# are complete: a parallel make may compile with the old ones meanwhile.
open my $H, ">", "$scripts_h.tmp" or die "writing $scripts_h.tmp $!";
print $H <<"EOF";
/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */
/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2014, 2021, 2022 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Generated by mkscripts.pl, do not modify.
   UNICODE version $ucd_version[0].$ucd_version[1]
*/

#define U8ID_UNICODE_MAJOR $ucd_version[0]
#define U8ID_UNICODE_MINOR $ucd_version[1]

EOF
my $structs = <<'EOF';
#ifndef _STRUCT_SC_DEFINED
#define _STRUCT_SC_DEFINED
struct sc {
  uint32_t from;
  uint32_t to;
  enum u8id_sc scr;
};
#endif

struct scx {
  uint32_t from;
  uint32_t to;
  uint8_t gc;      // enum u8id_gc is too large
  const char *scx; // indices into sc
};

#ifndef _STRUCT_RANGE_BOOL_DEFINED
#define _STRUCT_RANGE_BOOL_DEFINED
struct range_bool {
  uint32_t from;
  uint32_t to;
};
#endif

struct range_short {
  uint32_t from;
  uint32_t to;
  uint16_t types;
};

EOF

print $H <<"EOF";
/* Provide a mapping of the $num_scripts Script properties to an index byte.
   Sorted into usages.
 */
#ifndef EXTERN_SCRIPTS
U8ID_LOCAL const char *const all_scripts[] = {
    // clang-format off
    // Recommended Scripts (not need to add them)
    // https://www.unicode.org/reports/tr31/#Table_Recommended_Scripts
EOF

open my $H16, ">", "$scripts16_h.tmp" or die "writing $scripts16_h.tmp $!";
print $H16 <<"EOF";
/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */
/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2014, 2021 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Generated by mkscripts.pl, do not modify.
   UNICODE version $ucd_version[0].$ucd_version[1]
   This variant seperates 16bit from 32bit ranges, fetching
   more general data into cache lines, with one more branch upfront.
   Currently only used for PERF_TEST.
*/

#define U8ID_UNICODE_MAJOR $ucd_version[0]
#define U8ID_UNICODE_MINOR $ucd_version[1]

struct sc16 {
  uint16_t from;
  uint16_t to;
  enum u8id_sc scr;
};

struct scx16 {
  uint16_t from;
  uint16_t to;
  uint8_t gc;
  const char *list; // indices
};

struct range_bool16 {
  uint16_t from;
  uint16_t to;
};
EOF

$i = 0;
my $defines = "#ifndef U8ID_SC_ENUM\n#define U8ID_SC_ENUM\nenum u8id_sc {\n";
$defines .= "// clang-format off\n";
$defines .= "#define FIRST_RECOMMENDED_SCRIPT 0\n";
for my $sc (@recommended) {
  my $n = 10 - length($sc);
  my $ws = $n > 0 ? " " x $n : "";
  $defines .= sprintf("  SC_%s%s = %u,\n", $sc, $ws, $i);
  printf $H "    \"%s\",\t// %d\n", $sc, $i;
  $i++;
}
$defines .= "#define FIRST_EXCLUDED_SCRIPT $i\n";
print $H <<"EOF";
    // Excluded Scripts (but can be added expliclitly)
    // https://www.unicode.org/reports/tr31/#Table_Candidate_Characters_for_Exclusion_from_Identifiers
EOF
for my $sc (sort keys %scripts) {
  unless ($other{$sc}) {
    my $n = 10 - length($sc);
    my $ws = $n > 0 ? " " x $n : "";
    $defines .= sprintf("  SC_%s%s = %u,\n", $sc, $ws, $i);
    printf $H "    \"%s\",\t// %d\n", $sc, $i;
    $i++;
  }
}
$defines .= "#define FIRST_LIMITED_USE_SCRIPT $i\n";
print $H <<"EOF";
    // Limited Use Scripts
    // https://www.unicode.org/reports/tr31/#Table_Limited_Use_Scripts
EOF
for my $sc (@limited) {
  my $n = 10 - length($sc);
  my $ws = $n > 0 ? " " x $n : "";
  $defines .= sprintf("  SC_%s%s = %u,\n", $sc, $ws, $i);
  printf $H "    \"%s\",\t// %d\n", $sc, $i;
  $i++;
}
$i--;
$defines .= "#define LAST_SCRIPT $i\n";
printf $H <<'EOF';
    // clang-format on
};
#else
extern const char *const all_scripts[];
#endif

EOF
$defines .= "  // clang-format on\n";
$defines .= "};\n";
$defines .= "#endif /* U8ID_SC_ENUM */\n";
print $H $defines;

print $H $structs;

printf $H <<"EOF", scalar @SCR;
#if !defined DISABLE_CHECK_XID && !defined ENABLE_CHECK_XID
// The slow variant without U8ID_CHECK_XID. Add all holes for non-identifiers or
// non-codepoints. Not needed with U8ID_CHECK_XID or when the parser checks
// all XID's properly.
#  ifdef EXTERN_SCRIPTS
extern const struct sc xid_script_list[%u];
#  else
U8ID_LOCAL const struct sc xid_script_list[] = {
    // clang-format off
EOF
my ($b, $s);
for my $r (@SCR) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  my $cmt = $r->[2];
  my $suffix = notok_idtype($r->[0]);
  if ($suffix) {
      $suffix =~ s/\s+$//;
  }
  $cmt .= " ($suffix)" if $suffix;
  printf $H "    {0x%04X, 0x%04X, %d},\t// %s", $r->[0], $r->[1], $SC{$r->[2]}, $cmt;
  if (@$r == 4) {
    printf $H ", originally SC %s\n", $r->[3];
  } else {
    printf $H "\n";
  }
};
printf $H <<"EOF", $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#  endif
#endif // DISABLE_CHECK_XID
EOF

printf $H16 <<'EOF', $b, $s;

#if !defined DISABLE_CHECK_XID && !defined ENABLE_CHECK_XID
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct sc16 xid_script_list16[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@SCR) {
  last if $r->[0] > 0xffff;
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  my $cmt = $r->[2];
  my $suffix = notok_idtype($r->[0]);
  if ($suffix) {
      $suffix =~ s/\s+$//;
  }
  $cmt .= " ($suffix)" if $suffix;
  printf $H16 "    {0x%04X, 0x%04X, %d},\t// %s", $r->[0], $r->[1], $SC{$r->[2]}, $cmt;
  if (@$r == 4) {
    printf $H16 ", originally SC %s\n", $r->[3];
  } else {
    printf $H16 "\n";
  }
};
printf $H16 <<'EOF', $b, $s, $b + $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct sc16 xid_script_list16[%u];
#  endif

#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct sc xid_script_list32[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@SCR) {
  next if $r->[0] < 0xffff;
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  my $cmt = $r->[2];
  my $suffix = notok_idtype($r->[0]);
  if ($suffix) {
      $suffix =~ s/\s+$//;
  }
  $cmt .= " ($suffix)" if $suffix;
  printf $H16 "    {0x%04X, 0x%04X, %d},\t// %s", $r->[0], $r->[1], $SC{$r->[2]}, $cmt;
  if (@$r == 4) {
    printf $H16 ", originally SC %s\n", $r->[3];
  } else {
    printf $H16 "\n";
  }
};
printf $H16 <<'EOF', $b, $s, $b + $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct sc xid_script_list32[%u];
#  endif
#endif // DISABLE_CHECK_XID

EOF

printf $H <<"EOF", scalar(@SCRF);

// The fast variant with U8ID_CHECK_XID. No holes for non-identifiers or
// non-codepoints needed, as the parser or our XID check already disallowed such
// codepoints.
#ifdef EXTERN_SCRIPTS
extern const struct sc nonxid_script_list[%u];
#else
U8ID_LOCAL const struct sc nonxid_script_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@SCRF) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  my $cmt = $r->[2];
  my $suffix = notok_idtype($r->[0]);
  if ($suffix) {
      $suffix =~ s/\s+$//;
  }
  $cmt .= " ($suffix)" if $suffix;
  printf $H "    {0x%04X, 0x%04X, %d},\t// %s", $r->[0], $r->[1], $SC{$r->[2]}, $cmt;
  if (@$r == 4) {
    printf $H ", from SC %s\n", $r->[3];
  } else {
    printf $H "\n";
  }
};
printf $H <<"EOF", $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#endif

// Maybe remove all Limited Use SC's from the list on hardcoded profiles 3-5.
// But 120 entries is small enough.
#ifndef EXTERN_SCRIPTS
// clang-format off
U8ID_LOCAL const struct scx scx_list[] = {
EOF
my $size;
($b, $s, $size) = (0, 0, scalar @SCXR);
for my $r (@SCXR) {
  my $code;
  my @list = split " ", $r->[2];
  for my $short (@list) {
    my $long = @list == 1 ? $short : $PVA{$short};
    $long = $PVA{$short} unless $SC{$long};
    die "Wrong $short at U+".sprintf("%X",$r->[0]) unless $SC{$long};
    $code .= sprintf("\\x%02x", $SC{$long});
  }
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  $gc = 'GC_' . $r->[3];
  if ($gc eq 'GC_') {
    warn @$r;
    $gc = 'GC_Lu';
  }
  #if (@list == 1) {
  #  $size--;
  #  printf $H "    // {0x%04X, 0x%04X, %s, \"%s\"},\t// %s, moved to sc proper\n",
  #      $r->[0], $r->[1], $gc, $code, $r->[2];
  #} else {
  my $cmt = $r->[2];
  my $suffix = notok_idtype($r->[0]);
  if ($suffix) {
      $suffix =~ s/\s+$//;
  }
  $cmt .= " ($suffix)" if $suffix;
  printf $H "    {0x%04X, 0x%04X, %s, \"%s\"},\t// %s\n",
    $r->[0], $r->[1], $gc, $code, $cmt;
  #}
};
printf $H <<"EOF", $b, $s, $size;
}; // %u ranges, %u single codepoints
// clang-format on
#else
extern const struct scx scx_list[%u];
#endif

#ifndef DISABLE_CHECK_XID
// Allowed scripts from IdentifierStatus.txt. TR 39
// Note that this includes 0..9 already, but \$ not.
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool allowed_id_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@ALLOWED) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<'EOF', $b, $s, scalar(@ALLOWED);
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_bool allowed_id_list[%u];
#  endif
EOF

($b,$s) = (0,0);
printf $H16 <<'EOF';

#ifndef DISABLE_CHECK_XID
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool16 allowed_id_list16[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@ALLOWED) {
  last if $r->[0] > 0xffff;
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H16 "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H16 <<'EOF', $b, $s, $b +$s;
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_bool16 allowed_id_list16[%u];
#  endif

#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool allowed_id_list32[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@ALLOWED) {
  if ($r->[0] > 0xffff) {
    if ($r->[0] == $r->[1]) {
      $s++;
    } else {
      $b++;
    }
    printf $H16 "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
  }
};
printf $H16 <<'EOF', $b, $s, $b +$s;
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_bool allowed_id_list32[%u];
#  endif
#endif
EOF

printf $H <<'EOF';

// TR31 ID_Start
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool id_start_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@IDSTART) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<"EOF", $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints

U8ID_LOCAL const struct range_bool id_cont_list[] = {
    // clang-format off
EOF
sub inRange {
  my ($cp, $range) = @_;
  for my $r (@$range) {
    return 1 if $cp >= $r->[0] and $cp <= $r->[1];
  }
  return 0;
}

($b, $s) = (0, 0);
my $cont_size = scalar(@IDCONT);
for my $r (@IDCONT) {
  # skip if in IDSTART
  if (inRange($r->[0], \@IDSTART)) {
    $cont_size--;
    if (!inRange($r->[1], \@IDSTART)) {
      warn sprintf("%X not in IDSTART, but %X is", $r->[1], $r->[0]);
    }
    next;
  }
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<"EOF", $b, $s, scalar(@IDSTART), $cont_size;
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_bool id_start_list[%u];
extern const struct range_bool id_cont_list[%u];
#  endif

// If you use NFKC you'd need the xid lists instead
// NFKC has many special cases, and does not roundtrip.
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool xid_start_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@XIDSTART) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<"EOF", $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints

U8ID_LOCAL const struct range_bool xid_cont_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
$cont_size = scalar(@XIDCONT);
for my $r (@XIDCONT) {
  # skip if in XIDSTART
  if (inRange($r->[0], \@XIDSTART)) {
    $cont_size--;
    if (!inRange($r->[1], \@XIDSTART)) {
      # special-cases E32 is in start, E33 not
      if ($r->[1] == 0xE33) {
	$r->[0] = 0xE33;
	goto ok_xid;
      # special-cases EB2 is in start, EB3 not
      } elsif ($r->[1] == 0xEB3) {
	$r->[0] = 0xEB3;
	goto ok_xid;
      } else {
	warn sprintf("%X not in XIDSTART, but %X is", $r->[1], $r->[0]);
      }
    }
    next;
  }
 ok_xid:
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<'EOF', $b, $s, scalar(@XIDSTART), $cont_size, scalar(@LM), scalar(@LMX);
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_bool xid_start_list[%u];
extern const struct range_bool xid_cont_list[%u];
#  endif

// Currently unneeded
#  if 0
// All (X)ID_Continue with gc=Lm. For SCX checks, invalid runs.
// https://www.unicode.org/reports/tr31/#Modifier_Letters
#    ifdef EXTERN_SCRIPTS
extern const struct range_bool id_lm_list[%u];
extern const struct range_bool xid_lm_list[%u];
#    else
U8ID_LOCAL const struct range_bool id_lm_list[] = {
    // clang-format off
EOF

($b, $s) = (0, 0);
for my $r (@LM) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<'EOF', $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints

U8ID_LOCAL const struct range_bool xid_lm_list[] = {
    // clang-format off
EOF
($b, $s) = (0, 0);
for my $r (@LMX) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
};
printf $H <<'EOF', $b, $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#    endif
#  endif // 0

// Identifier_Type bit-values TR 39
// http://www.unicode.org/reports/tr39
enum u8id_idtypes {
EOF
$i = 1;
my %idtype_keys;
for my $s (keys %idtype_values) {
  for (split(" ", $s)) {
    $idtype_keys{$_} = 1;
  }
}
for my $s (sort keys %idtype_keys) {
  printf $H "  U8ID_%s = %u,\n", $s, $i;
  $i *= 2;
};
print $H <<"EOF";
};

//#if 0
/* Identifier_Type property TR 39
   https://www.unicode.org/reports/tr39/#Identifier_Status_and_Type Table 1

   The possible values are:
   Not_Character, Deprecated, Default_Ignorable, Not_NFKC, Not_XID,
   Exclusion, Obsolete, Technical, Uncommon_Use, Limited_Use, Inclusion,
   Recommended.

   See enum u8id_idtypes

   Restricted: Limited_Use, Obsolete, Exclusion, Not_XID, Not_NFKC,
               Default_Ignorable, Deprecated, Not_Character
   Allowed:    Recommended, Inclusion
   Maybe allow by request: Technical. C26 should include non-confusable Technical.

   Not_XID, Not_NFKC, Not_Character are not in XID already.
*/
#  ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_short idtype_list[] = {
    // clang-format off
EOF
sub idtype_bits {
  my $s = shift;
  my $ret = "";
  for (split " ", $s) {
    $ret .= " | U8ID_$_";
  }
  substr($ret, 3);
}
($b, $s) = (0, 0);
for my $r (@IDTYPES) {
  if ($r->[0] == $r->[1]) {
    $s++;
  } else {
    $b++;
  }
  printf $H "    {0x%04X, 0x%04X, %s},\n", $r->[0], $r->[1], idtype_bits($r->[2]);
};
printf $H <<"EOF", $b, $s, scalar(@IDTYPES);
    // clang-format on
}; // %u ranges, %u single codepoints
#  else
extern const struct range_short idtype_list[%u];
#  endif

#endif // DISABLE_CHECK_XID

// CROARING uses different lists
#if !defined USE_NORM_CROAR || defined PERF_TEST
EOF

printf $H16 <<'EOF', $list;

// CROARING uses different lists
#if !defined USE_NORM_CROAR || defined PERF_TEST
EOF

# for maybe_normalize
#   MARK: 1963 mark characters (Combining, Overlay, ...) \p{IsM}
#   DECOMPOSED_REST: The remaining 869 non-mark and non-hangul normalizables.
# but we just use the pre-prepared UCD DerivedNormalizationProps, optimized for each
# normalization:
# @NFD_QC_N, @NFC_QC_N, @NFC_QC_M, @NFKD_QC_N, @NFKC_QC_N, @NFKC_QC_M;

for my $name (@NORM_QC) {
  my ($NORM, $M) = ($name =~ /^(NF.+)_QC_(.)$/);
  my $maybe = $M eq 'M' ? 'Maybe' : $M eq 'N' ? 'No' : 'Yes';
  my $list = $NORM . "_" . $M;
  no strict 'refs';
  printf $H <<'EOF', $NORM, $maybe, $NORM, $list, scalar(@{$name}), $list;

// %s_Quick_Check=%s
#  if !defined U8ID_NORM || U8ID_NORM == %s
#    ifdef EXTERN_SCRIPTS
extern const struct range_bool %s_list[%u];
#    else
U8ID_LOCAL const struct range_bool %s_list[] = {
    // clang-format off
EOF
  ($b, $s) = (0, 0);
  for my $r (@{$name}) {
    if ($r->[0] == $r->[1]) {
      $s++;
    } else {
      $b++;
    }
    printf $H "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
  };
  printf $H <<'EOF', $b, $s, $b + $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#    endif
#  endif
EOF

  printf $H16 <<'EOF', $NORM, $maybe, $NORM, $list;

// %s_Quick_Check=%s
#  if !defined U8ID_NORM || U8ID_NORM == %s
#    ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool16 %s_list16[] = {
    // clang-format off
EOF
  ($b, $s) = (0, 0);
  for my $r (@{$name}) {
    last if $r->[0] > 0xffff;
    if ($r->[0] == $r->[1]) {
      $s++;
    } else {
      $b++;
    }
    printf $H16 "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
  };
  printf $H16 <<'EOF', $b, $s, $list, $b + $s, $list;
    // clang-format on
}; // %u ranges, %u single codepoints
#    else
extern const struct range_bool16 %s_list16[%u];
#    endif

#    ifndef EXTERN_SCRIPTS
U8ID_LOCAL const struct range_bool %s_list32[] = {
    // clang-format off
EOF
  ($b, $s) = (0, 0);
  for my $r (@{$name}) {
    if ($r->[0] > 0xffff) {
      if ($r->[0] == $r->[1]) {
        $s++;
      } else {
        $b++;
      }
      printf $H16 "    {0x%04X, 0x%04X},\n", $r->[0], $r->[1];
    }
  };
  printf $H16 <<'EOF', $b, $s, $list, $b + $s;
    // clang-format on
}; // %u ranges, %u single codepoints
#    else
extern const struct range_bool %s_list32[%u];
#    endif
#  endif
EOF
}
printf $H16 <<'EOF';
#endif // USE_NORM_CROAR
EOF

printf $H <<'EOF', scalar(@GCONFUS);
#endif // USE_NORM_CROAR

// Bidi formatting characters for reordering attacks.
// Only valid with RTL scripts, such as Hebrew and Arabic.
#ifdef EXTERN_SCRIPTS
extern const struct range_bool bidi_list[2];
#else
U8ID_LOCAL const struct range_bool bidi_list[] = {
    // clang-format off
    { 0x202A, 0x202E }, // LRE, RLE, PDF, LRO, RLO
    { 0x2066, 0x2069 }, // LRI, RLI, FSI, PDI
    // clang-format on
};
#endif

// Greek-Latin confusables. See doc/P2538R0.md (Appendix F - Greek Confusables) for TR39
#ifdef EXTERN_SCRIPTS
extern const uint32_t greek_confus_list[%u];
#else
U8ID_LOCAL const uint32_t greek_confus_list[] = {
EOF
for my $r (@GCONFUS) {
  printf $H "    0x%04X, // %s\n", $r->[0], $r->[1];
};
printf $H <<'EOF', scalar(@LCONFUS);
};
#endif

// The Latin letters of these Greek-Latin confusables.
#ifdef EXTERN_SCRIPTS
extern const uint32_t latin_greek_confus_list[%u];
#else
U8ID_LOCAL const uint32_t latin_greek_confus_list[] = {
EOF
for my $r (@LCONFUS) {
  printf $H "    0x%04X, // %s\n", $r->[0], $r->[1];
};
printf $H <<'EOF';
};
#endif
EOF
close $H or die "writing $scripts_h.tmp $!";
close $H16 or die "writing $scripts16_h.tmp $!";

# some UCD comments are too hard to wrap
my $clang_format = $ENV{CLANG_FORMAT} // 'clang-format';
for my $h ($scripts_h, $scripts16_h) {
  system($clang_format, '-i', "--assume-filename=$h", "$h.tmp") == 0
    or warn "$clang_format failed, $h is not formatted\n";
  chmod 0444, "$h.tmp";
  rename "$h.tmp", $h or die "rename $h.tmp $h $!";
}

# The script names for u8ident_script_by_name: the long and short names and
# the other aliases from PropertyValueAliases.txt, loosely matched
# (UAX44-LM3) as lowercase, without spaces, '_' and '-'. gperf makes the
# lookup O(1).
my %SCNAME;
open my $PVAF, "<", $pva or die "$pva $!";
while (<$PVAF>) {
  next unless /^sc\s*;/;
  s/\s*#.*//;
  chomp;
  my (undef, @names) = split /\s*;\s*/;
  my $sc = $SC{$names[1]};
  next unless defined $sc; # Katakana_Or_Hiragana is no script of its own
  for my $name (@names) {
    (my $key = lc $name) =~ s/[\s_-]//g;
    die "script name $name: $SCNAME{$key} != $sc\n"
      if exists $SCNAME{$key} && $SCNAME{$key} != $sc;
    $SCNAME{$key} = $sc;
  }
}
close $PVAF;
die "no script names in $pva\n" unless %SCNAME;

my $scnames = "scnames";
open my $G, ">", "$scnames.gperf" or die "writing $scnames.gperf $!";
print $G <<"EOF";
%{/* ex: set ro ft=c: -*- mode: c; buffer-read-only: t -*- */
/* libu8ident - Check unicode security guidelines for identifiers.
   Copyright 2026 Reini Urban
   SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

   Generated by mkscripts.pl, do not modify.
   UNICODE version $ucd_version[0].$ucd_version[1]
   The long and short script names and their aliases, lowercase, without
   spaces, '_' and '-', with their script index. For u8ident_script_by_name.
*/
#include <stdint.h>
#include <string.h>
%}
%7bit
%language=ANSI-C
%struct-type
%readonly-tables
%compare-lengths
%pic
%define string-pool-name u8id_sc_strings
%define hash-function-name u8id_sc_hash
%define lookup-function-name u8id_sc_lookup
%define constants-prefix U8ID_SC_
%define word-array-name u8id_sc_names
%define initializer-suffix ,0
struct u8id_sc_name { int name; uint8_t sc; };
%%
EOF
printf $G "%s, %u\n", $_, $SCNAME{$_} for sort keys %SCNAME;
close $G or die "writing $scnames.gperf $!";

# The amalgam u8ident-tr39.c includes scnames.h, and has no preprocessor
# conditionals: the tables are ASCII, the lookup is static, the
# initializer-suffix needs no -Wmissing-field-initializers pragma, and the
# /*FALLTHROUGH*/ comments suffice.
# -m 100 -n: the smallest table, with 18.0 1198 slots for 349 names.
my $gperf = $ENV{GPERF} // 'gperf';
my $c = `$gperf -m 100 -n $scnames.gperf`;
if ($? == 0) {
  $c =~ s/^#if !\(\(' ' == 32\).*?^#endif\n//ms;
  $c =~ s/^#line .*\n//mg;
  $c =~ s/^#ifdef __GNUC__\n__inline\n#else\n#ifdef __cplusplus\ninline\n#endif\n#endif\n//mg;
  $c =~ s/^#if \(defined __GNUC__.*?^#endif\n//msg;
  $c =~ s/^#if \(defined __cplusplus.*?^#endif\n//msg;
  $c =~ s/^(const struct u8id_sc_name \*\nu8id_sc_lookup)/static $1/m
    or die "$gperf: no u8id_sc_lookup\n";
  $c =~ s/\bregister //g;
  die "$gperf: unexpected preprocessor directive $1\n"
    if $c =~ /^(#\s*(?:if|ifdef|ifndef|else|elif|endif|pragma|line)\b.*)/m;
  open my $S, ">", "$scnames.h.tmp" or die "writing $scnames.h.tmp $!";
  print $S $c;
  close $S or die "writing $scnames.h.tmp $!";
  chmod 0444, "$scnames.h.tmp";
  rename "$scnames.h.tmp", "$scnames.h" or die "rename $scnames.h.tmp $!";
} else {
  warn "$gperf failed, $scnames.h is not updated\n";
}

# patch our header
my $inc = "include/u8ident.h";
open my $INC, "<", $inc or die "$inc $!";
while (<$INC>) {
  if (/^#define U8IDENT_UNICODE_VERSION (\d+)/) {
    my $version = $1;
    if ($version != $ucd_version[0]) {
      close $INC;
      patch_ucd_major($inc, $ucd_version[0]);
      last;
    }
  }
}
close $INC;

sub patch_ucd_major {
  my ($inc, $version) = @_;
  return unless $version;
  open my $OLD, "<", $inc or die "$inc $!";
  open my $NEW, ">", "$inc.new" or die "$inc.new $!";
  while (<$OLD>) {
    if (/^(#define U8IDENT_UNICODE_VERSION )(\d+)/) {
      print $NEW "$1 $version\n";
    } else {
      print $NEW $_;
    }
  }
  close $OLD;
  close $NEW or die "$inc.new $!";
  rename $inc, "$inc.bak";
  rename "$inc.new", $inc;
}

# perl-indent-level: 4
