#!/bin/sh
# Release recipe for libu8ident.
#
#   ./do_release.sh prepare VERSION [DATE]  bump the versions, make check,
#                                           commit "Release VERSION", signed tag
#   ./do_release.sh publish VERSION         push master and the tag, wait for
#                                           the CI release, sign its tarball
#
# prepare runs on a clean master with "libu8ident VERSION - unreleased" at
# the top of NEWS. VERSION is X.Y or X.Y.Z, DATE defaults to today.
# The tarball is the one CI builds from the tag: only its bytes match the
# download, so it is signed after CI uploaded it.
set -eu

die() { echo "do_release.sh: $*" >&2; exit 1; }

usage() { sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 1; }

[ $# -ge 2 ] || usage
cmd=$1
V=$2
echo "$V" | grep -Eq '^[0-9]+\.[0-9]+(\.[0-9]+)?$' || die "bad version $V"
cd "$(dirname "$0")"

prepare() {
  date=${1:-$(date +%Y-%m-%d)}
  month=$(LC_ALL=C date -d "$date" '+%B %Y')
  major=${V%%.*}
  rest=${V#*.}
  minor=${rest%%.*}
  case "$rest" in *.*) patch=${rest#*.} ;; *) patch=0 ;; esac

  [ "$(git rev-parse --abbrev-ref HEAD)" = master ] || die "not on master"
  [ -z "$(git status --porcelain --untracked-files=no)" ] ||
    die "uncommitted changes"
  git rev-parse -q --verify "refs/tags/$V" >/dev/null && die "tag $V exists"
  grep -q "^libu8ident $V - unreleased\$" NEWS ||
    die "NEWS has no 'libu8ident $V - unreleased'"

  sed -i "s/^libu8ident $V - unreleased\$/libu8ident $V - $date/" NEWS
  sed -i -e "s/^\(#define U8IDENT_VERSION_MAJOR\) [0-9]*/\1 $major/" \
         -e "s/^\(#define U8IDENT_VERSION_MINOR\) [0-9]*/\1 $minor/" \
         -e "s/^\(#define U8IDENT_VERSION_PATCH\) [0-9]*/\1 $patch/" \
         include/u8ident.h
  # regen-man would take the version from git-version-gen, which is not
  # VERSION before the tag
  sed -i "s/^\(\.TH U8IDLINT \"1\" \"\)[^\"]*\" \"u8idlint [^\"]*\" \"U8IDENT Manual [^\"]*\"/\1$month\" \"u8idlint $V\" \"U8IDENT Manual $V\"/" \
    u8idlint.1
  sed -i "s/^\(\.TH \"U8IDENT_C\" \"3\" \"\)[^\"]*\(\" \"[^\"]*\" \"u8ident Manual \)[^\"]*\"/\1$month\2$V\"/" \
    u8ident_c.3
  git --no-pager diff --stat

  # as CI: equal timestamps, so make uses the committed tables and does not
  # regenerate them from the Unicode data files
  git ls-files -z | xargs -0 touch -c -t 202001010000
  [ -f Makefile ] || { autoreconf -fi && ./configure; }
  make -j"$(nproc)"
  make -j"$(nproc)" check || die "make check failed, see test-suite.log"

  git commit -q -a -m "Release $V"
  git tag -s "$V" -m "Release $V"
  git --no-pager log --oneline -1
  # the tarball version comes from git-version-gen: configure again at the tag
  rm -f .version
  autoreconf -fi
  ./configure
  make distcheck ||
    die "make distcheck failed. Undo: git tag -d $V && git reset --hard HEAD^"
  [ -f "libu8ident-$V.tar.xz" ] || die "no libu8ident-$V.tar.xz"
  echo "Next: ./do_release.sh publish $V"
}

publish() {
  git rev-parse -q --verify "refs/tags/$V" >/dev/null ||
    die "no tag $V, run prepare first"
  git tag -v "$V" >/dev/null 2>&1 || die "tag $V is not signed"
  printf 'Push master and tag %s to origin? [y/N] ' "$V"
  read -r ok
  [ "$ok" = y ] || die "not pushed"
  git push origin master "$V"

  echo "Waiting for the CI run of $V"
  run=
  for _ in $(seq 30); do
    run=$(gh run list --workflow ci.yml --branch "$V" --limit 1 \
            --json databaseId -q '.[0].databaseId')
    [ -n "$run" ] && break
    sleep 10
  done
  [ -n "$run" ] || die "no CI run for $V"
  # other matrix jobs may fail, the release needs only the tarball
  gh run watch "$run" || true

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  tarball=libu8ident-$V.tar.xz
  gh release download "$V" -p "$tarball" -D "$tmp" ||
    die "CI uploaded no $tarball"
  gpg --armor --detach-sign "$tmp/$tarball"
  gpg --verify "$tmp/$tarball.asc" "$tmp/$tarball"
  gh release upload "$V" "$tmp/$tarball.asc"

  cat <<EOF
Released $V: https://github.com/rurban/libu8ident/releases/tag/$V
Next:
- NEWS: add "libu8ident <next> - unreleased"
- fedora: rpmbuild -bs fedora/libu8ident.spec, mock, upload spec and
  SRPM to the release, rebuild copr rurban/libu8ident
- debian: debian/changelog $V-1, sbuild, lintian, dput mentors
EOF
}

case "$cmd" in
  prepare) shift 2; prepare "$@" ;;
  publish) publish ;;
  *) usage ;;
esac
