#!/bin/bash
# ./releaser.sh - update the Fedora and Debian packages of libu8ident after a release
#
# SYNOPSIS
#   ./releaser.sh [options] [VERSION]
#   ./releaser.sh -h|--help
#
# VERSION defaults to the newest git tag. The GitHub release VERSION and its
# tag must exist, unless -n is given. The packages are never downgraded: it
# stops when the spec or the Debian changelog is newer than VERSION.
#
# The project specifics are in the configuration block below the
# documentation; the same script is used for syck, rcc and libu8ident.
#
# OPTIONS
#   -n, --no-publish  build and test only: no copr, koji, GitHub or mentors
#                     uploads
#   --mock            also build the SRPM in mock, fedora-rawhide-x86_64
#   --koji            also do koji scratch builds for rawhide and the newest fNN
#   --mentors         sign the Debian source-only upload with debsign and
#                     upload it to mentors.debian.net
#   --fedora-only     skip the Debian part
#   --debian-only     skip the Fedora part
#   -h, --help        this text
#
# WHAT IT DOES
#   Fedora, in fedora/:
#     1. bumps libu8ident.spec to VERSION-1 with rpmdev-bumpspec when the
#        spec has an older version
#     2. downloads the sources with spectool, and runs %prep: it stops when a
#        patch does not apply anymore, because it is upstream now
#     3. builds the SRPM; with --mock also the RPMs in mock
#     4. unless -n: koji scratch builds (--koji), a copr build in
#        rurban/libu8ident (created when missing), and uploads libu8ident.spec
#        and the SRPM to the GitHub release VERSION
#   Debian, in a debian:sid container, from debian/:
#     1. bumps debian/changelog to VERSION-1 with dch when it is older
#     2. takes the release tarball libu8ident-VERSION.tar.xz as orig tarball
#     3. builds the source and binary packages, runs lintian, and
#        autopkgtest when there are debian/tests
#     4. copies the results and logs to debian-out/ (not in git), and stops
#        on lintian errors or test failures
#     5. with --mentors and without -n: debsign the _source.changes and
#        upload it to mentors.debian.net with HTTPS PUT, as dput does
#
# RELEASING THE NEXT VERSION
#   1. Release upstream as usual: update NEWS, commit, tag VERSION and push,
#      and create the GitHub release VERSION with libu8ident-VERSION.tar.xz
#      (make dist).
#   2. Drop the package workarounds which are upstream now: the PatchN lines
#      and %install fixups of fedora/libu8ident.spec, and debian/patches/.
#      Check with
#        ./releaser.sh -n
#      which bumps both changelogs and builds and tests everything, without
#      publishing. Fix and repeat until it passes.
#   3. Review and commit the bumped fedora/libu8ident.spec and
#      debian/changelog (edit the "Update to"/"New upstream release" entries
#      if needed). With new or removed library symbols update
#      debian/libu8ident2.symbols and debian/libu8ident-c2.symbols from the
#      dpkg-gensymbols diff in debian-out/build.log.
#   4. Publish:
#        ./releaser.sh --koji --mentors
#      Fedora: the copr build, koji scratch builds and the GitHub uploads;
#      the review request is rhbz#2606612. Once the package is in Fedora,
#      import the SRPM with
#        fedpkg clone libu8ident && cd libu8ident
#        fedpkg import ../libu8ident-*.src.rpm && fedpkg push && fedpkg build
#      (and for each fNN branch)
#      Debian: the source is on mentors.debian.net; ask a sponsor to upload
#      it. The first upload needs an ITP bug, closed in the changelog.
#   5. Commit and push fedora/ and debian/.
#
# REQUIREMENTS
#   Runs on Fedora only, and stops elsewhere. It needs git, curl, rpmbuild,
#   spectool, rpmdev-bumpspec and rpmdev-vercmp (rpmdevtools), copr-cli,
#   gh, koji with a kerberos ticket (fkinit) for --koji, sudo podman for
#   the Debian container, and debsign (devscripts) with DEBSIGN_KEYID in
#   ~/.devscripts for --mentors. The key must be registered on
#   mentors.debian.net.
set -euo pipefail

### project configuration
name=libu8ident
repo=rurban/libu8ident
tag_prefix=                 # the git tag of VERSION is $tag_prefix$VERSION
fedora_dir=fedora           # with $name.spec
debian_dir=debian
deb_out=debian-out
deb_suffix=                 # the orig tarball is not repacked: VERSION-1
# where the spec and SRPM go: "upstream", the GitHub release of the tag, or
# "prerelease", fedora-VERSION-RELEASE, for immutable upstream releases
fedora_gh_release=upstream
copr_chroots="fedora-45-x86_64 fedora-45-aarch64 fedora-rawhide-x86_64 fedora-rawhide-aarch64"

# Fedora: adjust the spec after the version bump
fedora_prepare() { :; }
# Debian: download the upstream sources into the work directory $1
debian_fetch() {
    curl -sfL -o "$1/${name}_$version.orig.tar.xz" \
        "https://github.com/$repo/releases/download/$tag/$name-$version.tar.xz"
}
# Debian: shell code run in /work of the container, which unpacks the orig
# tarball to /work/src
debian_unpack() {
    echo "mkdir src && tar xf ${name}_$version.orig.tar.xz -C src --strip-components=1"
}

### end of the project configuration. The code below is the same in syck,
### rcc, smart (pkg/releaser.sh) and libu8ident (releaser.sh):
### change it in all four.
die() { echo "releaser: $*" >&2; exit 1; }
log() { echo "==> $*"; }

publish=1 mock=0 koji=0 mentors=0 do_fedora=1 do_debian=1 version=
while [ $# -gt 0 ]; do
    case $1 in
        -n|--no-publish) publish=0 ;;
        --mock) mock=1 ;;
        --koji) koji=1 ;;
        --mentors) mentors=1 ;;
        --fedora-only) do_debian=0 ;;
        --debian-only) do_fedora=0 ;;
        -h|--help) sed -n '2,/^set -e/{/^set -e/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
        -*) die "unknown option $1" ;;
        *) version=$1 ;;
    esac
    shift
done

# shellcheck source=/dev/null
[ -r /etc/os-release ] && . /etc/os-release
[ "${ID:-}" = fedora ] || die "this script runs on Fedora only (found ${ID:-unknown})"

top=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$top"

need() { for t; do command -v "$t" >/dev/null || die "$t not found"; done; }
need git curl rpmdev-vercmp
[ -n "$version" ] || version=$(git describe --tags --abbrev=0 | sed "s/^$tag_prefix//")
[ -n "$version" ] || die "no version, and no git tag"
tag=$tag_prefix$version
packager="Reini Urban <reini.urban@gmail.com>"
if [ $publish = 1 ]; then
    need gh
    gh release view "$tag" --repo "$repo" >/dev/null 2>&1 || die "no GitHub release $tag"
fi

# newer VERSION-RELEASE strings: rpmdev-vercmp exits 0 equal, 11 first newer, 12 second newer
vercmp() { local r=0; rpmdev-vercmp "$1" "$2" >/dev/null || r=$?; echo $r; }

fedora() {
    need rpmbuild rpmspec spectool rpmdev-bumpspec copr-cli
    local d=$fedora_dir spec=$fedora_dir/$name.spec cur rel srpm
    cur=$(rpmspec -q --srpm --qf '%{version}' "$spec")
    case $(vercmp "$cur" "$version") in
        12) log "fedora: $cur -> $version"
            rpmdev-bumpspec -n "$version" -u "$packager" -c "Update to $version" "$spec"
            sed -i 's/^Release:\( *\)[0-9]*%{?dist}/Release:\11%{?dist}/' "$spec" ;;
        11) die "fedora: $spec is at $cur, newer than $version" ;;
    esac
    fedora_prepare "$spec"
    local s f
    # spectool keeps a source that is there: drop the downloaded ones, which
    # may be stale, so that the SRPM has the published files
    for s in $(spectool -l "$spec" | sed -n 's/^[^:]*: *\(https\{0,1\}:\/\/\)/\1/p'); do
        rm -f "$d/${s##*/}"
    done
    (cd "$d" && spectool -g -C . "$name.spec" >/dev/null)
    # spectool exits 0 when a download fails
    for s in $(spectool -l "$spec" | sed 's/^[^:]*: *//'); do
        f=${s##*/}
        [ -f "$d/$f" ] || die "fedora: $f is missing, download of $s failed"
    done
    # fail early when a patch is applied upstream now
    rpmbuild -bp --nodeps --define "_sourcedir $top/$d" \
        --define "_builddir $(mktemp -d)" "$spec" >/dev/null ||
        die "fedora: %prep fails, drop the patches applied upstream in $spec"
    rm -f "$d/$name"-*.src.rpm
    rpmbuild -bs --define "_sourcedir $top/$d" --define "_srcrpmdir $top/$d" "$spec"
    srpm=$(ls "$d/$name-$version"-*.src.rpm)
    if [ $mock = 1 ]; then
        log "fedora: mock"
        sudo mock -r fedora-rawhide-x86_64 --resultdir="$top/$d/fedora-rawhide-x86_64" "$srpm"
    fi
    [ $publish = 1 ] || { log "fedora: built $srpm, not published"; return 0; }
    if [ $koji = 1 ]; then
        need koji
        local f=() t
        # rawhide and the two newest branches
        mapfile -t f < <(koji list-targets --quiet | awk '{print $1}' | grep -E '^f[0-9]+$' | sort -V | tail -2)
        log "fedora: koji scratch builds rawhide ${f[*]}"
        for t in rawhide "${f[@]}"; do koji build --scratch --nowait "$t" "$srpm"; done
    fi
    local owner=${repo%/*}
    if ! copr-cli list "$owner" 2>/dev/null | grep -qx "Name: $name"; then
        log "fedora: create copr $owner/$name"
        local c chroots=()
        for c in $copr_chroots; do chroots+=(--chroot "$c"); done
        copr-cli create "$name" "${chroots[@]}" \
            --description "$name: https://github.com/$repo" \
            --instructions "dnf copr enable $owner/$name"
    fi
    log "fedora: copr $owner/$name"
    copr-cli build --nowait "$name" "$srpm"
    local gh_tag=$tag
    if [ "$fedora_gh_release" = prerelease ] ||
       [ "$(gh api "repos/$repo/releases/tags/$tag" --jq .immutable)" = true ]; then
        # an immutable upstream release: one pre-release per package release
        rel=$(rpmspec -q --srpm --qf '%{release}' "$spec" | sed 's/\..*//')
        gh_tag=fedora-$version-$rel
        if ! gh release view "$gh_tag" --repo "$repo" >/dev/null 2>&1; then
            # with the files: an immutable release takes no uploads once published
            log "fedora: GitHub pre-release $gh_tag"
            gh release create "$gh_tag" "$spec" "$srpm" --repo "$repo" --prerelease \
                --target "$(git rev-parse "$tag^{commit}")" \
                --title "Fedora package $name $version-$rel" \
                --notes "Fedora spec and SRPM of $name $version-$rel. Copr: dnf copr enable $owner/$name"
            return 0
        fi
    fi
    log "fedora: GitHub release $gh_tag"
    gh release upload "$gh_tag" "$spec" "$srpm" --repo "$repo" --clobber
}

debian() {
    need podman
    local out=$top/$deb_out debver=$version$deb_suffix-1 cur work
    cur=$(sed -n "1s/^$name (\([^)]*\)).*/\1/p" "$debian_dir/changelog")
    work=$(mktemp -d)
    mkdir -p "$out"
    rm -f "$out/${name}"_* "$out"/*.deb "$out"/*.log
    cp -r "$debian_dir" "$work/debian"
    debian_fetch "$work"
    {
        cat <<EOF
set -euo pipefail
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \\
  build-essential devscripts equivs lintian autopkgtest >/dev/null
cd /work
if dpkg --compare-versions "$cur" gt "$debver"; then
  echo "releaser: $debian_dir/changelog is at $cur, newer than $debver" >&2; exit 1
elif [ "$cur" != "$debver" ]; then
  DEBFULLNAME="Reini Urban" DEBEMAIL=reini.urban@gmail.com \\
    dch -c debian/changelog -v "$debver" -D unstable "New upstream release."
fi
EOF
        debian_unpack
        cat <<'EOF'
cp -r debian src/debian
cd src
mk-build-deps -i -r -t "apt-get -y -qq --no-install-recommends" debian/control >/dev/null
dpkg-buildpackage -us -uc -j$(nproc)
# the source-only upload for mentors and the sponsor
dpkg-genchanges -S -O../$(dpkg-parsechangelog -S Source)_$(dpkg-parsechangelog -S Version)_source.changes
cd ..
changes=$(ls ./*_$(dpkg --print-architecture).changes)
lintian -EviIL +pedantic --profile debian "$changes" | tee lintian.log
if [ -d src/debian/tests ]; then
  autopkgtest "$changes" -- null | tee autopkgtest.log
else
  echo "no autopkgtests" > autopkgtest.log
fi
EOF
    } > "$work/build.sh"
    log "debian: build $debver in debian:sid"
    sudo podman run --rm -v "$work:/work:Z" docker.io/library/debian:sid \
        bash /work/build.sh 2>&1 | tee "$out/build.log"
    sudo chown -R "$(id -u):$(id -g)" "$work"
    cp "$work/src/debian/changelog" "$debian_dir/changelog"
    cp "$work"/*.deb "$work"/*.log "$out"/
    find "$work" -maxdepth 1 -name "${name}_*" ! -name '*.deb' -exec cp -t "$out" {} +
    rm -rf "$work"
    ! grep -qE '^E:' "$out/lintian.log" || die "debian: lintian errors, see $out/lintian.log"
    ! grep -qE 'FAIL' "$out/autopkgtest.log" || die "debian: autopkgtest failed, see $out/autopkgtest.log"
    if [ $mentors = 1 ] && [ $publish = 1 ]; then
        need debsign
        local ch f
        ch=$(ls "$out/${name}"_*_source.changes)
        log "debian: sign $ch"
        debsign "$ch"
        # dput's https method: a PUT of each file, the .changes last. Fedora
        # has no dput.
        log "debian: upload to mentors.debian.net"
        for f in $(sed -n '/^Files:/,/^[^ ]/s/^ [0-9a-f]\{32\} [0-9]* [^ ]* [^ ]* //p' "$ch") \
                 "${ch##*/}"; do
            curl -sSf -T "$out/$f" "https://mentors.debian.net/upload/$f" ||
                die "debian: upload of $f failed"
        done
    fi
    log "debian: results in $out"
}

[ $do_fedora = 0 ] || fedora
[ $do_debian = 0 ] || debian
log "done: $version"
