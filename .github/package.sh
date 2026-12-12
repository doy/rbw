#!/bin/sh
# Packages the static Linux build: package.sh deb|rpm|arch <dir> <out>
# <dir> holds rbw, rbw-agent, completion/{bash,zsh,fish}, README.md, LICENSE
# and VERSION ("<base> <yyyymmdd> <short sha>", or "<base> release -" for a
# release, from version.sh). Installs the package it
# built and checks that it works.
set -eu
kind=$1 src=$(cd "$2" && pwd) out=$(mkdir -p "$3" && cd "$3" && pwd)
read -r base date sha < "$src/VERSION"
desc='Unofficial Bitwarden CLI (fork with TUI, MCP server and keyring unlock)'

case $kind in
deb)
    v=$base+git$date.$sha-1
    [ "$date" = release ] && v=$base-1
    r=$(mktemp -d)
    install -Dm755 "$src/rbw" "$r/usr/bin/rbw"
    install -Dm755 "$src/rbw-agent" "$r/usr/bin/rbw-agent"
    install -Dm644 "$src/completion/bash" "$r/usr/share/bash-completion/completions/rbw"
    install -Dm644 "$src/completion/zsh" "$r/usr/share/zsh/vendor-completions/_rbw"
    install -Dm644 "$src/completion/fish" "$r/usr/share/fish/vendor_completions.d/rbw.fish"
    install -Dm644 "$src/README.md" "$r/usr/share/doc/rbw/README.md"
    install -Dm644 "$src/LICENSE" "$r/usr/share/doc/rbw/copyright"
    mkdir -p "$r/DEBIAN"
    cat > "$r/DEBIAN/control" <<EOF
Package: rbw
Version: $v
Architecture: amd64
Maintainer: D3anDark <d3andark@proton.me>
Depends: pinentry-curses | pinentry
Recommends: libsecret-tools
Section: utils
Priority: optional
Homepage: https://github.com/D3anDark/rbw
Installed-Size: $(du -sk "$r/usr" | cut -f1)
Description: $desc
 rbw is an unofficial command line client for Bitwarden and vaultwarden,
 with a background agent that keeps the vault unlocked.
EOF
    pkg=$out/rbw_${v}_amd64.deb
    dpkg-deb --root-owner-group -Zxz --build "$r" "$pkg" >/dev/null
    apt-get update -qq >/dev/null
    apt-get install -y -qq "$pkg" >/dev/null
    zsh=/usr/share/zsh/vendor-completions
    ;;
rpm)
    rpmver=$base^${date}git$sha
    [ "$date" = release ] && rpmver=$base
    dnf -q -y install rpm-build >/dev/null
    top=$(mktemp -d)
    mkdir -p "$top/SPECS"
    cat > "$top/SPECS/rbw.spec" <<EOF
%global debug_package %{nil}
%global __strip /bin/true
Name: rbw
Version: $rpmver
Release: 1
Summary: $desc
License: MIT
URL: https://github.com/D3anDark/rbw
Requires: pinentry
Recommends: libsecret
ExclusiveArch: x86_64
%description
rbw is an unofficial command line client for Bitwarden and vaultwarden,
with a background agent that keeps the vault unlocked.
%install
install -Dm755 $src/rbw %{buildroot}%{_bindir}/rbw
install -Dm755 $src/rbw-agent %{buildroot}%{_bindir}/rbw-agent
install -Dm644 $src/completion/bash %{buildroot}%{_datadir}/bash-completion/completions/rbw
install -Dm644 $src/completion/zsh %{buildroot}%{_datadir}/zsh/site-functions/_rbw
install -Dm644 $src/completion/fish %{buildroot}%{_datadir}/fish/vendor_completions.d/rbw.fish
install -Dm644 $src/README.md %{buildroot}%{_docdir}/rbw/README.md
install -Dm644 $src/LICENSE %{buildroot}%{_licensedir}/rbw/LICENSE
%files
%{_bindir}/rbw
%{_bindir}/rbw-agent
%{_datadir}/bash-completion/completions/rbw
%{_datadir}/zsh/site-functions/_rbw
%{_datadir}/fish/vendor_completions.d/rbw.fish
%doc %{_docdir}/rbw/README.md
%license %{_licensedir}/rbw/LICENSE
EOF
    rpmbuild -bb --quiet --define "_topdir $top" "$top/SPECS/rbw.spec"
    cp "$top"/RPMS/x86_64/rbw-*.rpm "$out/"
    dnf -q -y install "$top"/RPMS/x86_64/rbw-*.rpm >/dev/null
    zsh=/usr/share/zsh/site-functions
    ;;
arch)
    archver=$base.r$date.g$sha
    [ "$date" = release ] && archver=$base
    pacman -Sy --noconfirm --needed -q fakeroot binutils >/dev/null
    id builder >/dev/null 2>&1 || useradd -m builder
    b=$(mktemp -d)
    cp -r "$src" "$b/files"
    cat > "$b/PKGBUILD" <<EOF
pkgname=rbw
pkgver=$archver
pkgrel=1
pkgdesc='$desc'
arch=(x86_64)
url='https://github.com/D3anDark/rbw'
license=(MIT)
depends=(pinentry)
optdepends=('libsecret: keep the key in the system keyring with lock_timeout 0')
options=(!strip !debug)
package() {
  f="\$startdir/files"
  install -Dm755 "\$f/rbw" "\$pkgdir/usr/bin/rbw"
  install -Dm755 "\$f/rbw-agent" "\$pkgdir/usr/bin/rbw-agent"
  install -Dm644 "\$f/completion/bash" "\$pkgdir/usr/share/bash-completion/completions/rbw"
  install -Dm644 "\$f/completion/zsh" "\$pkgdir/usr/share/zsh/site-functions/_rbw"
  install -Dm644 "\$f/completion/fish" "\$pkgdir/usr/share/fish/vendor_completions.d/rbw.fish"
  install -Dm644 "\$f/README.md" "\$pkgdir/usr/share/doc/rbw/README.md"
  install -Dm644 "\$f/LICENSE" "\$pkgdir/usr/share/licenses/rbw/LICENSE"
}
EOF
    chown -R builder "$b"
    (cd "$b" && su builder -c 'makepkg -f --nodeps >/dev/null')
    cp "$b"/rbw-*.pkg.tar.zst "$out/"
    pacman -U --noconfirm "$b"/rbw-*.pkg.tar.zst >/dev/null
    zsh=/usr/share/zsh/site-functions
    ;;
*)
    echo "usage: package.sh deb|rpm|arch <dir> <out>" >&2
    exit 2
    ;;
esac

# the installed package works: binaries on PATH, completions in place, the
# client starts the agent and talks to it
test -x /usr/bin/rbw && test -x /usr/bin/rbw-agent
test -s /usr/share/bash-completion/completions/rbw
test -s /usr/share/fish/vendor_completions.d/rbw.fish
test -s "$zsh/_rbw"
rbw --version
export HOME=$(mktemp -d) XDG_RUNTIME_DIR=$(mktemp -d)
rbw config set email ci@example.com
rbw config show | grep -q ci@example.com
rbw config set lock_timeout 0
# not logged in, so this fails, but only after starting the agent
if rbw unlocked; then exit 1; fi
rbw stop-agent
echo "$kind package ok"
