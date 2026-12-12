# Installation

Every [release](https://github.com/D3anDark/rbw/releases) has packages for
Debian, Fedora and Arch, static Linux binaries and macOS builds, with a
`SHA256SUMS` file. You also need
[`pinentry`](https://www.gnupg.org/related_software/pinentry/index.en.html)
for password prompts, and `secret-tool` (libsecret) to keep the key in the
system keyring with `lock_timeout = 0`.

The packages are named `rbw` and replace the `rbw` package of your
distribution, which builds the upstream version.

| System | Install |
| --- | --- |
| Debian, Ubuntu | `sudo apt install ./rbw_<version>_amd64.deb` |
| Fedora | `sudo dnf install ./rbw-<version>.x86_64.rpm` |
| Arch Linux | `sudo pacman -U rbw-<version>-x86_64.pkg.tar.zst` |
| Other Linux (x86_64) | Unpack `rbw_<version>_linux_x86_64_static.tar.gz` and put `rbw` and `rbw-agent` on your `PATH`. Shell completions are in `completion/`. |
| macOS | See below. |
| Windows | Use the Linux build inside WSL. |
| From source | `cargo install --locked --git https://github.com/D3anDark/rbw rbw` |

**macOS:** download `rbw_<version>_aarch64-apple-darwin.tar.gz` (Apple
Silicon) or `rbw_<version>_x86_64-apple-darwin.tar.gz` (Intel) and put `rbw`
and `rbw-agent` on your `PATH`. The binaries are not signed, so remove the
quarantine flag first, and use the macOS pinentry:

```sh
xattr -d com.apple.quarantine rbw rbw-agent
brew install pinentry-mac
rbw config set pinentry pinentry-mac
```

The system keyring is not supported on macOS.

**Upgrading:** a new `rbw` replaces an agent left running by an older
version on its next command, then unlocks again (from the keyring with
`lock_timeout = 0`, otherwise with the master password).
