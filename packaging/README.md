# Packaging

- `nfpm.yaml` builds `deb`, `rpm` and `archlinux` packages from `target/release/oxguard` (see `.github/workflows/release.yml`).
- `arch/PKGBUILD` builds from a release tag for AUR users.
- `oxguard.service` is the systemd unit (`/usr/lib/systemd/system`).
- `fail2ban.local` is installed as `/etc/oxguard/fail2ban.local` and keeps oxguard's database in `/var/lib/oxguard`.

Local build for the host architecture:

```sh
cargo build --release --locked
VERSION=0.1.0 ARCH=amd64 nfpm package -p deb -f packaging/nfpm.yaml -t dist/
```

## PGO build (optional, about 25% faster)

```sh
rustup component add llvm-tools-preview   # or use llvm-profdata from your distribution
RUSTFLAGS="-Cprofile-generate=/tmp/pgo-data" cargo build --release
target/release/oxguard -c config regex sshd crates/oxguard-core/tests/data/logs/sshd   # repeat with a large log
llvm-profdata merge -o /tmp/pgo.profdata /tmp/pgo-data
RUSTFLAGS="-Cprofile-use=/tmp/pgo.profdata" cargo build --release
```

The release workflow does not use PGO because the profile must match the compiler version.
