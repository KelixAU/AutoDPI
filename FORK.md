# AutoDPI, ECH fork (unofficial)

This is an unofficial fork of [AutoDPI](https://github.com/Shuushi0/AutoDPI) by Shuushi0.
It carries the ECH engine from [PR #8](https://github.com/Shuushi0/AutoDPI/pull/8), released
here so it can be installed and updated before that pull request is merged upstream.

It is not affiliated with, endorsed by or supported by the upstream author. Please do not
report problems with this build upstream: open an issue here instead.

## What this fork changes

The ECH engine and its Settings switch (`internal/ech`, `internal/daemon/ech.go`, the
sing-box rule that sends TLS to it, `internal/ui`), from PR #8, plus these fork changes:

- `internal/update/update.go`: releases are read from `KelixAU/AutoDPI`
- `internal/update/key.go`: the release signature key is this fork's own
- `internal/version/version.go`, `macos-app/Info.plist`: this fork's version number
- `README.md`: the notice at the top
- `FORK.md`, `scripts/fork-release.sh`: this file and the fork's release helper

Everything else is upstream's, unmodified.

## Releases and updates

Releases are built from the `release/ech` branch, which is upstream `main` plus the ECH
branch. They are numbered `<upstream version, one patch on>-ech.<n>`, so they sort above the
upstream release they are built from. The app's updater reads releases from this repository
and refuses anything not signed with this fork's key: upstream's releases do not replace
this build, and this build does not update itself from upstream.

To make a release, run `scripts/fork-release.sh` on a Mac with the signing key; it brings in
upstream, numbers the release, builds it, signs it and prints the one command that publishes
it.

## Licence

GNU General Public License v3.0 or later, as upstream. See `LICENSE` and `THIRD_PARTY.md`.
