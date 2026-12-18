# Changelog

All notable changes to plumb. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/); below v1, minor versions may break the recording format.

## [Unreleased]

## [0.3.0] - 2026-12-18

### Added
- `-4` and `-6` use only IPv4, or only IPv6, addresses: the path, the connections, TLS and HTTP, redirects included,
  while the name is still looked up in full. The header says "IPv4 only", and a name without that kind of address
  says so instead of being tried. Without them plumb chooses as a browser would, usually IPv6.

## [0.2.0] - 2026-12-16

### Added
- `--cards filled` (or `cards = "filled"` in the settings) draws each card on a background barely off the terminal's,
  instead of a border, as in the sibling tools. Bordered stays the default.

### Fixed
- In a terminal so short that a layer card had room for its headline but not one line of its explanation, plumb
  crashed. At the smallest size with filled cards, the overview leaves out "What's happening" to keep all six layers.

## [0.1.4] - 2026-12-16

### Changed
- Learn no longer points to sections of a networking course that only plumb's author has.

## [0.1.3] - 2026-12-16

### Changed
- The logo runs from the theme's amber to its orange, soft like the sibling tools' logos, instead of ember red.

## [0.1.2] - 2026-12-16

### Changed
- The logo glows like an ember and cools to a dark orange, from left to right, instead of brass.

## [0.1.1] - 2026-12-15

### Changed
- The logo is brass, amber with a touch of orange, instead of purple through hot pink to orange: quieter, and
  unlike the sibling tools' logos.

### Fixed
- On Linux, a routing answer from the kernel whose length covered only its header made plumb crash instead of
  reporting the error. Found by fuzzing; the input is kept as a test.

## [0.1.0] - 2026-12-15

### Added
- The UI: follow an address (a name, an IP, host:port or a URL) through six layers, Local, DNS, Path, TCP, TLS and
  HTTP, each with what was measured, whether it is fine, and a sentence saying why. Views: Overview, Path, Names,
  Machine and Learn; details of each layer; rewind through the past half hour; a command palette.
- DNS: the system resolver's answer and the delegation walk from the root servers, with plumb's own wire format.
  Optionally, a DNS over HTTPS server to compare with.
- A live traceroute without root, on macOS and Linux, for IPv4 and IPv6, with loss attributed only where it reaches
  the target; the path MTU; and the delay while downloading (bufferbloat), after asking.
- TCP to IPv4 and IPv6 side by side, telling refused, dropped and unreachable apart; TLS with the whole certificate
  chain and what is wrong with it; HTTP with redirects, phases, signs of a CDN, and whether QUIC gets through.
- This machine's listening ports and connections, and who can reach each port.
- `plumb why`, which exits 0, 1 or 2; `plumb doctor`; `plumb record` and `plumb replay`; `plumb config`;
  completions for bash, zsh and fish; a man page; `--demo` with fourteen made-up targets.

### Security
- Everything from the network is cleaned before it is drawn, and every parser is fuzzed. Logins in URLs, cookies and
  `Authorization` headers are never sent, shown or recorded. Nothing is sent over a connection whose certificate does
  not verify, and redirects from public to private addresses are refused.
