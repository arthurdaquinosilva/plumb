# plumb

A terminal UI that follows a connection to an address through every layer, and explains what it finds. To plumb is to
measure depth, and to understand fully. It answers one question:

> What happens between me and this address, and why is it slow or broken?

Sibling of pulse (../pulse, system monitor), harbor (../harbor, Docker), grove (../grove, git) and quarry (../quarry,
databases), built on tuikit (../tuikit). It must look and behave like them: follow tuikit's DESIGN.md, and put shared UI
changes in tuikit, not here.

**Status (2026-12-15): nothing is built yet.** The scope below was proposed and liked in outline; the name, the layout
and the order are proposals. Start by writing a short plan for 0.1 and agreeing on it with the user. Keep this file true
as the code appears: replace plans with facts, and delete this paragraph.

## Who it is for

The user is a software engineer studying low-level programming and networking, and wants polished, professional tools
that teach. Their course is ../programming-material/networking_and_http_mastery.html: read it for what to explain and in
which order, and never change it from here. Sections below refer to it.

The user must be able to maintain plumb without Claude: plain code, few dependencies, steps written down, small commits.

## 0.1: one address, layer by layer

`plumb example.com` (also a URL, `host:port`, or an IP) opens the UI. Each layer is a card: what was measured, whether
it is fine, and a sentence saying why.

| Layer | What it shows | Course |
|---|---|---|
| Local | interface, source address, gateway, MTU, the route chosen | §1–2 |
| DNS | the system resolver's answer; the delegation walk from the root; TTLs; NXDOMAIN or NODATA | §7 |
| Path | a live traceroute: delay and loss per hop | §2.7 |
| TCP | IPv4 and IPv6 side by side; connected, refused, timed out or unreachable; handshake time | §2.9, §3–5 |
| TLS | version, cipher, ALPN, the certificate chain, what is wrong with it | §8 |
| HTTP | status, redirects, version, proxy or CDN signs, time per phase | §9–12 |

Also in 0.1:

- `plumb why example.com`: the same verdict without the UI. As `harbor why`, it exits 0 when nothing is wrong, 1 when
  something is, 2 when it cannot tell.
- `--demo`: made-up targets, healthy and broken, behind the tests and screenshots.
- A Learn view, in the order of the course.
- `--version`, a man page, and bash, zsh and fish completions.

Later, not in 0.1: this machine's connections and listening ports; `doctor`; record and replay; HTTP/3; path MTU
discovery; load on the path (bufferbloat).

Not planned: packet capture (needs root, and Wireshark exists), scanning ports or networks, and being an HTTP client
(../http-term sends requests; pulse shows how much traffic there is).

## Rules

- **Say only what was measured.** "Cannot tell" is an answer. Known traps:
  - A hop that does not answer, or loses probes while later hops do not, is usually limiting its ICMP replies, not
    losing traffic. Only loss that continues to the target counts.
  - A timeout (dropped), a refusal (RST) and "unreachable" (ICMP) have different causes: never merge them.
  - No ICMP answer from the target does not mean it is down: TCP decides.
  - The reply path may differ from the path shown, and probes may take several paths (ECMP).
  - The system resolver, the walk from the root, and DNS over HTTPS can disagree for good reasons (split DNS, VPN,
    caches, /etc/hosts).
  - A VPN, a proxy or a captive portal changes every layer below: look for one before blaming anything else.
- **Probe only the address the user gave**, and what reaching it requires (resolvers, name servers, hops, redirects).
  Low rates, a limit on everything, and no scanning. The README says exactly what is sent, and to whom.
- Every network operation has a timeout and can be cancelled. The UI never waits for the network.
- **No root.** A layer that cannot be read without it says so and how to get it; the others still work.
- Everything from the network (names, TXT records, certificates, headers, banners) is hostile: sanitize it before it is
  drawn, limit its size, and fuzz every parser. harbor's `sanitize` (../harbor/internal/ui) is the model; consider
  moving it to tuikit instead of copying it.
- Certificates: to explain a bad one, the handshake has to complete without verification. Verify separately and report
  it, and send no request over a connection that did not verify.
- Never show or record credentials: userinfo in URLs, cookies, `Authorization`.

## What the systems allow without root

Checked on 2026-12-15 with small programs, on macOS 27 and in an Alpine container on Linux:

- **macOS traceroute**: an ICMP datagram socket (`SOCK_DGRAM`, `IPPROTO_ICMP`) with a growing `IP_TTL` receives the
  routers' "time exceeded" with an ordinary read. The data read starts with the IP header.
- **Linux traceroute**: the same socket sends echoes, and its replies come without an IP header, but "time exceeded"
  does not arrive with an ordinary read. Use UDP with `IP_RECVERR` and read `MSG_ERRQUEUE`: this worked as `nobody`.
  ICMP datagram sockets also depend on `net.ipv4.ping_group_range`, so do not count on them.
- **TCP details**: macOS has `TCP_CONNECTION_INFO` (tcp.h: smoothed RTT, congestion window, retransmits), not tried yet;
  Linux has `TCP_INFO`. Both are for plumb's own sockets.

Not checked: IPv6 for any of this, and real Linux hardware.

**Never judge the path from inside colima or Docker Desktop.** Their NAT answers in place of the internet: 1.1.1.1
appeared to be 2 hops away. Use them for parsers, sockets and the test network below, not for real paths.

## Proposed layout

As in pulse and harbor. The boundary that matters: probes read, `explain` judges, `ui` draws.

- `cmd/plumb`: flags, `why`, completions.
- `internal/probe`: one package per layer, or one file each; a `Source` interface in front, with Live and Demo behind.
  OS differences live in `_darwin.go` and `_linux.go` files.
- `internal/dns`: messages and the delegation walk. Decide first between writing the wire format (educational, and the
  course explains it) and `golang.org/x/net/dns/dnsmessage`.
- `internal/explain`: measurements into verdicts and sentences. No UI code and no network, so it can be tested with
  tables of cases.
- `internal/ui`: views from tuikit. `theme.go` says what each colour means.

Go as in harbor (`go 1.26.0`, toolchain 1.27.5), no cgo if it can be avoided: then both macOS builds and the Linux ones
come from any machine, and the macOS version trouble pulse had (its Makefile, `MACOS_MIN`) does not arise.

## Testing

- Unit tests never touch the internet. Use local listeners: one that refuses, one that never answers, TLS servers with
  expired, wrong-name and self-signed certificates, DNS servers with canned answers.
- For paths and faults, build a small network in containers (a few routers as network namespaces, `tc netem` for delay
  and loss), with names starting with `plumb-`. Tests against it are opt-in, as harbor's `HARBOR_LIVE`.
- Real internet checks are run by hand, against few well-known addresses, gently.
- Every view fills every size from 70×20 to 220×60 in every theme (tuikit's `frametest`), and mono stays readable.

## Working here

- Copy what works from harbor: the Makefile (`check`, `race`, `fuzz`, `frames`, `screenshots`, `dist`, `tap`), CI,
  `.github/workflows/release.yml`, `scripts/` (notes, formula, tap) and the *Releasing* section of CONTRIBUTING.md.
- `make check` before committing, once it exists; look at `make frames` and `make screenshots` after visual changes.
- A new flag goes in the man page and all three completions; a new key in the help and the palette.
- For changes to tuikit and plumb together, use a local `go.work` (ignored by git), and check with `GOWORK=off`.
- Commits use the no-reply address of the global git config. Publishing (a public repo, a release, the tap) needs the
  user's yes each time.
- Docker here is colima, shared with the user's own containers (`course-devops-*`, `quarry-*`): touch only containers
  whose names start with `plumb-`, and never prune.
