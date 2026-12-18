# plumb

A terminal UI that follows a connection to an address through every layer, and explains what it finds. To plumb is to
measure depth, and to understand fully. It answers one question:

> What happens between me and this address, and why is it slow or broken?

Sibling of pulse (../pulse, system monitor), harbor (../harbor, Docker), grove (../grove, git) and quarry (../quarry,
databases), built on tuikit (../tuikit). It must look and behave like them: follow tuikit's DESIGN.md, and put shared UI
changes in tuikit, not here.

## Who it is for

The user is a software engineer studying low-level programming and networking, and wants polished, professional tools
that teach. Their course is ../programming-material/networking_and_http_mastery.html: read it for what to explain and in
which order, and never change it from here. It is the user's own material: plumb never names it or its
sections, as other people use plumb too. Sections below refer to it.

The user must be able to maintain plumb without Claude: plain code, few dependencies, steps written down, small commits.

## What it does

`plumb example.com` (also a URL, `host:port`, or an IP) opens the UI. Each layer is a card: what was measured, whether
it is fine, and a sentence saying why.

| Layer | What it shows | Course |
|---|---|---|
| Local | interface, source address, gateway, MTU, the route chosen; VPNs and proxies | §1–2 |
| DNS | the system resolver's answer; the delegation walk from the root; TTLs; NXDOMAIN or NODATA | §7 |
| Path | a live traceroute: delay and loss per hop; path MTU; delay under load (`b`, asks first) | §2.7, §4.8, §5.8 |
| TCP | IPv4 and IPv6 side by side; connected, refused, timed out or unreachable; handshake time | §2.9, §3–5 |
| TLS | version, cipher, ALPN, the certificate chain, what is wrong with it | §8 |
| HTTP | status, redirects, version, proxy or CDN signs, time per phase; whether QUIC gets through | §9–12 |

Views: Overview (with each layer's details), Path, Names, Machine (this machine's listening ports and connections),
Learn (17 pages from the bottom layer up; their titles are `explain.Topic*`, a test keeps them in step). Rewind,
palette, help, mouse, `y` copies the verdict.

Commands: `plumb why` (exits 0 works, 1 broken, 2 cannot tell; `--json`, `--busy`), `plumb doctor` (what this machine
allows, sending nothing), `plumb record`/`replay`, `plumb config`, `plumb completion`. `-4`/`-6` use one kind of
address only (the DNS answer stays whole; `Report.Only`). `--demo` has 14 made-up targets (`probe.DemoTargets`). HTTP/3 is only a QUIC version-negotiation probe: no HTTP/3 request, no QUIC dependency.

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
- Everything from the network (names, TXT records, certificates, headers, banners) is hostile: clean it before it is
  drawn (`internal/clean`; `Report.Clean` cleans a whole report, and the UI, `why` and replays all go through it),
  limit its size, and fuzz every parser. `clean` is modelled on harbor's `sanitize`; moving both to tuikit would need a
  tuikit release.
- Certificates: to explain a bad one, the handshake has to complete without verification. Verify separately and report
  it, and send no request over a connection that did not verify.
- Never show or record credentials: userinfo in URLs, cookies, `Authorization`.

## What the systems allow without root

Checked on 2026-12-15, on macOS 27.2 (this Mac) and in a container on Linux 6.8 as `nobody` (`make lab`):

- **macOS traceroute**: an ICMP datagram socket (`SOCK_DGRAM`, `IPPROTO_ICMP`) with a growing `IP_TTL` receives the
  routers' "time exceeded" with an ordinary read; the data read starts with the IP header. For IPv6 it works too, and
  errors arrive without an IP header. `IP_DONTFRAG` works for IPv4 (an oversize send gives `EMSGSIZE`);
  `IPV6_DONTFRAG` gives `EPERM`, and is not needed, as IPv6 routers never split packets.
- **Linux traceroute**: ICMP datagram sockets send echoes, but "time exceeded" does not arrive with an ordinary read,
  and they depend on `net.ipv4.ping_group_range`. plumb uses UDP with `IP_RECVERR` and reads `MSG_ERRQUEUE`, one
  socket per TTL: this works for IPv4 and IPv6, as do the MTU search and routes (netlink `RTM_GETROUTE`).
- **macOS routes**: a `PF_ROUTE` `RTM_GET` works without root, but answers with a cloned host entry, so the matching
  prefix is read from the routing table (`route.FetchRIB`).
- **TCP details**: macOS `TCP_CONNECTION_INFO` and Linux `TCP_INFO` both work on plumb's own sockets.
- **This machine's sockets**: macOS `lsof` shows only the user's own programs; Linux `/proc/net/*` shows every socket,
  and `/proc/*/fd` names only the user's own programs.

Not checked: real Linux hardware (only containers).

**Never judge the path from inside colima or Docker Desktop.** Their NAT answers in place of the internet: 1.1.1.1
appeared to be 2 hops away. Use them for parsers, sockets and the lab, not for real paths.

## Layout

The boundary that matters: probes measure, `explain` judges, `ui` draws. CONTRIBUTING.md describes each package.

- `cmd/plumb`: flags, `why`, `doctor`, `record`, `replay`, `config`, completions, crash report.
- `internal/target`, `internal/dns` (own wire format, client, walk), `internal/probe` (`Source`; `Live`, `Demo`; one file
  per layer, OS differences in `_darwin.go`/`_linux.go`), `internal/report` (plain data, never edited once emitted),
  `internal/explain` (no UI, no network), `internal/clean`, `internal/record`, `internal/conns`, `internal/config`,
  `internal/ui` (`theme.go` says what each colour means).
- Dependencies: tuikit and its charm libraries, `golang.org/x/net` (route, idna), `golang.org/x/sys`. No cgo:
  `make dist` builds all four binaries from any machine.

Go as in harbor (`go 1.26.0`, toolchain 1.27.5).

## Testing

- Unit tests never touch the internet. Use local listeners: one that refuses, one that never answers, TLS servers with
  expired, wrong-name and self-signed certificates, DNS servers with canned answers.
- Paths and faults: `make lab` runs the probe tests (`PLUMB_LAB`) against a small internet in one privileged container,
  `plumb-lab` (scripts/lab/lab.sh: routers as network namespaces, `tc netem`, iptables), as `nobody`. Scenarios:
  plain, delay, loss, quiet, limited, drop, reset, prohibited, mtu, blackhole, noroute. It takes about 2 minutes.
- Real internet checks are run by hand, against few well-known addresses, gently (`make live`, `PLUMB_LIVE`).
- `make fuzz` runs every fuzz target, including the UI with any report (`FuzzRender`); minimizing is capped, as large
  inputs otherwise stall it.
- `PLUMB_SHOW=1 go test ./internal/explain -run DemoTargets -v` prints every verdict of the demo, to read.
- Every view fills every size from 70×20 to 220×60 in every theme (tuikit's `frametest`), and mono stays readable.

## Working here

- The Makefile, CI, release workflow, `scripts/` (notes, formula, tap) and CONTRIBUTING's *Releasing* came from harbor.
- `make check` (and `make lint`) before committing; look at `make frames` and `make screenshots` after visual changes.
- A new flag goes in the man page and all three completions; a new key in the help and the palette.
- For changes to tuikit and plumb together, use a local `go.work` (ignored by git), and check with `GOWORK=off`.
- Commits use the no-reply address of the global git config. Publishing (a public repo, a release, the tap) needs the
  user's yes each time. Published: github.com/arthurdaquinosilva/plumb (public), releases from v0.1.0, and the formula
  in arthurdaquinosilva/homebrew-tap (`make tap`).
- Docker here is colima, shared with the user's own containers (`course-devops-*`, `quarry-*`): touch only containers
  whose names start with `plumb-`, and never prune.
