# plumb

A terminal UI that follows a connection to an address through every layer, and explains what it finds. It answers
one question: *what happens between me and this address, and why is it slow or broken?*

![Overview](docs/overview.svg)

Each layer is a card: what was measured, whether it is fine, and a sentence saying why.

| Layer | What it shows |
|-------|---------------|
| Local | the interface, source address, gateway, MTU and route the system chooses; VPNs and proxies |
| DNS   | the system resolver's answer, the delegation walk from the root servers, TTLs, NXDOMAIN or NODATA |
| Path  | a live traceroute: delay and loss at each hop, and the path MTU |
| TCP   | IPv4 and IPv6 side by side: connected, refused, dropped or unreachable, and the handshake's time |
| TLS   | version, cipher, ALPN, the certificate chain, and what is wrong with it |
| HTTP  | status, redirects, version, signs of a proxy or CDN, time per phase, and whether QUIC gets through |

plumb says only what it measured. A router that does not answer is not a broken one; loss that stops before the
target is a router limiting its answers, not lost traffic; a timeout, a refusal and an unreachable network have
different causes. When it cannot tell, it says so. It needs no root.

plumb shares its look with [pulse](https://github.com/arthurdaquinosilva/pulse) and
[harbor](https://github.com/arthurdaquinosilva/harbor) through [tuikit](https://github.com/arthurdaquinosilva/tuikit).

```sh
plumb example.com                  # https on port 443
plumb http://example.com/page      # one page, in clear text
plumb db.example.com:5432          # any TCP port: no TLS, no HTTP
plumb tls://mail.example.com:993   # TCP and TLS
plumb -4 example.com               # IPv4 only: the path, the connections and the request (-6: IPv6 only)
plumb --demo                       # made-up targets, healthy and broken; nothing is sent
plumb why example.com              # the verdict without the UI: exits 0, 1 or 2
plumb doctor                       # what plumb can measure on this machine, sending nothing
```

## Installing

With Homebrew, on macOS or Linux, once it is released:

```sh
brew tap arthurdaquinosilva/tap
brew trust arthurdaquinosilva/tap     # Homebrew 7 asks before loading a third-party tap
brew install plumb
```

Or download a binary from the [releases](https://github.com/arthurdaquinosilva/plumb/releases) (static, for macOS and
Linux on Intel and ARM; `SHA256SUMS` lists their checksums).

From source, with Go 1.21 or newer, which downloads the toolchain plumb asks for by itself:

```sh
make && sudo make install         # /usr/local/bin/plumb and its man page
make install PREFIX=~/.local      # or without sudo, if ~/.local/bin is on your PATH
```

Completions: `eval "$(plumb completion bash)"` in `~/.bashrc`, `plumb completion zsh > "${fpath[1]}/_plumb"`, or
`plumb completion fish > ~/.config/fish/completions/plumb.fish`.

## Views

- **Overview** (`1`): "What's happening", the six layers, and where the time of a request goes. `enter` opens a
  layer: the explanation beside everything measured, such as the whole certificate chain or every header.
- **Path** (`2`): every hop, with loss, delay and a note on what it means; the chosen hop over time; the path MTU; and
  `b`, which measures how much a download delays everything else (bufferbloat), after asking.
- **Names** (`3`): what your resolver answered, and the walk from the root, one server at a time.
- **Machine** (`4`): this machine's listening ports and connections, and who can reach each port.
- **Learn** (`5`): what each layer is and how plumb measures it, from the bottom layer up. `w` opens the
  page about whatever is on screen.

![The path](docs/path.svg)

`[` and `]` rewind through the past half hour, `{` and `}` jump to where the verdict changed, `t` follows another
address, `r` checks again now, `y` copies the verdict, `ctrl+p` finds any command by name, and `?` lists every key.

## What is sent, and to whom

plumb probes only the address you give, and what reaching it requires: resolvers, name servers, routers on the way,
and redirects. It sends at low rates, has a limit on everything, and never scans. For each check, every 30 seconds
by default or when you press `r`:

- **DNS.** Your system resolver is asked for the name's A, AAAA and HTTPS records. Every 10 minutes, one question goes
  to a root server and one to each name server on the way down. Names that only exist on your network (such as
  `printer.local`) are never sent to the root servers. With `--doh URL`, one question goes to that server too.
- **TCP.** One connection to each of at most two IPv4 and two IPv6 addresses of the target, on its port (with `-4` or
  `-6`, of that kind only). All but the one used are closed at once.
- **TLS.** One handshake. If the server refuses it, one more allowing only TLS 1.0 and 1.1, to say whether it speaks
  nothing newer. Nothing is sent over a connection whose certificate does not verify.
- **HTTP.** One `GET`, without cookies or credentials, reading at most 256 KiB and following at most 5 redirects. A
  redirect from a public address to a private one is refused. When the server offers HTTP/3, one or two QUIC packets
  ask which versions it speaks; no request is made over QUIC.

The path: one probe per hop every 2 seconds, up to 30 hops (ICMP echo on macOS, UDP on Linux), and on the first
round a few larger probes that may not be split, to find the path MTU. Routers' names are asked of your system
resolver (reverse DNS). `--no-path` turns all of this off. The path goes to the address the connection used, as a
browser would choose it: usually IPv6 when the target has it, and the other kind with `-4` or `-6`.

`b` in the UI and `plumb why --busy` download from the target for at most 10 seconds and 100 MiB, after asking.

`plumb doctor`, `--demo` and replays send nothing. A login in a URL is dropped, never sent; cookies and
`Authorization` headers are never kept or shown.

## Why, without the UI

```sh
$ plumb why --demo expired.example
The certificate expired 3 days ago.

  ● Local  en0, via fe80::1
  ● DNS    8.6 ms, 2 addresses
  ● Path   8 hops, 24 ms to the last
  ● TCP    25 ms, over IPv6
  ◆ TLS    expired, 33 ms
  ○ HTTP   not reached
  …
```

It exits 0 when the address works (perhaps with something worth knowing), 1 when something is broken, and 2 when
plumb cannot tell. `--json` prints the measurements and the verdict.

## Recording

`plumb record example.com out.plumb` records the measurements until ctrl+c (or `--duration 10m`); `plumb --record
out.plumb example.com` does the same while you watch. `plumb replay out.plumb` plays it back: `space` pauses, `+` and
`-` change the speed. Recordings hold measurements, not verdicts, so a newer plumb explains an old recording with
what it knows. They contain this machine's addresses and the routers near it, which say where it is.

## Settings

`plumb config --init` writes `~/.config/plumb/config.toml` with every setting explained: the interval, theme, cards
(bordered, or filled: a background instead of a border), mouse, startup view, whether to follow the path, a DNS over HTTPS server to compare with, and how much to rewind. Flags win.
plumb remembers the view you left; it never saves the addresses you followed.

## How it works

Probes measure, `internal/explain` judges, `internal/ui` draws: the same report can be drawn live, replayed, or
printed by `plumb why`, and the judgement is tested with tables of reports, without a network.

- **DNS** is plumb's own wire format and client (`internal/dns`), which does the walk from the root as a resolver
  would.
- **Traceroute without root.** On macOS, an ICMP datagram socket with a growing TTL receives the routers' "time
  exceeded" with an ordinary read. On Linux, it sends UDP, and reads the routers' answers from the socket's error queue
  (`IP_RECVERR`). Both work for IPv4 and IPv6.
- **The route** comes from the kernel (a routing socket on macOS, netlink on Linux), the handshake's round trip from
  the kernel's own TCP counters (`TCP_CONNECTION_INFO`, `TCP_INFO`).
- **Certificates.** To explain a bad one, the handshake completes without verification; the chain is verified
  separately, and the connection is closed if it fails.
- **This machine's sockets** come from `lsof` on macOS and `/proc` on Linux. Without root, macOS shows only your own
  programs; Linux shows every socket, with the names of your own programs.

Everything from the network (names, records, certificates, headers) is cleaned of control characters and limited in
size before it is drawn, and every parser is fuzzed.

## Developing

```sh
make check          # gofmt, vet for macOS and Linux, tests: every screen at every size in every theme
make race           # tests with the race detector
make fuzz           # fuzz every parser, and the UI with any report
make lint           # staticcheck and the man page
make lab            # the probes against a small broken internet in a container, on Linux, as nobody
make live           # a few checks against example.com: by hand, gently
make frames         # print every screen as text, from the demo
make screenshots    # regenerate docs/*.svg from the demo
make dist           # static binaries for Linux and macOS, amd64 and arm64, and SHA256SUMS
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for how the code is laid out, and [SECURITY.md](SECURITY.md) for what plumb
treats as hostile. `plumb --debug FILE` logs every step with how long it took.
