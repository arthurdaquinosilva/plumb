# Contributing to plumb

Thanks for helping. plumb aims to be correct, to say only what it measured, and to explain it, so changes are judged
on those.

## Getting started

```sh
make demo             # build and look around, with made-up targets
make run              # build and start; it asks for an address
make check            # gofmt + vet + tests: run before every commit
```

Go 1.26 or newer (go.mod asks for the 1.27.5 toolchain, which go fetches). The UI kit is
[tuikit](https://github.com/arthurdaquinosilva/tuikit). To change plumb and tuikit together, check tuikit out next to
plumb and run `go work init . ../tuikit` (go.work is not committed), and check with `GOWORK=off` before committing.

`make lab` needs Docker (colima, Docker Desktop or Docker Engine) and runs a privileged container named `plumb-lab`.

## How the code is laid out

Probes measure, `explain` judges, `ui` draws:

- `cmd/plumb`: flags, `why`, `doctor`, `record`, `replay`, `config`, completions, the crash report.
- `internal/target`: what the user typed, as a host, port and scheme.
- `internal/dns`: the DNS wire format, a client (UDP, then TCP; DNS over HTTPS), and the walk from the root.
- `internal/probe`: the `Source` interface, with `Live` (this machine) and `Demo` (the made-up targets behind tests,
  screenshots and `--demo`). One file per layer; what differs between systems is in `_darwin.go` and `_linux.go`.
- `internal/report`: the measurements, plain data. A report, once emitted, is never changed.
- `internal/explain`: reports into verdicts and sentences. No UI code and no network.
- `internal/clean`: text from the network made safe to draw.
- `internal/record`: recordings, and the `Player` that replays one as a `Source`.
- `internal/conns`: this machine's sockets.
- `internal/config`: config.toml and the remembered view.
- `internal/ui`: the views, built from tuikit. `theme.go` says what each colour means.
- `scripts/lab`: the lab, a small internet of network namespaces in one container.

## Making a change

- **Say only what was measured.** A silent hop, loss that does not reach the target, and a missing ICMP answer from
  the target are not failures. A timeout, a refusal and an unreachable network are never merged. A new verdict comes
  with a case in `internal/explain/explain_test.go`; `PLUMB_SHOW=1 go test ./internal/explain -run DemoTargets -v`
  prints every sentence for the demo targets, to read.
- **Probe only the address the user gave**, and what reaching it requires. A new kind of packet goes in the README's
  *What is sent* and the man page's *WHAT IS SENT*, with its rate and its limit.
- **Every network operation** has a timeout and stops when its context ends. The UI never waits for the network.
- **Text from the network** goes through `internal/clean` before it is drawn (`Report.Clean` does it for a report),
  and has a size limit. A new parser gets a fuzz target.
- **Platforms.** Test a probe on macOS and Linux: `make lab` runs the probe tests on Linux, as nobody. Never judge a
  real path from inside colima or Docker Desktop: their NAT answers in the internet's place.
- **UI.** Follow tuikit's DESIGN.md. Every view must fill every terminal from 70×20 to 220×60 in every theme
  (`frametest`); mono must stay readable. Look at the result with `make frames` and `make screenshots`. A change to a
  shared component belongs in tuikit.
- **Demo.** Keep `probe.Demo` realistic: tests and screenshots depend on it.
- **Flags** go in `docs/plumb.1` and all three completions; a test checks it. A new key goes in the help and the
  palette.
- **Recordings** are a file format: a change that older plumbs would misread bumps `record.Version`, with a changelog
  entry.

## Before you open a pull request

`make check race lint` pass, `make lab` passes if a probe changed, the changelog says what changed for users, and the
screenshots are regenerated if a view changed.

## Releasing

1. Run `make check race lint lab` and `make screenshots`. In CHANGELOG.md, move what is under *Unreleased* to
   `## [X.Y.Z] - date`. Commit, push, and wait for CI to pass.
2. `git tag -a vX.Y.Z -m "plumb vX.Y.Z" && git push origin vX.Y.Z`. The release workflow tests and builds that tag, and
   publishes the binaries with that changelog section as the notes. It publishes nothing if a step fails.
3. Once the release is there, `make tap` with the tag checked out: it points the Homebrew formula at the release and
   pushes it. It needs `gh`, logged in, and write access to the tap.
