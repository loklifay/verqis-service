<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/header-en-dark.svg"><img src=".github/readme/header-en-light.svg" width="100%" alt="Verqis service. The part of Verqis that holds the keys to the machine."></picture>

<p>
<a href="#how-the-app-talks-to-it"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-en-cable-dark.svg"><img src=".github/readme/nav-en-cable-light.svg" height="34" alt="Channel"></picture></a>
<a href="#what-is-inside"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-en-package-dark.svg"><img src=".github/readme/nav-en-package-light.svg" height="34" alt="Inside"></picture></a>
<a href="#building-and-testing"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-en-hammer-dark.svg"><img src=".github/readme/nav-en-hammer-light.svg" height="34" alt="Build"></picture></a>
<a href="#security"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-en-shield-check-dark.svg"><img src=".github/readme/nav-en-shield-check-light.svg" height="34" alt="Security"></picture></a>
</p>

<p>
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/language-en-current-dark.svg"><img src=".github/readme/language-en-current-light.svg" height="34" alt="English"></picture>
<a href="README.ru.md"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/language-ru-link-dark.svg"><img src=".github/readme/language-ru-link-light.svg" height="34" alt="Русский"></picture></a>
</p>

</div>

---

The privileged half of the [Verqis](https://github.com/loklifay/verqis-client)
desktop app, for Windows and Linux. It does everything that needs
administrator or root rights, so that the window never has to: brings the
tunnel up, sets addresses, routes and DNS, keeps the kill switch, splits
traffic by program, and installs signed updates.

You do not run it by hand. The app's installer or package sets it up, and the
app talks to it. Issues and ideas go to
[verqis-client](https://github.com/loklifay/verqis-client/issues).

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/cable.svg"><img src=".github/icons/light/cable.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;How the app talks to it

Line-delimited JSON-RPC 2.0 over a local channel the service owns:

| | Channel | Who may connect |
| --- | --- | --- |
| Windows | named pipe `\\.\pipe\VerqisService` | `LocalSystem`, administrators, interactive users |
| Linux | Unix socket `/run/verqis/service.sock` | root and human users (the UID range in `/etc/login.defs`), checked per connection |

The app keeps two connections, one for calls and one for events. The
contract is `internal/rpc/protocol.go`: the protocol version must match the
app's exactly, and the shapes of status, statistics and diagnostics are
pinned by fixtures in `internal/rpc/testdata`, which the app's tests read too.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/package.svg"><img src=".github/icons/light/package.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;What is inside

| Package | Job |
| --- | --- |
| `cmd/verqis-service` | entry point and subcommands |
| `internal/rpc`, `internal/pipe` | JSON-RPC over the pipe or socket, and who is calling |
| `internal/tunnel`, `internal/awgtunnel` | a session from the app's config: AmneziaWG, WireGuard, XRay, the local proxy port, pause, port hopping, cover traffic, statistics |
| `internal/route`, `internal/dnsroute` | addresses, routes and DNS of the tunnel adapter, DNS answers turned into routes |
| `internal/killswitch`, `internal/wfp` | kill switch and DNS guard: WFP on Windows, nftables on Linux |
| `internal/splittunnel`, `internal/bpf`, `internal/apptraffic` | split tunnelling and traffic by program: Mullvad's driver on Windows, cgroups and BPF on Linux |
| `internal/zapret` | DPI bypass |
| `internal/netid`, `internal/netrules`, `internal/netstate` | which network the machine is on, the rules for it, and whether there is internet under the tunnel |
| `internal/update` | installing a signed release (Windows) |
| `internal/winsvc` | the Windows service manager |
| `internal/logging` | the service log, redacted before it leaves |

On Windows, AmneziaWG runs in a child service, `AmneziaWGTunnel$Verqis`,
because the tunnel library calls `svc.Run`, which a process can do only once.
On Linux the service installs itself under systemd, OpenRC, runit, s6 and a
few more init systems.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/hammer.svg"><img src=".github/icons/light/hammer.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Building and testing

The service links a patched copy of `xray-core` that the client prepares,
and the module file with the `replace` on it lives in the client's build
directory. So `go build` alone does not build it. Clone the client right
beside this repository and build from there:

```sh
git clone https://github.com/loklifay/verqis-client
git clone https://github.com/loklifay/verqis-service
cd verqis-client
dart run tool/build_service.dart --arch x64
```

After that, from this directory:

```sh
gofmt -l cmd internal
go vet  -modfile=../verqis-client/build/service/build.mod ./...
go test -modfile=../verqis-client/build/service/build.mod ./...
```

`CGO_ENABLED=0`.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/terminal.svg"><img src=".github/icons/light/terminal.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Subcommands (Windows)

| Arguments | What it does |
| --- | --- |
| none | runs as a service under the SCM |
| `install` | copies the service, `wintun.dll` and the driver to `%ProgramFiles%\Verqis\Service`, registers and starts it. The same command updates it. Needs administrator rights |
| `uninstall` | removes persistent filters and the driver, the service, its directory and its data |
| `run` | in the foreground, for debugging |
| `killswitch status` | what is in the filtering engine, and how the service starts |
| `killswitch release` | drops the persistent filters of the strict kill switch without the service, for when something went wrong |

On Linux: `install`, `uninstall`, `run` and `killswitch status|release`
work the same way, as root.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/shield-check.svg"><img src=".github/icons/light/shield-check.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately, never in a
public issue.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/scale.svg"><img src=".github/icons/light/scale.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;License

Copyright © 2026 loklifay. GPL-3.0-or-later, see [LICENSE](LICENSE), with the
additional permissions of [NOTICE](NOTICE).
Code copied from amneziawg-windows stays under MIT, see
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
