<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/header-ru-dark.svg"><img src=".github/readme/header-ru-light.svg" width="100%" alt="Verqis service. Та часть Verqis, у которой ключи от машины."></picture>

<p>
<a href="#как-с-ней-говорит-приложение"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-ru-cable-dark.svg"><img src=".github/readme/nav-ru-cable-light.svg" height="34" alt="Канал"></picture></a>
<a href="#что-внутри"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-ru-package-dark.svg"><img src=".github/readme/nav-ru-package-light.svg" height="34" alt="Что внутри"></picture></a>
<a href="#сборка-и-тесты"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-ru-hammer-dark.svg"><img src=".github/readme/nav-ru-hammer-light.svg" height="34" alt="Сборка"></picture></a>
<a href="#безопасность"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/nav-ru-shield-check-dark.svg"><img src=".github/readme/nav-ru-shield-check-light.svg" height="34" alt="Безопасность"></picture></a>
</p>

<p>
<a href="README.md"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/language-en-link-dark.svg"><img src=".github/readme/language-en-link-light.svg" height="34" alt="English"></picture></a>
<picture><source media="(prefers-color-scheme: dark)" srcset=".github/readme/language-ru-current-dark.svg"><img src=".github/readme/language-ru-current-light.svg" height="34" alt="Русский"></picture>
</p>

</div>

---

Привилегированная половина десктопного приложения
[Verqis](https://github.com/loklifay/verqis-client) для Windows и Linux. Она
делает всё, для чего нужны права администратора или root, чтобы окну они не
понадобились никогда: поднимает туннель, ставит адреса, маршруты и DNS,
держит kill switch, делит трафик по программам и ставит подписанные
обновления.

Запускать её руками не нужно: её ставит инсталлятор или пакет приложения,
а приложение с ней разговаривает. Ошибки и идеи — в
[verqis-client](https://github.com/loklifay/verqis-client/issues).

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/cable.svg"><img src=".github/icons/light/cable.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Как с ней говорит приложение

Построчный JSON-RPC 2.0 по локальному каналу, которым владеет служба:

| | Канал | Кто может подключиться |
| --- | --- | --- |
| Windows | named pipe `\\.\pipe\VerqisService` | `LocalSystem`, администраторы, интерактивные пользователи |
| Linux | сокет `/run/verqis/service.sock` | root и обычные пользователи (диапазон UID из `/etc/login.defs`), проверка на каждом соединении |

Приложение держит два соединения: вызовы и события. Контракт —
`internal/rpc/protocol.go`: версия протокола обязана совпасть с версией
приложения, а форма статуса, статистики и диагностики закреплена фикстурами
в `internal/rpc/testdata`, которые читают и тесты приложения.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/package.svg"><img src=".github/icons/light/package.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Что внутри

| Пакет | Задача |
| --- | --- |
| `cmd/verqis-service` | точка входа и подкоманды |
| `internal/rpc`, `internal/pipe` | JSON-RPC поверх канала или сокета и личность вызывающего |
| `internal/tunnel`, `internal/awgtunnel` | сеанс из конфига приложения: AmneziaWG, WireGuard, XRay, локальный порт прокси, пауза, прыжки по портам, прикрытие трафика, статистика |
| `internal/route`, `internal/dnsroute` | адреса, маршруты и DNS адаптера туннеля, ответы DNS, превращённые в маршруты |
| `internal/killswitch`, `internal/wfp` | kill switch и охрана DNS: WFP на Windows, nftables на Linux |
| `internal/splittunnel`, `internal/bpf`, `internal/apptraffic` | раздельное туннелирование и трафик по программам: драйвер Mullvad на Windows, cgroups и BPF на Linux |
| `internal/zapret` | обход DPI |
| `internal/netid`, `internal/netrules`, `internal/netstate` | в какой сети машина, правила для неё и есть ли интернет под туннелем |
| `internal/update` | установка подписанного релиза (Windows) |
| `internal/winsvc` | диспетчер служб Windows |
| `internal/logging` | лог службы, редактируемый до того, как он её покинет |

На Windows AmneziaWG работает в дочерней службе `AmneziaWGTunnel$Verqis`:
библиотека туннеля зовёт `svc.Run`, а процесс может сделать это лишь раз.
На Linux служба ставит себя под systemd, OpenRC, runit, s6 и ещё несколько
систем инициализации.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/hammer.svg"><img src=".github/icons/light/hammer.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Сборка и тесты

Служба линкует патченую копию `xray-core`, которую готовит клиент, а модфайл
с `replace` на неё лежит в каталоге сборки клиента. Поэтому одного `go build`
мало: клиент кладётся рядом с этим репозиторием, и сборка идёт оттуда:

```sh
git clone https://github.com/loklifay/verqis-client
git clone https://github.com/loklifay/verqis-service
cd verqis-client
dart run tool/build_service.dart --arch x64
```

После этого, из этого каталога:

```sh
gofmt -l cmd internal
go vet  -modfile=../verqis-client/build/service/build.mod ./...
go test -modfile=../verqis-client/build/service/build.mod ./...
```

`CGO_ENABLED=0`.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/terminal.svg"><img src=".github/icons/light/terminal.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Подкоманды (Windows)

| Аргументы | Что делает |
| --- | --- |
| нет | служба под SCM |
| `install` | копирует службу, `wintun.dll` и драйвер в `%ProgramFiles%\Verqis\Service`, регистрирует и запускает, так же и обновляется. Нужны права администратора |
| `uninstall` | снимает постоянные фильтры и драйвер, удаляет службу, её каталог и данные |
| `run` | в переднем плане, для отладки |
| `killswitch status` | что стоит в фильтрующем движке и как запускается служба |
| `killswitch release` | снимает постоянные фильтры строгого kill switch без службы — на случай, если что-то пошло не так |

На Linux `install`, `uninstall`, `run` и `killswitch status|release`
работают так же, от root.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/shield-check.svg"><img src=".github/icons/light/shield-check.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Безопасность

См. [SECURITY.md](SECURITY.md). Об уязвимостях — только приватно, не в
публичных issues.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/dark/scale.svg"><img src=".github/icons/light/scale.svg" width="24" height="24" align="absmiddle" alt=""></picture>&nbsp;Лицензия

Copyright © 2026 loklifay. GPL-3.0-or-later, см. [LICENSE](LICENSE),
с дополнительными разрешениями из [NOTICE](NOTICE).
Код, скопированный из amneziawg-windows, остаётся под MIT, см.
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
