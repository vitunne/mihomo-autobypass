# mihomo-autobypass

[![CI](https://github.com/vitunne/mihomo-autobypass/actions/workflows/ci.yml/badge.svg)](https://github.com/vitunne/mihomo-autobypass/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vitunne/mihomo-autobypass)](https://github.com/vitunne/mihomo-autobypass/releases)
[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-22c55e)](#-сборка-из-исходников)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Лёгкий демон на Go (**без внешних зависимостей**, статический бинарник ~7 МБ) со встроенным Web UI для роутеров **Keenetic (Entware + xkeen + Mihomo)**.

Сервис в реальном времени отслеживает трафик через API Mihomo и **сам определяет домены, которые перестали открываться напрямую (`DIRECT`)** — из-за блокировки по SNI/IP, TCP RST, таймаутов TLS или зависания потока на 16 КБ (ТСПУ). После перепроверки через прокси домен автоматически попадает в `rule-provider`, правила Mihomo перезагружаются на лету, а зависшие `DIRECT`-сокеты закрываются, чтобы вкладка в браузере открылась сразу.

---

## Возможности

- **Полностью автономный бинарник на Go stdlib** — ноль сторонних пакетов, минимальное потребление RAM и CPU на роутере.
- **Четыре механизма детекции проблемного трафика**:
  1. Начальное зависание / TLS blackhole (`initial stall`: `download <= 200 B` дольше `3.5s`).
  2. Зависание после первых 16 КБ (`16KB freeze`: `10 КБ <= download <= 32 КБ` без прогресса на нескольких опросах).
  3. Серия быстрых неудачных попыток подключения (`burst attempts`).
  4. Мгновенный разбор потока логов Mihomo `/logs` (NDJSON + RFC 6455 WebSocket fallback) на ошибки `dial DIRECT ... error:`.
- **Защита от ложных срабатываний (`DIRECT` vs `PROXY`)**:
  - Если сайт открывается напрямую (с глубокой HTTP-проверкой до 48 КБ, проверкой на HTTP 451 и редиректы-заглушки провайдера) — кэшируется как `DIRECT OK`.
  - Если сайт не открывается ни напрямую, ни через прокси (ресурс реально упал) — отправляется во временный `cooldown`, не засоряя список обхода.
- **Умное сворачивание доменов**: `cdn.example.com` -> `+.example.com` с учётом составных TLD (`co.uk`, `spb.ru`, `com.ua`) и общих облачных платформ (`github.io`, `pages.dev`, `cloudfront.net`, `vercel.app` и др.).
- **Поддержка одиночных прокси и `proxy-groups`**: с `proxy_group: "auto"` автоматически находит группу `PROXY` / `Selector` / `URLTest` или одиночный прокси (например, `vless-reality`).
- **Встроенный Web UI и HTTP-провайдеры**: управление списком обхода, белым списком исключений (`DIRECT`), ручная проверка доменов, live-просмотр `autobypass.list` / `autobypass.yaml` и лента событий.

---

## Архитектура работы

```mermaid
flowchart LR
    Client["Устройство в LAN"] -->|"TProxy (DIRECT по MATCH)"| Mihomo["Mihomo (xkeen)"]
    Mihomo -->|"GET /connections и /logs"| Detector["mihomo-autobypass"]
    Detector -->|"Проверка DIRECT vs PROXY"| Prober["Dual-Path Prober"]
    Prober -->|"DIRECT не отвечает, PROXY OK"| Store["autobypass.list + state.json"]
    Store -->|"PUT /providers/rules/autobypass"| Mihomo
    Detector -->|"DELETE /connections/{id}"| Mihomo
```

---

## Выбор бинарника для Keenetic

Скрипт `install.sh` определяет архитектуру автоматически. Для ручной проверки выполните по SSH на роутере `uname -m`:

| `uname -m` | Архитектура Go | Имя бинарника | Примеры моделей Keenetic |
|---|---|---|---|
| `aarch64` | `linux/arm64` | `mihomo-autobypass-linux-arm64` | Hopper (KN-1811), Sprinter SE, Peak, Titan, Ultra (KN-1812) |
| `mips` / `mipsel` | `linux/mipsle` (`softfloat`) | `mihomo-autobypass-linux-mipsle` | Giga (KN-1010/1011), Ultra (KN-1810), Viva (KN-1910), Speedster |
| `armv7l` | `linux/armv7` | `mihomo-autobypass-linux-armv7` | Модели на ARMv7 (32-bit ARM) |
| `x86_64` | `linux/amd64` | `mihomo-autobypass-linux-amd64` | Сервер / ПК / VM под x86_64 |

---

## Быстрая установка на Keenetic (Entware + xkeen)

### 1. Установка одной командой (рекомендуется)

Выполните по SSH на роутере — скрипт сам определит архитектуру CPU, проверит `SHA256SUMS`, создаст `/opt/etc/mihomo-autobypass/config.yaml`, настроит `/opt/etc/init.d/S99mihomo-autobypass` и запустит сервис:

```sh
curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh
```

Или через `wget`:

```sh
wget -qO- https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh
```

Дополнительные опции и удаление:

```sh
# Установить конкретную версию или принудительно задать архитектуру
VERSION=v0.1.0 ARCH=mipsle curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh

# Удалить бинарник и init-скрипт (сохранив конфиг и базу доменов)
curl -fsSL https://raw.githubusercontent.com/vitunne/mihomo-autobypass/main/install.sh | sh -s -- --uninstall
```

> При необходимости скорректируйте `storage.rule_file` или `mihomo.proxy_group` в `/opt/etc/mihomo-autobypass/config.yaml` (значение `"auto"` работает из коробки). Для ручной установки скачайте нужный бинарник со страницы [Releases](https://github.com/vitunne/mihomo-autobypass/releases).

### 2. Настройка `/opt/etc/mihomo/config.yaml`

Добавьте в конфиг Mihomo контроллер API, уровень логов `warning`, `rule-provider` `autobypass` и правило выше `MATCH,DIRECT` (полный пример — в [configs/mihomo-snippet.yaml](configs/mihomo-snippet.yaml)):

```yaml
external-controller: 127.0.0.1:9090
log-level: warning

rule-providers:
  autobypass:
    type: file
    behavior: domain
    format: text
    path: ./rule-sets/autobypass.list

rules:
  # ... ваши остальные правила ...
  # Защита от утечки РФ/БР-доменов и российских IP через VPN
  - DOMAIN-SUFFIX,ru,DIRECT
  - DOMAIN-SUFFIX,su,DIRECT
  - DOMAIN-SUFFIX,xn--p1ai,DIRECT
  - DOMAIN-SUFFIX,by,DIRECT
  - GEOIP,RU,DIRECT,no-resolve

  - RULE-SET,autobypass,PROXY
  - MATCH,DIRECT
```

> Замените `PROXY` на точное имя вашей прокси-группы или прокси-узла из `config.yaml`.

### 3. Проверка и перезапуск

```sh
mihomo -t -d /opt/etc/mihomo -f /opt/etc/mihomo/config.yaml
xkeen -restart
/opt/etc/init.d/S99mihomo-autobypass restart
```

Web UI будет доступен по адресу: **`http://<IP-роутера>:8099`** (обычно `http://192.168.1.1:8099`).

Управление сервисом:

```sh
/opt/etc/init.d/S99mihomo-autobypass {start|stop|restart|status}
tail -f /opt/var/log/mihomo-autobypass.log
```

---

## Сборка из исходников

Требуется только **Go 1.22+**:

```bash
git clone https://github.com/vitunne/mihomo-autobypass.git
cd mihomo-autobypass

# Прогнать тесты
make test

# Собрать статические бинарники для всех архитектур Keenetic в ./dist/
make build-keenetic
```

---

## CLI-флаги

| Флаг | Описание |
|---|---|
| `-config <path>` | Путь к YAML/JSON-файлу конфигурации |
| `-probe <domain/url>` | Разовая проверка домена (`DIRECT` vs `PROXY`) и вывод результата в JSON |
| `-add` | В паре с `-probe` добавляет домен в список обхода, если через прокси он доступен |
| `-print-default-config` | Вывести шаблон конфигурации YAML в stdout |
| `-version` | Показать версию и коммит |

Пример консольной проверки:

```sh
/opt/bin/mihomo-autobypass -config /opt/etc/mihomo-autobypass/config.yaml -probe https://example.com -add
```

---

## REST API и HTTP-эндпоинты

Если задать `web.auth_token`, все `/api/*`-запросы будут требовать заголовок `Authorization: Bearer <token>` (в Web UI появится окно ввода токена).

| Метод и путь | Назначение |
|---|---|
| `GET /` | Встроенный Web UI |
| `GET /provider/autobypass.list` | Список правил в текстовом формате (`+.domain`) |
| `GET /provider/autobypass.yaml` | Список правил в формате YAML (`payload:`) |
| `GET /api/status` | Статус подключения к Mihomo, метрики и журнал событий |
| `GET /api/domains?q=...` | Список добавленных доменов и исключений |
| `POST /api/domains` | Ручное добавление домена (`{"domain":"...","collapse":true}`) |
| `DELETE /api/domains?domain=...` | Удаление домена из списка обхода |
| `POST /api/ignore` | Добавление домена в исключения (`DIRECT` навсегда) |
| `DELETE /api/ignore?domain=...` | Удаление домена из исключений |
| `POST /api/probe` | Проверка `DIRECT` vs `PROXY` (`{"domain":"...","auto_add":true}`) |
| `POST /api/reload` | Синхронизация файла и принудительный reload провайдера в Mihomo |

---

## Лицензия

[MIT](LICENSE)
