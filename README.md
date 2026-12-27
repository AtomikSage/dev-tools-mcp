# dev-tools-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-atomiksage-dev-tools-mcp-37e320c4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-atomiksage-dev-tools-mcp-37e320c4)

[![dev-tools-mcp MCP server - quality and maintenance score on Glama](https://glama.ai/mcp/servers/AtomikSage/dev-tools-mcp/badges/card.svg?v=1.4.0)](https://glama.ai/mcp/servers/AtomikSage/dev-tools-mcp)

[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/atomiksage/dev-tools-mcp)

[![CI](https://github.com/AtomikSage/dev-tools-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/AtomikSage/dev-tools-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)](https://github.com/AtomikSage/dev-tools-mcp)

**MCP server that gives AI agents an instant developer toolbox.** JSON formatting and validation, base64/URL codecs, hashes, UUIDs, timestamp conversion, JWT decoding, regex testing, unified diffs, color/case/base conversion, cron explanation, secure password generation and MIME lookup - all through the Model Context Protocol. Single Python file, **zero dependencies**, standard library only.

**Cross-platform** (Windows / Linux / macOS), read-only, stateless, no network.

Works with Claude Desktop, Cursor, and any MCP-compatible client.

## Why

AI agents constantly juggle small data chores: decode a JWT, check a cron line, diff two configs, convert a color, hash a string. Normally that means writing a throwaway script or trusting an online tool with your data. This server gives the agent 28 instant, offline, read-only tools that run in milliseconds and never send anything anywhere.

## Tools (28)

Each tool description tells the agent exactly what the tool does, when to use it, when NOT to use it (and which sibling tool to pick instead), and the precise shape of the returned text.

| Tool | What it does |
|---|---|
| `format_json` | validate + pretty-print JSON (indent, key sorting), error with line/column |
| `encode_base64` | text -> base64 |
| `decode_base64` | base64 -> text, strict validation, hex preview for binary |
| `encode_url` | percent-encode for URLs (configurable safe chars) |
| `decode_url` | percent-decode back to text |
| `hash_text` | md5/sha1/sha256/sha512 hex digest of a string |
| `hash_file` | chunked hash of a file on disk (read-only) |
| `generate_uuid` | random v4 UUIDs, 1-50 at once |
| `convert_timestamp` | unix ts <-> ISO datetime, any UTC offset, day of week |
| `decode_jwt` | decode header+payload, exp/iat/nbf as dates + EXPIRED flag (no signature verification) |
| `test_regex` | all matches with groups and positions, i/m/s/x flags |
| `diff_text` | unified diff of two texts (git-style hunks) |
| `convert_color` | hex <-> rgb <-> hsl in any direction |
| `parse_cron` | 5-field cron expression -> plain-language schedule |
| `generate_password` | CSPRNG password with entropy estimate |
| `convert_base` | integers between binary/octal/decimal/hex |
| `convert_case` | camelCase / PascalCase / snake_case / kebab-case / SCREAMING_SNAKE |
| `lookup_mime` | extension <-> MIME type both ways (exactly one of the two params; unknown extension -> 'no known MIME type') |
| `encode_html` | text -> HTML entities (& < > always, quotes optional) |
| `decode_html` | HTML entities (named + numeric) -> plain text |
| `generate_lorem` | lorem ipsum placeholder text: paragraphs / sentences / words, 1-100 |
| `parse_user_agent` | User-Agent string -> browser + version, OS, device type (desktop/mobile/tablet/bot/cli) |
| `format_sql` | basic SQL pretty-print: uppercase keywords, line breaks before main clauses (formatter, not a parser) |
| `validate_yaml` | structural YAML sanity check without a parser: tabs, quote/bracket balance, key shapes |
| `parse_url` | break a URL into scheme / credentials / host / port / path / per-parameter query / fragment |
| `json_diff` | structural diff of two JSON documents: added / removed / changed keys with paths, strict types |
| `color_contrast` | WCAG contrast ratio of a foreground/background pair with AA/AAA verdicts (any color format) |
| `text_stats` | characters, words, sentences, paragraphs, average word length, reading time ~200 wpm |

## Install

1. Download `dev_tools_mcp.py`
2. Add to your MCP client config. For **Claude Desktop** (`%APPDATA%\Claude\claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "dev-tools": {
      "command": "python",
      "args": ["C:/path/to/dev_tools_mcp.py"]
    }
  }
}
```

For **Cursor** (`~/.cursor/mcp.json`) the same block goes under `"mcpServers"`.

3. Restart the client. Done - the agent now has 28 developer tools.

## Examples

Ask your agent:

- "Is this JSON valid? Pretty-print it" -> `format_json`
- "What does this JWT actually claim? Is it expired?" -> `decode_jwt`
- "When does `*/15 9-18 * * 1-5` run?" -> `parse_cron`
- "Diff these two nginx configs" -> `diff_text`
- "Does this regex catch all three emails?" -> `test_regex`
- "Give me the hex and hsl for rgb(255,136,0)" -> `convert_color`
- "Generate a strong 24-char password and a UUID" -> `generate_password` + `generate_uuid`
- "What time is 1735689600? What ts is next Monday 9:00 UTC?" -> `convert_timestamp`
- "Convert this API handler name to snake_case" -> `convert_case`
- "What Content-Type do I set for .webp? What extension is application/pdf?" -> `lookup_mime`
- "Hash this file / this string with sha256" -> `hash_file` / `hash_text`
- "Decode this base64 config value" -> `decode_base64`
- "255 in hex and binary?" -> `convert_base`
- "Encode this string for a query parameter" -> `encode_url`

## Safety

All 28 tools are **read-only**, **stateless** and **offline**: no network calls, no writes, no subprocesses. The only filesystem access is `hash_file`, which opens the target strictly read-only. Every tool is marked with `readOnlyHint: true` in its MCP annotations.

## Related projects

- [net-admin-mcp](https://github.com/AtomikSage/net-admin-mcp) - sister MCP server for network diagnostics: ping, port scans, DNS, speed test, SSL, traceroute, WHOIS (34 tools).
- [win-admin-mcp](https://github.com/AtomikSage/win-admin-mcp) - MCP server for Windows system administration: services, startup apps, hosts file, processes and full PowerShell (28 tools).

---

# dev-tools-mcp (RU)

**MCP-сервер, который даёт AI-агентам мгновенный тулбокс разработчика.** Форматирование и валидация JSON, base64/URL-кодеки, хэши, UUID, конвертация таймстемпов, декодирование JWT, тестирование regex, unified diff, конвертация цветов/регистра/систем счисления, разбор cron, генерация паролей и поиск MIME-типов. Один Python-файл, **ноль зависимостей**, только стандартная библиотека.

**Кроссплатформенный** (Windows / Linux / macOS), read-only, stateless, без сети.

## Зачем

Агентам постоянно нужны мелкие преобразования данных: раскодировать JWT, проверить cron-строку, сравнить два конфига, сконвертировать цвет, захэшировать строку. Обычно для этого пишут одноразовый скрипт или доверяют данные онлайн-сервису. Этот сервер даёт агенту 28 мгновенных офлайн-инструментов, которые ничего никуда не отправляют.

## Инструменты (28)

В описании каждого инструмента явно указано: что он делает, когда его использовать, когда НЕ использовать (и какой соседний инструмент выбрать вместо), а также точный формат возвращаемого текста.

| Инструмент | Что делает |
|---|---|
| `format_json` | валидация + форматирование JSON, ошибка с позицией |
| `encode_base64` / `decode_base64` | текст <-> base64 |
| `encode_url` / `decode_url` | percent-encoding для URL |
| `hash_text` / `hash_file` | md5/sha1/sha256/sha512 строки или файла (чтение чанками) |
| `generate_uuid` | случайные v4 UUID, 1-50 штук |
| `convert_timestamp` | unix ts <-> ISO-дата, часовой пояс, день недели |
| `decode_jwt` | header+payload, exp/iat/nbf как даты + флаг EXPIRED (без проверки подписи) |
| `test_regex` | все совпадения с группами и позициями, флаги i/m/s/x |
| `diff_text` | unified diff двух текстов |
| `convert_color` | hex <-> rgb <-> hsl в любую сторону |
| `parse_cron` | 5-полевый cron -> человекочитаемое расписание |
| `generate_password` | криптостойкий пароль с оценкой энтропии |
| `convert_base` | числа между 2/8/10/16 системами |
| `convert_case` | camelCase / PascalCase / snake_case / kebab-case / SCREAMING_SNAKE |
| `lookup_mime` | расширение <-> MIME-тип в обе стороны (ровно один из двух параметров; неизвестное расширение -> 'no known MIME type') |
| `encode_html` | текст -> HTML-сущности (& < > всегда, кавычки опционально) |
| `decode_html` | HTML-сущности (именованные и числовые) -> обычный текст |
| `generate_lorem` | lorem ipsum: абзацы / предложения / слова, 1-100 штук |
| `parse_user_agent` | User-Agent -> браузер с версией, ОС, тип устройства (desktop/mobile/tablet/bot/cli) |
| `format_sql` | базовое форматирование SQL: верхний регистр ключевых слов, переносы перед клаузами (форматтер, не парсер) |
| `validate_yaml` | структурная проверка YAML без парсера: табы, баланс кавычек/скобок, форма ключей |
| `parse_url` | разбор URL: схема / креды / хост / порт / путь / query по параметрам / фрагмент |
| `json_diff` | структурный diff двух JSON: добавленные / удалённые / изменённые ключи с путями, строгие типы |
| `color_contrast` | WCAG-контраст пары текст/фон с вердиктами AA/AAA (любой формат цвета) |
| `text_stats` | символы, слова, предложения, абзацы, средняя длина слова, время чтения ~200 слов/мин |

## Установка

1. Скачайте `dev_tools_mcp.py`
2. Добавьте в конфиг клиента (пример для Claude Desktop выше в английской части)
3. Перезапустите клиент - у агента появилось 28 инструментов разработчика

## Примеры запросов

- «Этот JSON валиден? Отформатируй» -> `format_json`
- «Что в этом JWT? Он истёк?» -> `decode_jwt`
- «Когда запускается `*/15 9-18 * * 1-5`?» -> `parse_cron`
- «Сравни эти два конфига» -> `diff_text`
- «Этот regex ловит все три email?» -> `test_regex`
- «Дай hex и hsl для rgb(255,136,0)» -> `convert_color`
- «Сгенерируй пароль на 24 символа и UUID» -> `generate_password` + `generate_uuid`
- «Какое это время: 1735689600?» -> `convert_timestamp`
- «Переведи имя хендлера в snake_case» -> `convert_case`
- «Какой Content-Type для .webp?» -> `lookup_mime`
- «Захэшируй файл строкой sha256» -> `hash_file` / `hash_text`
- «Раскодируй base64» -> `decode_base64`
- «255 в hex и binary?» -> `convert_base`

## Безопасность

Все 24 инструмента **read-only**, **stateless** и **офлайн**: без сети, без записи, без подпроцессов. Единственное обращение к диску - `hash_file`, который открывает файл строго на чтение. Каждый инструмент помечен `readOnlyHint: true` в MCP-аннотациях.
