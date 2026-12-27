# -*- coding: utf-8 -*-
"""
dev-tools-mcp — MCP server giving AI agents an instant developer toolbox.
JSON formatting, base64/URL codecs, hashes, UUIDs, timestamps, JWT decoding,
regex testing, diffs, color/case/base conversion, cron parsing, passwords,
MIME lookup, HTML entities, lorem text, UA parsing, SQL formatting, YAML check,
URL parsing, structural JSON diff, WCAG color contrast and text statistics —
via JSON-RPC 2.0 over stdio (protocol 2024-11-05).
Single file, standard library only. No dependencies.

All tools are read-only, stateless pure functions (no network, no writes).
Only hash_file touches the filesystem (read-only, chunked).

Claude Desktop config (%APPDATA%\\Claude\\claude_desktop_config.json):
{
  "mcpServers": {
    "dev-tools": {
      "command": "python",
      "args": ["C:\\path\\to\\dev_tools_mcp.py"]
    }
  }
}
"""
import base64
import binascii
import colorsys
import difflib
import hashlib
import html
import json
import math
import mimetypes
import os
import random
import re
import secrets
import string
import sys
import urllib.parse
import uuid
from datetime import datetime, timezone, timedelta

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "dev-tools-mcp"
SERVER_VERSION = "1.4.0"

_HASH_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")


# --------------------------------------------------------------------------- #
#  helpers
# --------------------------------------------------------------------------- #
def text_result(text):
    return {"content": [{"type": "text", "text": text}]}


def err_result(text):
    return {"content": [{"type": "text", "text": "Error: " + text}], "isError": True}


def _b64url_decode(data):
    """Decode base64url with automatic padding. Raises ValueError when invalid."""
    data = data.strip()
    pad = (-len(data)) % 4
    try:
        return base64.urlsafe_b64decode(data + "=" * pad)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"invalid base64url data: {e}")


def _parse_tz(tz_str):
    """Parse a timezone string: 'UTC' (default), 'local' or ±HH:MM."""
    if not tz_str or tz_str.upper() == "UTC":
        return timezone.utc, "UTC"
    if tz_str.lower() == "local":
        local = datetime.now().astimezone().tzinfo
        return local, "local"
    m = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})", tz_str.strip())
    if m:
        sign, hh, mm = m.group(1), int(m.group(2)), int(m.group(3))
        if hh <= 23 and mm <= 59:
            delta = timedelta(hours=hh, minutes=mm)
            if sign == "-":
                delta = -delta
            return timezone(delta), f"UTC{sign}{hh:02d}:{mm:02d}"
    raise ValueError(
        f"unknown timezone '{tz_str}' - use 'UTC', 'local' or an offset like '+03:00'")


# --------------------------------------------------------------------------- #
#  tools implementation
# --------------------------------------------------------------------------- #
def tool_format_json(args):
    text = args.get("text", "")
    if not text.strip():
        return err_result("'text' is required, e.g. {\"a\": 1}")
    indent = int(args.get("indent", 2))
    indent = max(0, min(indent, 16))
    sort_keys = bool(args.get("sort_keys", False))
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as e:
        line_start = text.rfind("\n", 0, e.pos) + 1
        snippet = text[line_start:e.pos + 1][:60]
        return err_result(
            f"invalid JSON at line {e.lineno}, column {e.colno} (char {e.pos}): "
            f"{e.msg}\n  ...{snippet}")
    return text_result(json.dumps(obj, indent=indent, sort_keys=sort_keys,
                                  ensure_ascii=False))


def tool_encode_base64(args):
    text = args.get("text", "")
    if text == "":
        return err_result("'text' is required")
    return text_result(base64.b64encode(text.encode("utf-8")).decode("ascii"))


def tool_decode_base64(args):
    text = args.get("text", "").strip()
    if not text:
        return err_result("'text' is required, e.g. aGVsbG8=")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as e:
        return err_result(f"invalid base64 input: {e}")
    try:
        return text_result(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return text_result(
            f"binary data ({len(raw)} bytes, not valid UTF-8), hex preview:\n"
            + raw[:128].hex())


def tool_encode_url(args):
    text = args.get("text", "")
    if text == "":
        return err_result("'text' is required")
    safe = args.get("safe", "/")
    return text_result(urllib.parse.quote(text, safe=safe))


def tool_decode_url(args):
    text = args.get("text", "")
    if not text:
        return err_result("'text' is required, e.g. hello%20world")
    return text_result(urllib.parse.unquote(text))


def _hash(data, algorithm):
    h = hashlib.new(algorithm)
    h.update(data)
    return h.hexdigest()


def tool_hash_text(args):
    text = args.get("text", "")
    if text == "":
        return err_result("'text' is required")
    algorithm = (args.get("algorithm") or "sha256").lower()
    if algorithm not in _HASH_ALGORITHMS:
        return err_result(
            f"algorithm must be one of: {', '.join(_HASH_ALGORITHMS)}")
    return text_result(f"{algorithm}: {_hash(text.encode('utf-8'), algorithm)}")


def tool_hash_file(args):
    path = args.get("path", "").strip()
    if not path:
        return err_result("'path' is required")
    algorithm = (args.get("algorithm") or "sha256").lower()
    if algorithm not in _HASH_ALGORITHMS:
        return err_result(
            f"algorithm must be one of: {', '.join(_HASH_ALGORITHMS)}")
    if not os.path.isfile(path):
        return err_result(f"file not found: {path}")
    h = hashlib.new(algorithm)
    size = 0
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                size += len(chunk)
    except OSError as e:
        return err_result(f"cannot read {path}: {e}")
    return text_result(f"{algorithm}: {h.hexdigest()}\nfile: {path} ({size} bytes)")


def tool_generate_uuid(args):
    count = int(args.get("count", 1))
    count = max(1, min(count, 50))
    uuids = [str(uuid.uuid4()) for _ in range(count)]
    if count == 1:
        return text_result(uuids[0])
    return text_result("\n".join(uuids))


def tool_convert_timestamp(args):
    ts = args.get("timestamp")
    dt_str = (args.get("datetime_string") or "").strip()
    try:
        tz, tz_name = _parse_tz(args.get("timezone"))
    except ValueError as e:
        return err_result(str(e))
    if ts is None and not dt_str:
        return err_result("provide either 'timestamp' (unix seconds) or "
                          "'datetime_string' (ISO 8601)")
    if ts is not None and dt_str:
        return err_result("provide only one of 'timestamp' / 'datetime_string'")
    if ts is not None:
        try:
            ts = int(ts)
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        except (ValueError, OverflowError, OSError) as e:
            return err_result(f"invalid unix timestamp: {e}")
    else:
        src = dt_str.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(src)
        except ValueError as e:
            return err_result(
                f"cannot parse ISO 8601 datetime '{dt_str}': {e}")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        ts = int(dt.timestamp())
    dt_utc = datetime.fromtimestamp(ts, tz=timezone.utc)
    dt_tz = datetime.fromtimestamp(ts, tz=tz)
    lines = [f"Unix timestamp: {ts}",
             f"UTC:            {dt_utc:%Y-%m-%d %H:%M:%S} UTC ({dt_utc:%A})"]
    if tz_name != "UTC":
        lines.append(f"{tz_name}:".ljust(16) +
                     f" {dt_tz:%Y-%m-%d %H:%M:%S %Z} ({dt_tz:%A})")
    lines.append(f"ISO 8601:       {dt_tz.isoformat()}")
    lines.append(f"Day of week:    {dt_tz:%A}")
    return text_result("\n".join(lines))


def tool_decode_jwt(args):
    token = args.get("token", "").strip()
    if not token:
        return err_result("'token' is required")
    parts = token.split(".")
    if len(parts) != 3:
        return err_result(
            f"a JWT must have 3 dot-separated parts, got {len(parts)}")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except ValueError as e:
        return err_result(f"cannot decode token: {e}")
    lines = ["Header:",
             json.dumps(header, indent=2, ensure_ascii=False),
             "Payload:",
             json.dumps(payload, indent=2, ensure_ascii=False)]
    now = datetime.now(tz=timezone.utc)
    claim_lines = []
    for claim, label in (("exp", "expires"), ("iat", "issued at"),
                         ("nbf", "not before")):
        val = payload.get(claim)
        if isinstance(val, (int, float)):
            d = datetime.fromtimestamp(val, tz=timezone.utc)
            extra = ""
            if claim == "exp":
                left = d - now
                if left.total_seconds() < 0:
                    extra = "  [EXPIRED]"
                else:
                    days = left.days
                    extra = f"  [valid, {days}d left]" if days else "  [valid]"
            claim_lines.append(f"  {claim} ({label}): {val} = "
                               f"{d:%Y-%m-%d %H:%M:%S} UTC ({d:%A}){extra}")
    if claim_lines:
        lines.append("Time claims:")
        lines.extend(claim_lines)
    lines.append("Note: the signature is NOT verified - this only decodes the "
                 "token contents.")
    return text_result("\n".join(lines))


_FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


def tool_test_regex(args):
    pattern = args.get("pattern", "")
    test_string = args.get("test_string", "")
    if not pattern:
        return err_result("'pattern' is required")
    flags_raw = args.get("flags", "")
    if isinstance(flags_raw, list):
        flags_raw = "".join(str(f) for f in flags_raw)
    flags = 0
    for ch in str(flags_raw).lower():
        if ch not in _FLAG_MAP:
            return err_result(
                f"unknown flag '{ch}' - supported: i (ignore case), "
                f"m (multiline), s (dotall), x (verbose)")
        flags |= _FLAG_MAP[ch]
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        return err_result(f"regex compilation failed: {e}")
    matches = list(rx.finditer(test_string))
    if not matches:
        return text_result(f"pattern /{pattern}/: no matches in "
                           f"{len(test_string)} chars of input")
    lines = [f"pattern /{pattern}/: {len(matches)} match(es)"]
    for i, m in enumerate(matches, 1):
        lines.append(f"  #{i}: {m.group(0)!r} at {m.start()}-{m.end()}")
        for gi, g in enumerate(m.groups(), 1):
            if g is not None:
                lines.append(f"      group {gi}: {g!r}")
        for name, idx in rx.groupindex.items():
            g = m.group(idx)
            if g is not None:
                lines.append(f"      group '{name}': {g!r}")
    return text_result("\n".join(lines))


def tool_diff_text(args):
    text_a = args.get("text_a", "")
    text_b = args.get("text_b", "")
    name_a = args.get("name_a") or "a"
    name_b = args.get("name_b") or "b"
    context = int(args.get("context_lines", 3))
    context = max(0, min(context, 100))
    diff = difflib.unified_diff(text_a.splitlines(), text_b.splitlines(),
                                fromfile=name_a, tofile=name_b,
                                n=context, lineterm="")
    out = "\n".join(diff)
    if not out:
        return text_result("inputs are identical - no differences")
    return text_result(out)


def _parse_color(color):
    """Parse '#ff8800' / '#f80' / 'rgb(255,136,0)' / 'hsl(32,100%,50%)'.
    Returns (r, g, b) ints 0-255. Raises ValueError."""
    c = color.strip().lower()
    m = re.fullmatch(r"#?([0-9a-f]{6})", c)
    if m:
        h = m.group(1)
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    m = re.fullmatch(r"#?([0-9a-f]{3})", c)
    if m:
        h = m.group(1)
        return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16))
    m = re.fullmatch(r"rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)", c)
    if m:
        r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if max(r, g, b) <= 255:
            return r, g, b
        raise ValueError(f"rgb values must be 0-255, got {r},{g},{b}")
    m = re.fullmatch(
        r"hsl\(\s*(\d{1,3})\s*,\s*(\d{1,3})%?\s*,\s*(\d{1,3})%?\s*\)", c)
    if m:
        h, s, l = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if h > 360 or s > 100 or l > 100:
            raise ValueError("hsl ranges: h 0-360, s 0-100%, l 0-100%")
        r, g, b = colorsys.hls_to_rgb(h / 360.0, l / 100.0, s / 100.0)
        return round(r * 255), round(g * 255), round(b * 255)
    raise ValueError(
        f"unrecognized color '{color}' - use #ff8800, rgb(255,136,0) "
        f"or hsl(32,100%,50%)")


def tool_convert_color(args):
    color = args.get("color", "").strip()
    if not color:
        return err_result("'color' is required, e.g. #ff8800")
    try:
        r, g, b = _parse_color(color)
    except ValueError as e:
        return err_result(str(e))
    h, l, s = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
    lines = [f"hex:  #{r:02x}{g:02x}{b:02x}",
             f"rgb:  rgb({r}, {g}, {b})",
             f"hsl:  hsl({round(h * 360)}, {round(s * 100)}%, {round(l * 100)}%)"]
    return text_result("\n".join(lines))


# --------------------------------------------------------------------------- #
#  cron parsing
# --------------------------------------------------------------------------- #
_MONTH_NAMES = ["january", "february", "march", "april", "may", "june",
                "july", "august", "september", "october", "november", "december"]
_DOW_NAMES = ["sunday", "monday", "tuesday", "wednesday",
              "thursday", "friday", "saturday"]


def _cron_value(tok, lo, hi, names):
    """Parse one cron token (number or name) into an int within lo..hi."""
    low = tok.lower()
    if names and low[:3] in names:
        return names.index(low[:3]) + lo
    if not re.fullmatch(r"\d+", tok):
        raise ValueError(f"'{tok}' is not a number or known name")
    val = int(tok)
    if val < lo or val > hi:
        raise ValueError(f"'{tok}' out of range {lo}-{hi}")
    return val


def _expand_cron_field(field, lo, hi, names=None):
    """Expand one cron field into (sorted list of ints, raw_step_or_None).
    Raises ValueError on invalid input. Day-of-week 7 is mapped to 0."""
    values = set()
    step_raw = None
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty list element")
        base, step = part, None
        if "/" in part:
            base, _, step_s = part.partition("/")
            if not re.fullmatch(r"\d+", step_s):
                raise ValueError(f"invalid step '/{step_s}'")
            step = int(step_s)
            if step < 1:
                raise ValueError("step must be >= 1")
            step_raw = step_raw or step
        if base == "*" or base == "":
            start, end = lo, hi
        elif "-" in base:
            a, _, b = base.partition("-")
            start = _cron_value(a, lo, hi, names)
            end = _cron_value(b, lo, hi, names)
            if end < start:
                raise ValueError(f"range '{base}' has end before start")
        else:
            start = _cron_value(base, lo, hi, names)
            end = hi if step is not None else start
        values.update(range(start, end + 1, step or 1))
    if lo == 0 and hi == 7 and 7 in values:  # day-of-week: 7 -> sunday
        values.discard(7)
        values.add(0)
    return sorted(values), step_raw


def _join_nums(vals, names=None, lo=0):
    if names:
        out = [names[v - lo].capitalize() for v in vals]
    else:
        out = [str(v) for v in vals]
    return ", ".join(out)


def _describe_cron_field(vals, step, lo, hi, unit, names=None):
    """Human description of one expanded cron field."""
    full = list(range(lo, hi + 1))
    if vals == full:
        return f"every {unit}"
    if step and vals == list(range(lo, hi + 1, step)):
        return f"every {step} {unit}s"
    if len(vals) > 1 and vals == list(range(vals[0], vals[-1] + 1)):
        if names:
            return f"{_join_nums([vals[0]], names, lo)}-" \
                   f"{_join_nums([vals[-1]], names, lo)}"
        return f"{vals[0]}-{vals[-1]}"
    return _join_nums(vals, names, lo)


def tool_parse_cron(args):
    expr = args.get("expression", "").strip()
    if not expr:
        return err_result("'expression' is required, e.g. */15 9-18 * * 1-5")
    fields = expr.split()
    if len(fields) != 5:
        return err_result(
            f"a cron expression needs exactly 5 fields (minute hour "
            f"day-of-month month day-of-week), got {len(fields)}")
    specs = [("minute", 0, 59, None, None),
             ("hour", 0, 23, None, None),
             ("day of month", 1, 31, None, None),
             ("month", 1, 12, [m[:3] for m in _MONTH_NAMES], _MONTH_NAMES),
             ("day of week", 0, 7, [d[:3] for d in _DOW_NAMES], _DOW_NAMES)]
    parsed = []
    for (label, lo, hi, names, disp), field in zip(specs, fields):
        try:
            vals, step = _expand_cron_field(field, lo, hi, names)
        except ValueError as e:
            return err_result(f"field '{label}' ({field}): {e}")
        parsed.append((label, vals, step, lo, hi, disp))
    lines = [f"cron: {expr}", ""]
    descs = {}
    for label, vals, step, lo, hi, disp in parsed:
        desc = _describe_cron_field(vals, step, lo, hi, label, disp)
        descs[label] = desc
        lines.append(f"  {label:<13} {desc}")
    summary = (f"Runs: at {descs['minute']} past {descs['hour']}, "
               f"{descs['day of month']} of {descs['month']}, "
               f"on {descs['day of week']}")
    summary = re.sub(r"every day of month of every month, ", "", summary)
    lines += ["", summary]
    return text_result("\n".join(lines))


def tool_generate_password(args):
    length = int(args.get("length", 16))
    if length < 4 or length > 128:
        return err_result("length must be between 4 and 128")
    use_upper = bool(args.get("use_upper", True))
    use_digits = bool(args.get("use_digits", True))
    use_symbols = bool(args.get("use_symbols", True))
    alphabet = string.ascii_lowercase
    if use_upper:
        alphabet += string.ascii_uppercase
    if use_digits:
        alphabet += string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.<>?/"
    password = "".join(secrets.choice(alphabet) for _ in range(length))
    entropy = length * math.log2(len(alphabet))
    lines = [password,
             f"length {length}, alphabet {len(alphabet)} chars, "
             f"~{entropy:.0f} bits of entropy"]
    return text_result("\n".join(lines))


def tool_convert_base(args):
    value = str(args.get("value", "")).strip()
    if not value:
        return err_result("'value' is required, e.g. 255 or 0xFF")
    from_base = int(args.get("from_base", 10))
    to_base = int(args.get("to_base", 16))
    for b in (from_base, to_base):
        if b not in (2, 8, 10, 16):
            return err_result("bases must be 2, 8, 10 or 16")
    try:
        n = int(value, from_base)
    except ValueError:
        return err_result(f"'{value}' is not a valid base-{from_base} number")
    if to_base == 2:
        out = bin(n)
    elif to_base == 8:
        out = oct(n)
    elif to_base == 10:
        out = str(n)
    else:
        out = hex(n)
    return text_result(f"{value} (base {from_base}) = {out} (base {to_base})")


_CASE_TARGETS = ("camelCase", "PascalCase", "snake_case", "kebab-case",
                 "SCREAMING_SNAKE")


def _split_words(text):
    # split on separators, then on camelCase boundaries
    chunks = re.split(r"[\s_\-]+", text.strip())
    words = []
    for chunk in chunks:
        if not chunk:
            continue
        parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", chunk)
        words.extend(p.lower() for p in parts if p)
    return words


def tool_convert_case(args):
    text = args.get("text", "")
    if not text.strip():
        return err_result("'text' is required, e.g. 'hello world example'")
    to = args.get("to", "")
    if to not in _CASE_TARGETS:
        return err_result(f"'to' must be one of: {', '.join(_CASE_TARGETS)}")
    words = _split_words(text)
    if not words:
        return err_result("no words found in 'text'")
    if to == "camelCase":
        out = words[0] + "".join(w.capitalize() for w in words[1:])
    elif to == "PascalCase":
        out = "".join(w.capitalize() for w in words)
    elif to == "snake_case":
        out = "_".join(words)
    elif to == "kebab-case":
        out = "-".join(words)
    else:  # SCREAMING_SNAKE
        out = "_".join(w.upper() for w in words)
    return text_result(out)


def tool_lookup_mime(args):
    ext = (args.get("extension") or "").strip()
    mime = (args.get("mime_type") or "").strip()
    if not ext and not mime:
        return err_result("provide either 'extension' (e.g. .pdf) or "
                          "'mime_type' (e.g. application/pdf)")
    if ext and mime:
        return err_result("provide only one of 'extension' / 'mime_type'")
    if ext:
        if not ext.startswith("."):
            ext = "." + ext
        mimetypes.init()
        guessed, encoding = mimetypes.guess_type("file" + ext)
        if guessed is None:
            return text_result(f"{ext}: no known MIME type")
        out = f"{ext} -> {guessed}"
        if encoding:
            out += f" (encoding: {encoding})"
        return text_result(out)
    mimetypes.init()
    primary = mimetypes.guess_extension(mime)
    all_exts = mimetypes.guess_all_extensions(mime)
    if not all_exts:
        return text_result(f"{mime}: no known file extensions")
    lines = [f"{mime} -> {primary}"]
    others = [e for e in all_exts if e != primary]
    if others:
        lines.append("also: " + ", ".join(others))
    return text_result("\n".join(lines))


def tool_encode_html(args):
    text = args.get("text", "")
    if text == "":
        return err_result("text is empty")
    quote = bool(args.get("quote", True))
    return text_result(html.escape(text, quote=quote))


def tool_decode_html(args):
    text = args.get("text", "")
    if text == "":
        return err_result("text is empty")
    return text_result(html.unescape(text))


_LOREM_WORDS = (
    "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod "
    "tempor incididunt ut labore et dolore magna aliqua ut enim ad minim "
    "veniam quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea "
    "commodo consequat duis aute irure in reprehenderit voluptate velit esse "
    "cillum eu fugiat nulla pariatur excepteur sint occaecat cupidatat non "
    "proident sunt culpa qui officia deserunt mollit anim id est laborum"
).split()


def _lorem_sentence(rng, lo=6, hi=14):
    words = [rng.choice(_LOREM_WORDS) for _ in range(rng.randint(lo, hi))]
    s = " ".join(words)
    return s[0].upper() + s[1:] + "."


def tool_generate_lorem(args):
    unit = (args.get("unit") or "paragraphs").lower()
    try:
        count = int(args.get("count", 3))
    except (TypeError, ValueError):
        return err_result("count must be a number")
    if not 1 <= count <= 100:
        return err_result("count must be between 1 and 100")
    rng = random.Random()
    if unit == "words":
        return text_result(" ".join(rng.choice(_LOREM_WORDS)
                                    for _ in range(count)))
    if unit == "sentences":
        sentences = [_lorem_sentence(rng) for _ in range(count)]
        sentences[0] = "Lorem ipsum dolor sit amet."
        return text_result(" ".join(sentences))
    if unit == "paragraphs":
        paras = []
        for i in range(count):
            sents = [_lorem_sentence(rng) for _ in range(rng.randint(3, 5))]
            if i == 0:
                sents[0] = "Lorem ipsum dolor sit amet, consectetur adipiscing elit."
            paras.append(" ".join(sents))
        return text_result("\n\n".join(paras))
    return err_result("unit: paragraphs|sentences|words")


_UA_BOTS = (
    ("googlebot", "Googlebot"), ("bingbot", "Bingbot"),
    ("duckduckbot", "DuckDuckBot"), ("yandexbot", "YandexBot"),
    ("baiduspider", "Baiduspider"), ("slurp", "Yahoo Slurp"),
    ("ahrefsbot", "AhrefsBot"), ("semrushbot", "SemrushBot"),
)
_UA_CLI = ("curl", "wget", "python-requests", "postmanruntime", "httpie", "go-http-client")
_UA_BROWSERS = (
    (r"edg(?:e|a|ios)?/([\d.]+)", "Microsoft Edge"),
    (r"(?:opr|opera)/?([\d.]*)", "Opera"),
    (r"(?:firefox|fxios)/([\d.]+)", "Firefox"),
    (r"(?:chrome|crios)/([\d.]+)", "Chrome"),
    (r"version/([\d.]+).*safari", "Safari"),
    (r"safari/", "Safari"),
)
_UA_OS = (
    (r"windows nt 10\.0", "Windows 10/11"),
    (r"windows nt 6\.3", "Windows 8.1"),
    (r"windows nt 6\.2", "Windows 8"),
    (r"windows nt 6\.1", "Windows 7"),
    (r"windows", "Windows"),
    (r"mac os x ([\d_]+)", "macOS"),
    (r"android ([\d.]+)", "Android"),
    (r"(?:iphone|ipad|ipod).*os ([\d_]+)", "iOS"),
    (r"(?:iphone|ipad|ipod)", "iOS"),
    (r"linux", "Linux"),
)


def tool_parse_user_agent(args):
    ua = (args.get("user_agent") or "").strip()
    if not ua:
        return err_result("user_agent is empty")
    low = ua.lower()
    browser, version, device = "unknown", "", "desktop"
    for token, name in _UA_BOTS:
        if token in low:
            browser, device = name, "bot"
            break
    if device != "bot":
        m_cli = re.search(r"(" + "|".join(_UA_CLI) + r")/([\d.]+)", low)
        if m_cli:
            browser, version, device = m_cli.group(1), m_cli.group(2), "cli"
    if browser == "unknown":
        for pattern, name in _UA_BROWSERS:
            m = re.search(pattern, low)
            if m:
                browser = name
                version = m.group(1) or ""
                break
    os_name, os_ver = "unknown", ""
    for pattern, name in _UA_OS:
        m = re.search(pattern, low)
        if m:
            os_name = name
            if m.lastindex:
                os_ver = m.group(1).replace("_", ".")
            break
    if device == "desktop":
        if "ipad" in low or ("android" in low and "mobile" not in low):
            device = "tablet"
        elif "mobile" in low or "iphone" in low or "android" in low:
            device = "mobile"
    ver_s = f" {version}" if version else ""
    os_s = f"{os_name} {os_ver}".strip()
    lines = [f"Browser: {browser}{ver_s}",
             f"OS: {os_s}",
             f"Device: {device}",
             f"UA: {ua[:200]}"]
    if browser == "unknown" or os_name == "unknown":
        lines.append("(note: unrecognized parts are reported as 'unknown' - "
                     "UA strings are easily spoofed or exotic)")
    return text_result("\n".join(lines))


_SQL_KEYWORDS = (
    "select|from|where|and|or|not|null|in|is|like|between|as|on|join|inner|"
    "left|right|full|outer|cross|group|by|order|having|limit|offset|insert|"
    "into|values|update|set|delete|create|table|alter|drop|distinct|union|"
    "all|case|when|then|else|end|asc|desc|exists|count|sum|avg|min|max"
)
_SQL_CLAUSE_HEADS = (
    r"group\s+by|order\s+by|insert\s+into|delete\s+from|"
    r"left\s+outer\s+join|right\s+outer\s+join|full\s+outer\s+join|"
    r"left\s+join|right\s+join|inner\s+join|full\s+join|cross\s+join|"
    r"select|from|where|having|limit|offset|values|set|union|join"
)


def tool_format_sql(args):
    sql = (args.get("sql") or "").strip()
    if not sql:
        return err_result("sql is empty")
    strings = []

    def _stash(m):
        strings.append(m.group(0))
        return "\x00%d\x00" % (len(strings) - 1)

    work = re.sub(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", _stash, sql)
    work = re.sub(r"\s+", " ", work).strip()
    work = re.sub(r"\b(?:" + _SQL_KEYWORDS + r")\b",
                  lambda m: m.group(0).upper(), work, flags=re.I)
    work = re.sub(r"\s+(" + _SQL_CLAUSE_HEADS + r")\b", r"\n\1", work,
                  flags=re.I)
    work = re.sub(r"\s+(AND|OR)\b", r"\n  \1", work)
    work = re.sub("\x00(\\d+)\x00",
                  lambda m: strings[int(m.group(1))], work)
    return text_result(work.strip())


def tool_validate_yaml(args):
    text = args.get("text", "")
    if not text.strip():
        return err_result("text is empty")
    problems = []
    flow_stack = []
    block_indent = None  # inside a | or > block scalar body
    for n, line in enumerate(text.splitlines(), 1):
        lead = line[:len(line) - len(line.lstrip())]
        indent = len(line) - len(line.lstrip(" "))
        if "\t" in lead:
            problems.append(f"line {n}: tab in indentation (YAML requires spaces)")
        s = line.strip()
        if block_indent is not None:
            if not s or indent > block_indent:
                continue  # block scalar content is free text
            block_indent = None
        if not s or s.startswith("#"):
            continue
        if re.match(r"^-\s", s) or s in ("---", "...") or s[0] in "!&*":
            continue
        in_s = in_d = False
        for ch in s:
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
        if in_s or in_d:
            problems.append(f"line {n}: unbalanced quote")
        noq = re.sub(r"'[^']*'|\"[^\"]*\"", "", s)
        for ch in noq:
            if ch in "[{":
                flow_stack.append((ch, n))
            elif ch in "]}":
                if not flow_stack:
                    problems.append(f"line {n}: '{ch}' without opening bracket")
                else:
                    op, _ = flow_stack.pop()
                    if "[{".index(op) != "]}".index(ch):
                        problems.append(f"line {n}: mismatched '{ch}'")
        if re.search(r":\s*[|>][+\-\d]*\s*(#.*)?$", s):
            block_indent = indent
            continue
        if ":" not in noq:
            problems.append(f"line {n}: suspicious line without ':' "
                            f"(not a list item/comment/scalar marker): {s[:60]}")
        else:
            key = s.split(":", 1)[0]
            if not key.strip():
                problems.append(f"line {n}: empty key before ':'")
            elif key != key.rstrip():
                problems.append(f"line {n}: trailing space in key '{key.strip()}'")
    for op, n in flow_stack:
        problems.append(f"line {n}: '{op}' never closed")
    if problems:
        return text_result(
            f"Found {len(problems)} problem(s) "
            f"[basic structural check, not a full YAML parse]:\n"
            + "\n".join(problems[:50]))
    return text_result(
        "OK: no structural problems found [basic structural check: tabs, "
        "quote/bracket balance, key shapes - not a full YAML parse]")


def tool_parse_url(args):
    url = (args.get("url") or "").strip()
    if not url:
        return err_result(
            "'url' is required, e.g. https://user@example.com:8080/p?q=1#frag")
    assumed = False
    if "://" not in url:
        url = "https://" + url
        assumed = True
    try:
        p = urllib.parse.urlsplit(url)
        port = p.port  # raises ValueError on a garbage port
    except ValueError as e:
        return err_result(f"cannot parse URL: {e}")
    lines = [f"scheme: {p.scheme}"]
    if p.username:
        lines.append(f"username: {p.username}")
    if p.password:
        lines.append(f"password: {p.password}")
    lines.append(f"host: {p.hostname or '(none)'}")
    if port:
        lines.append(f"port: {port}")
    lines.append(f"path: {p.path or '/'}")
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    if pairs:
        lines.append(f"query parameters ({len(pairs)}):")
        for k, v in pairs:
            lines.append(f"  {k} = {v}")
    elif p.query:
        lines.append(f"query: {p.query}")
    if p.fragment:
        lines.append(f"fragment: {p.fragment}")
    if assumed:
        lines.append("(no scheme given - assumed https://)")
    return text_result("\n".join(lines))


def _jshort(value):
    s = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return s if len(s) <= 80 else s[:77] + "..."


def _json_diff(a, b, path, out, limit):
    if len(out) >= limit:
        return
    here = path or "<root>"
    if isinstance(a, dict) and isinstance(b, dict):
        for k in b:
            if k not in a:
                out.append(f"+ {here}.{k}: {_jshort(b[k])}")
        for k in a:
            if k not in b:
                out.append(f"- {here}.{k}: {_jshort(a[k])}")
            else:
                _json_diff(a[k], b[k], f"{here}.{k}", out, limit)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"~ {here}: array length {len(a)} -> {len(b)}")
        for i in range(min(len(a), len(b))):
            _json_diff(a[i], b[i], f"{here}[{i}]", out, limit)
    elif type(a) is not type(b) or a != b:
        out.append(f"~ {here}: {_jshort(a)} -> {_jshort(b)}")


def tool_json_diff(args):
    a_text = args.get("json_a", "")
    b_text = args.get("json_b", "")
    if not a_text.strip() or not b_text.strip():
        return err_result("both 'json_a' and 'json_b' are required")
    try:
        a = json.loads(a_text)
    except json.JSONDecodeError as e:
        return err_result(f"json_a is invalid at line {e.lineno}: {e.msg}")
    try:
        b = json.loads(b_text)
    except json.JSONDecodeError as e:
        return err_result(f"json_b is invalid at line {e.lineno}: {e.msg}")
    out = []
    _json_diff(a, b, "", out, 100)
    if not out:
        return text_result("documents are identical - no differences")
    header = (f"{len(out)} difference(s)"
              + (" (truncated at 100)" if len(out) >= 100 else ""))
    return text_result(header + ":\n" + "\n".join(out))


def _rel_luminance(r, g, b):
    """WCAG relative luminance of an sRGB color (0..1)."""
    def lin(c):
        c = c / 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def tool_color_contrast(args):
    fg_text = (args.get("foreground") or "").strip()
    bg_text = (args.get("background") or "").strip()
    if not fg_text or not bg_text:
        return err_result(
            "both 'foreground' and 'background' are required, "
            "e.g. #ffffff on #1a1a2e")
    try:
        fg = _parse_color(fg_text)
    except ValueError as e:
        return err_result(f"foreground: {e}")
    try:
        bg = _parse_color(bg_text)
    except ValueError as e:
        return err_result(f"background: {e}")
    l_fg = _rel_luminance(*fg)
    l_bg = _rel_luminance(*bg)
    hi, lo = max(l_fg, l_bg), min(l_fg, l_bg)
    ratio = (hi + 0.05) / (lo + 0.05)

    def mark(ok):
        return "PASS" if ok else "fail"

    lines = [
        f"contrast ratio: {ratio:.2f}:1",
        f"AA  normal text (>= 4.5:1): {mark(ratio >= 4.5)}",
        f"AA  large text / UI components (>= 3:1): {mark(ratio >= 3.0)}",
        f"AAA normal text (>= 7:1): {mark(ratio >= 7.0)}",
        f"AAA large text (>= 4.5:1): {mark(ratio >= 4.5)}",
    ]
    return text_result("\n".join(lines))


def tool_text_stats(args):
    text = args.get("text", "")
    if not text.strip():
        return err_result("text is empty")
    chars = len(text)
    chars_ns = len(re.sub(r"\s", "", text))
    words = re.findall(r"\S+", text)
    n_words = len(words)
    sentences = [s for s in re.split(r"[.!?]+(?:\s|$)", text) if s.strip()]
    paragraphs = [p for p in re.split(r"\n\s*\n", text) if p.strip()]
    stripped = [w.strip(".,;:!?()[]\"'«»-") for w in words]
    avg_word = sum(len(w) for w in stripped) / n_words
    minutes = n_words / 200.0
    reading = (f"{int(minutes)} min" if minutes >= 1
               else f"{max(1, round(minutes * 60))} sec")
    lines = [
        f"characters: {chars} (without spaces: {chars_ns})",
        f"words: {n_words}",
        f"sentences: {len(sentences)}",
        f"paragraphs: {len(paragraphs)}",
        f"average word length: {avg_word:.1f} chars",
        f"reading time (~200 wpm): {reading}",
    ]
    return text_result("\n".join(lines))


# --------------------------------------------------------------------------- #
#  tools schema
# --------------------------------------------------------------------------- #
TOOLS = [
    {"name": "format_json", "description": "Validate and pretty-print a JSON string with configurable indent (default 2, clamped to 0-16) and optional alphabetical key sorting. Use when a minified API response or config blob needs to be readable, or to check whether a string is valid JSON at all. Do NOT use for extracting values from JSON (there is no JSONPath query tool here - format first, then read), nor for validating YAML, XML or other non-JSON formats. Returns: the pretty-printed JSON text; on invalid input an error with the exact line, column, character offset and a snippet of the offending text.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "JSON text to validate/format"},
         "indent": {"type": "number", "description": "spaces per level (default 2, 0-16)"},
         "sort_keys": {"type": "boolean", "description": "sort object keys alphabetically (default false)"}},
         "required": ["text"]}},
    {"name": "encode_base64", "description": "Encode a UTF-8 string to standard base64. Use when embedding small text payloads into headers, data URIs or configs. Do NOT use for hashing or checksums (use hash_text instead) - base64 is a reversible encoding, not a fingerprint - and not for URL-escaping (use encode_url). Returns: a single line with the base64 string. To reverse, use decode_base64; for base64url inside JWTs, use decode_jwt.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "plain text to encode"}},
         "required": ["text"]}},
    {"name": "decode_base64", "description": "Decode standard base64 back to text, with strict validation. Use to inspect encoded config values, headers or data blobs. Do NOT use for the base64url segments of a JWT (use decode_jwt instead) or for percent-encoded URLs (use decode_url). Returns: the decoded UTF-8 text; binary (non-UTF-8) payloads return a size note plus a hex preview of the first 128 bytes; invalid base64 returns an error naming the problem. To encode instead, use encode_base64.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "base64 string to decode, e.g. aGVsbG8="}},
         "required": ["text"]}},
    {"name": "encode_url", "description": "Percent-encode a string for safe use inside a URL (query values, path segments) using UTF-8. The 'safe' parameter lists characters left unescaped (default '/'). Use when building URLs programmatically. Do NOT use for base64-style transport encoding (use encode_base64 instead) or for hashing (use hash_text). Returns: a single line with the percent-encoded string. To reverse, use decode_url.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "text to percent-encode"},
         "safe": {"type": "string", "description": "characters to leave unescaped (default '/')"}},
         "required": ["text"]}},
    {"name": "decode_url", "description": "Decode a percent-encoded URL string (%20, %2F, ...) back to plain UTF-8 text. Use when reading copied URLs, query strings or logs. Do NOT use for base64 data (use decode_base64 instead) - percent-encoding and base64 are different schemes. Returns: a single line with the decoded text. To encode instead, use encode_url.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "percent-encoded string, e.g. hello%20world"}},
         "required": ["text"]}},
    {"name": "hash_text", "description": "Compute a cryptographic hash (md5, sha1, sha256 or sha512; default sha256) of a text string. Use for checksums, cache keys or quick fingerprints of strings. Do NOT use for hashing files on disk (use hash_file instead) or when you need reversible encoding (use encode_base64). Note: md5/sha1 are legacy - fine for checksums, not for security. Returns: a single line '<algorithm>: <hex digest>'.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "text to hash"},
         "algorithm": {"type": "string", "enum": list(_HASH_ALGORITHMS), "description": "hash algorithm (default sha256)"}},
         "required": ["text"]}},
    {"name": "hash_file", "description": "Compute a hash (md5, sha1, sha256 or sha512; default sha256) of a file on disk, read in 64 KB chunks so even large files are cheap. Use to verify downloads, detect changes or compare two copies of a file. Do NOT use for hashing plain strings (use hash_text instead) or for identifying what kind of file it is by name (use lookup_mime). Returns: two lines - '<algorithm>: <hex digest>' and 'file: <path> (<size> bytes)'; a missing or unreadable file returns a clear error. This is the only tool that touches the filesystem, and it is strictly read-only.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "absolute or relative file path"},
         "algorithm": {"type": "string", "enum": list(_HASH_ALGORITHMS), "description": "hash algorithm (default sha256)"}},
         "required": ["path"]}},
    {"name": "generate_uuid", "description": "Generate random version-4 UUIDs (e.g. 3f2b...-...-4...). 'count' requests 1-50 at once (default 1). Use for IDs in code, test fixtures or database rows. Do NOT use for secrets, tokens or passwords (use generate_password instead) - a UUID is an identifier, not a credential; UUIDs are also random, not sequential, so they are not sortable by time. Returns: one UUID per line (a single line when count is 1).",
     "inputSchema": {"type": "object", "properties": {
         "count": {"type": "number", "description": "how many UUIDs (default 1, max 50)"}}}},
    {"name": "convert_timestamp", "description": "Convert between unix timestamps and human-readable dates in both directions: pass 'timestamp' (unix seconds) OR 'datetime_string' (ISO 8601 like 2026-12-23T15:30:00) - exactly one is required, passing both is an error. 'timezone' (default UTC, accepts 'local' or an offset like +03:00) controls the display zone and the zone assumed for naive datetime strings. Use for log analysis, API timestamps and scheduling. Do NOT use for cron schedule expressions (use parse_cron instead) or for time claims inside a JWT (decode_jwt already renders exp/iat/nbf as dates). Returns: a multi-line block with 'Unix timestamp:', 'UTC:', the time in the requested zone (only when not UTC), 'ISO 8601:' and 'Day of week:'; invalid input returns a precise parse error.",
     "inputSchema": {"type": "object", "properties": {
         "timestamp": {"type": "number", "description": "unix seconds since epoch (optional)"},
         "datetime_string": {"type": "string", "description": "ISO 8601 datetime, e.g. 2026-12-23T15:30:00 (optional)"},
         "timezone": {"type": "string", "description": "display zone: 'UTC' (default), 'local' or offset like +03:00"}}}},
    {"name": "decode_jwt", "description": "Decode a JSON Web Token WITHOUT verifying its signature: splits the three dot-separated parts and pretty-prints the header and payload JSON, then highlights the exp/iat/nbf time claims as readable UTC dates with a clear EXPIRED flag when exp is in the past. Use to debug auth issues or inspect what a token claims. Do NOT use to trust or validate a token - signature verification requires the issuer's key and is intentionally out of scope; for plain base64 data outside a JWT, use decode_base64 instead. Returns: a multi-line block with 'Header:' and 'Payload:' pretty-printed JSON sections, an optional 'Time claims:' list, and a closing note that the signature is NOT verified; malformed tokens (wrong part count, bad base64url) return a clear error.",
     "inputSchema": {"type": "object", "properties": {
         "token": {"type": "string", "description": "the JWT, three base64url parts joined by dots"}},
         "required": ["token"]}},
    {"name": "test_regex", "description": "Test a Python-flavoured regular expression against a string and list every match with its text, start-end position, numbered capture groups and named groups. 'flags' accepts any combination of i (ignore case), m (multiline ^$), s (dot matches newline), x (verbose pattern). Use to debug patterns before pasting them into code. Do NOT use for validating JSON structure (use format_json instead) or for comparing two texts line by line (use diff_text). Returns: a numbered match list ('#1: <match> at <start>-<end>' plus group lines), or a 'no matches' note with the input length; an invalid pattern returns the exact compilation error.",
     "inputSchema": {"type": "object", "properties": {
         "pattern": {"type": "string", "description": "regex pattern, e.g. (\\w+)@(\\w+\\.com)"},
         "test_string": {"type": "string", "description": "text to search in"},
         "flags": {"type": "string", "description": "any of i, m, s, x combined, e.g. 'im' (default none)"}},
         "required": ["pattern", "test_string"]}},
    {"name": "diff_text", "description": "Produce a unified diff between two texts (git-style @@ hunks with +/-/context lines). 'context_lines' sets unchanged lines around each change (default 3, clamped to 0-100); 'name_a'/'name_b' label the two sides in the diff header (default a/b). Use to compare config versions, log snippets or two drafts. Do NOT use for finding patterns inside a single text (use test_regex instead) or for validating JSON before comparing (format both sides with format_json first). Returns: the unified diff text with '---'/'+++' header and '@@' hunks, or the note 'inputs are identical - no differences' when there is nothing to show.",
     "inputSchema": {"type": "object", "properties": {
         "text_a": {"type": "string", "description": "original text"},
         "text_b": {"type": "string", "description": "changed text"},
         "context_lines": {"type": "number", "description": "unchanged context lines per hunk (default 3)"},
         "name_a": {"type": "string", "description": "label for the original side (default 'a')"},
         "name_b": {"type": "string", "description": "label for the changed side (default 'b')"}},
         "required": ["text_a", "text_b"]}},
    {"name": "convert_color", "description": "Convert a color between hex, RGB and HSL in any direction: input accepts #ff8800 (or #f80), rgb(255,136,0) or hsl(32,100%,50%). Use when moving colors between CSS, design tools and terminal output. Do NOT use for plain number base conversion (use convert_base instead) or for anything that is not a color. Returns: exactly three lines 'hex: #rrggbb', 'rgb: rgb(r, g, b)' and 'hsl: hsl(h, s%, l%)'; invalid formats or out-of-range values return a clear error listing the accepted forms.",
     "inputSchema": {"type": "object", "properties": {
         "color": {"type": "string", "description": "color as #ff8800 / #f80 / rgb(255,136,0) / hsl(32,100%,50%)"}},
         "required": ["color"]}},
    {"name": "parse_cron", "description": "Explain a standard 5-field cron expression (minute hour day-of-month month day-of-week) in plain language. Supports *, lists (1,15), ranges (9-18), steps (*/15), month/day names (jan, mon) and day-of-week 0-7 (both 0 and 7 are Sunday). Use to verify what a crontab line actually does before deploying it. Do NOT use for converting concrete dates or times (use convert_timestamp instead) or for 6/7-field expressions with seconds or year - those are not supported. Returns: a per-field breakdown ('minute', 'hour', 'day of month', 'month', 'day of week') plus a one-line 'Runs:' summary; invalid fields return an error naming the field and the problem.",
     "inputSchema": {"type": "object", "properties": {
         "expression": {"type": "string", "description": "5-field cron expression, e.g. */15 9-18 * * 1-5"}},
         "required": ["expression"]}},
    {"name": "generate_password", "description": "Generate a cryptographically secure random password using the OS CSPRNG (Python secrets module). 'length' is 4-128 (default 16); 'use_upper', 'use_digits' and 'use_symbols' (all default true) shape the alphabet, lowercase letters are always included. Use for new accounts, API secret placeholders or test credentials. Do NOT use for stable identifiers (use generate_uuid instead) or for deriving keys or hashes from an existing secret - this generates fresh randomness only. Returns: two lines - the password itself, then 'length <N>, alphabet <M> chars, ~<E> bits of entropy'.",
     "inputSchema": {"type": "object", "properties": {
         "length": {"type": "number", "description": "password length 4-128 (default 16)"},
         "use_upper": {"type": "boolean", "description": "include A-Z (default true)"},
         "use_digits": {"type": "boolean", "description": "include 0-9 (default true)"},
         "use_symbols": {"type": "boolean", "description": "include !@#$%^&*()-_=+[]{};:,.<>?/ (default true)"}}}},
    {"name": "convert_base", "description": "Convert an integer between binary, octal, decimal and hexadecimal. 'value' is the number as a string (prefixes like 0x/0b/0o are accepted), 'from_base' and 'to_base' are 2, 8, 10 or 16 (defaults 10 and 16). Use for bit masks, permission values (chmod 755) and address math. Do NOT use for color values (use convert_color instead), for floating-point numbers or for anything that is not an integer. Returns: a single line '<value> (base <from>) = <converted> (base <to>)' with the matching 0b/0o/0x prefix; a value that does not fit 'from_base' returns a clear error.",
     "inputSchema": {"type": "object", "properties": {
         "value": {"type": "string", "description": "number to convert, e.g. 255 or 0xFF"},
         "from_base": {"type": "number", "description": "source base 2/8/10/16 (default 10)"},
         "to_base": {"type": "number", "description": "target base 2/8/10/16 (default 16)"}},
         "required": ["value"]}},
    {"name": "convert_case", "description": "Convert text between programming naming styles: camelCase, PascalCase, snake_case, kebab-case or SCREAMING_SNAKE ('to' parameter). Input words are detected automatically across spaces, underscores, hyphens and existing camelCase. Use when renaming identifiers across languages or matching a codebase convention. Do NOT use for upper/lower-casing whole sentences, transliteration or prose formatting - this is for code identifiers only. Returns: a single line with the converted string; an unknown 'to' value returns an error listing the valid options.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "text to convert, e.g. 'hello world example'"},
         "to": {"type": "string", "enum": list(_CASE_TARGETS), "description": "target naming style"}},
         "required": ["text", "to"]}},
    {"name": "lookup_mime", "description": "Look up the MIME type for a file extension, or the file extensions for a MIME type, using the system mimetypes database. Exactly one of 'extension' or 'mime_type' is required - passing both is an error, passing neither is an error. Use when setting Content-Type headers or validating uploads. Do NOT use for detecting a file's actual content (this maps names only; use hash_file to compare or fingerprint files) or for any base64/URL decoding. Returns: extension direction: a single line '<ext> -> <mime type>' (with '(encoding: ...)' appended for compressed types like .gz), or '<ext>: no known MIME type' for an unknown extension - it is NOT guessed as application/octet-stream; mime_type direction: '<mime> -> <primary ext>' plus an optional 'also: <other exts>' line, or '<mime>: no known file extensions'.",
     "inputSchema": {"type": "object", "properties": {
         "extension": {"type": "string", "description": "file extension, with or without the leading dot, e.g. '.pdf' or 'pdf'; exactly one of extension / mime_type is required - passing both is an error"},
         "mime_type": {"type": "string", "description": "MIME type, e.g. 'application/pdf'; exactly one of extension / mime_type is required - passing both is an error"}}}},
    {"name": "encode_html", "description": "Escape text into HTML entities: & < > always, plus double and single quotes when quote=true (default). Use when injecting user text into HTML pages or attributes to prevent breakage or XSS. Do NOT use for URL percent-encoding (use encode_url) or for the reverse operation (use decode_html). Returns: the escaped string on a single line; empty input returns an error.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "text to escape, e.g. <b>Tom & Jerry</b>"},
         "quote": {"type": "boolean", "description": "also escape quotes (default true)"}},
         "required": ["text"]}},
    {"name": "decode_html", "description": "Convert HTML entities back to plain text: named references (&amp;, &lt;, &nbsp;, ...) and numeric ones (&#65;, &#x41;). Use when reading scraped HTML or API payloads that arrive entity-escaped. Do NOT use for URL percent-decoding (use decode_url) or for stripping HTML tags - this resolves entities only. Returns: the decoded text; unknown or malformed entities are left as-is (html.unescape behaviour) rather than producing an error.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "entity-escaped text, e.g. &lt;b&gt;Tom &amp; Jerry&lt;/b&gt;"}},
         "required": ["text"]}},
    {"name": "generate_lorem", "description": "Generate lorem ipsum placeholder text from the classic word pool. 'unit' chooses paragraphs (default, 3-5 sentences each), sentences or words; 'count' sets how many (1-100, default 3). Use when mocking layouts, filling CMS drafts or testing text rendering. Do NOT use for security tokens or unique IDs (use generate_password / generate_uuid) - this is pseudo-random filler, not trustworthy randomness. Returns: paragraphs separated by blank lines (the first starts with 'Lorem ipsum dolor sit amet'); a single line for sentences/words units.",
     "inputSchema": {"type": "object", "properties": {
         "unit": {"type": "string", "enum": ["paragraphs", "sentences", "words"], "description": "what to generate (default paragraphs)"},
         "count": {"type": "number", "description": "how many units, 1-100 (default 3)"}}}},
    {"name": "parse_user_agent", "description": "Break down a User-Agent string into browser with version, operating system and device type (desktop / mobile / tablet / bot / cli) using common UA token patterns. Use when triaging access logs or analytics entries. Do NOT use for authoritative client detection - UA strings are trivially spoofed, and exotic agents come back as 'unknown'. Returns: Browser, OS and Device lines plus the inspected UA (truncated at 200 chars); unrecognized parts are reported as 'unknown' with a note rather than guessed.",
     "inputSchema": {"type": "object", "properties": {
         "user_agent": {"type": "string", "description": "raw User-Agent header value"}},
         "required": ["user_agent"]}},
    {"name": "format_sql", "description": "Basic SQL pretty-printing: uppercases keywords, normalizes whitespace and breaks lines before main clauses (SELECT, FROM, WHERE, GROUP BY, JOINs, indented AND/OR, ...). Use to make a minified query readable before reviewing it. Do NOT use to validate SQL - this is a formatter, not a parser: dialect-specific syntax passes through untouched and string literals are preserved verbatim. Returns: the reformatted query text; empty input returns an error.",
     "inputSchema": {"type": "object", "properties": {
         "sql": {"type": "string", "description": "SQL query in any formatting, e.g. select id,name from users where id=1 and name='x'"}},
         "required": ["sql"]}},
    {"name": "validate_yaml", "description": "Conservative structural sanity check for YAML text without a full parser: tab indentation, unbalanced quotes, unbalanced flow brackets [ ] { }, empty keys and suspicious mapping lines without ':'. Use to catch common hand-edit mistakes before feeding the file to a real parser. Do NOT use as authoritative validation - semantics, anchors, tags and multi-document issues are out of scope; block scalar bodies (| and >) are skipped, not checked. Returns: an 'OK' line when clean, otherwise a numbered list of problems with line numbers (max 50).",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "YAML text to check"}},
         "required": ["text"]}},
    {"name": "parse_url", "description": "Break a URL into its parts: scheme, username/password (when present), host, port, path, every query parameter as a key = value line, and the fragment. A missing scheme is assumed to be https and flagged as such. Use when debugging callbacks, redirects or hand-built links. Do NOT use for percent-decoding individual values (use decode_url on them after parsing) or for validating that the host actually exists - this is string-level parsing only, no network. Returns: one line per component plus a per-parameter breakdown; an unparseable URL returns a clear error.",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string", "description": "URL to parse, e.g. https://user@example.com:8080/path?a=1&b=2#top"}},
         "required": ["url"]}},
    {"name": "json_diff", "description": "Structural diff of two JSON documents: recursively reports added keys (+), removed keys (-) and changed values (~ old -> new), descending into nested objects and arrays; array length changes are noted. Booleans and numbers are compared strictly (true is not 1). Use to compare two API responses, config versions or before/after states. Do NOT use for plain text comparison (use diff_text instead) or to validate JSON syntax alone (use format_json). Returns: a header with the difference count plus one line per difference (max 100, flagged when truncated), or the note 'documents are identical - no differences'; invalid JSON on either side returns an error naming the side and line.",
     "inputSchema": {"type": "object", "properties": {
         "json_a": {"type": "string", "description": "first JSON document"},
         "json_b": {"type": "string", "description": "second JSON document"}},
         "required": ["json_a", "json_b"]}},
    {"name": "color_contrast", "description": "Compute the WCAG contrast ratio between two colors (foreground/background) in any accepted format (#ff8800, #f80, rgb(...), hsl(...)) and report PASS/fail for AA normal text (4.5:1), AA large text and UI components (3:1), AAA normal (7:1) and AAA large (4.5:1). Use when checking readability of text/background pairs, theming or accessibility audits. Do NOT use for converting between color formats (use convert_color) - this tool only measures contrast. Returns: the ratio as 'X.XX:1' plus four verdict lines; an unrecognized color returns an error naming the side and the accepted formats.",
     "inputSchema": {"type": "object", "properties": {
         "foreground": {"type": "string", "description": "text color, e.g. #ffffff"},
         "background": {"type": "string", "description": "background color, e.g. #1a1a2e"}},
         "required": ["foreground", "background"]}},
    {"name": "text_stats", "description": "Count characters (with and without spaces), words, sentences, paragraphs, average word length and estimated reading time at ~200 wpm for a piece of text. Sentence and paragraph detection is a heuristic (splits on .!? followed by whitespace, and on blank lines). Use for length checks, blog-post estimates or readability ballparks. Do NOT use for diffing two texts (use diff_text) or for linguistic analysis beyond counting. Returns: six lines - characters, words, sentences, paragraphs, average word length, reading time; empty input returns an error.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "text to analyze"}},
         "required": ["text"]}},
]

# MCP annotations: помогают клиенту понять безопасность инструментов
_ANNOTATIONS = {
    "format_json": {"readOnlyHint": True, "destructiveHint": False},
    "encode_base64": {"readOnlyHint": True, "destructiveHint": False},
    "decode_base64": {"readOnlyHint": True, "destructiveHint": False},
    "encode_url": {"readOnlyHint": True, "destructiveHint": False},
    "decode_url": {"readOnlyHint": True, "destructiveHint": False},
    "hash_text": {"readOnlyHint": True, "destructiveHint": False},
    "hash_file": {"readOnlyHint": True, "destructiveHint": False},
    "generate_uuid": {"readOnlyHint": True, "destructiveHint": False},
    "convert_timestamp": {"readOnlyHint": True, "destructiveHint": False},
    "decode_jwt": {"readOnlyHint": True, "destructiveHint": False},
    "test_regex": {"readOnlyHint": True, "destructiveHint": False},
    "diff_text": {"readOnlyHint": True, "destructiveHint": False},
    "convert_color": {"readOnlyHint": True, "destructiveHint": False},
    "parse_cron": {"readOnlyHint": True, "destructiveHint": False},
    "generate_password": {"readOnlyHint": True, "destructiveHint": False},
    "convert_base": {"readOnlyHint": True, "destructiveHint": False},
    "convert_case": {"readOnlyHint": True, "destructiveHint": False},
    "lookup_mime": {"readOnlyHint": True, "destructiveHint": False},
    "encode_html": {"readOnlyHint": True, "destructiveHint": False},
    "decode_html": {"readOnlyHint": True, "destructiveHint": False},
    "generate_lorem": {"readOnlyHint": True, "destructiveHint": False},
    "parse_user_agent": {"readOnlyHint": True, "destructiveHint": False},
    "format_sql": {"readOnlyHint": True, "destructiveHint": False},
    "validate_yaml": {"readOnlyHint": True, "destructiveHint": False},
    "parse_url": {"readOnlyHint": True, "destructiveHint": False},
    "json_diff": {"readOnlyHint": True, "destructiveHint": False},
    "color_contrast": {"readOnlyHint": True, "destructiveHint": False},
    "text_stats": {"readOnlyHint": True, "destructiveHint": False},
}

for _tool in TOOLS:
    _tool["annotations"] = _ANNOTATIONS.get(
        _tool["name"], {"readOnlyHint": True, "destructiveHint": False})

HANDLERS = {
    "format_json": tool_format_json,
    "encode_base64": tool_encode_base64,
    "decode_base64": tool_decode_base64,
    "encode_url": tool_encode_url,
    "decode_url": tool_decode_url,
    "hash_text": tool_hash_text,
    "hash_file": tool_hash_file,
    "generate_uuid": tool_generate_uuid,
    "convert_timestamp": tool_convert_timestamp,
    "decode_jwt": tool_decode_jwt,
    "test_regex": tool_test_regex,
    "diff_text": tool_diff_text,
    "convert_color": tool_convert_color,
    "parse_cron": tool_parse_cron,
    "generate_password": tool_generate_password,
    "convert_base": tool_convert_base,
    "convert_case": tool_convert_case,
    "lookup_mime": tool_lookup_mime,
    "encode_html": tool_encode_html,
    "decode_html": tool_decode_html,
    "generate_lorem": tool_generate_lorem,
    "parse_user_agent": tool_parse_user_agent,
    "format_sql": tool_format_sql,
    "validate_yaml": tool_validate_yaml,
    "parse_url": tool_parse_url,
    "json_diff": tool_json_diff,
    "color_contrast": tool_color_contrast,
    "text_stats": tool_text_stats,
}


# --------------------------------------------------------------------------- #
#  JSON-RPC plumbing
# --------------------------------------------------------------------------- #
def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(msg):
    method = msg.get("method", "")
    mid = msg.get("id")

    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}}})
    elif method == "notifications/initialized":
        pass
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name", "")
        args = params.get("arguments", {}) or {}
        handler = HANDLERS.get(name)
        if not handler:
            send({"jsonrpc": "2.0", "id": mid,
                  "result": err_result("Unknown tool: " + name)})
            return
        try:
            send({"jsonrpc": "2.0", "id": mid, "result": handler(args)})
        except Exception as exc:
            send({"jsonrpc": "2.0", "id": mid, "result": err_result(str(exc)[:500])})
    else:
        if mid is not None:
            send({"jsonrpc": "2.0", "id": mid,
                  "error": {"code": -32601, "message": "Method not found: " + method}})


def main():
    if sys.stdin.isatty():
        print(f"{SERVER_NAME} {SERVER_VERSION}")
        print("This is an MCP server: it works through an AI client (Claude Desktop,")
        print("Cursor, etc.), not standalone. Add it to your client config -")
        print("example from README.md:")
        print()
        print('  "mcpServers": {')
        print('    "dev-tools": {')
        print('      "command": "python",')
        print(f'      "args": ["{os.path.abspath(__file__)}"]')
        print("    }")
        print("  }")
        print()
        input("Press Enter to exit...")
        return
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.write(f"{SERVER_NAME} {SERVER_VERSION} running (stdio)\n")
    sys.stderr.flush()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        try:
            handle(msg)
        except Exception as exc:
            sys.stderr.write(f"handle error: {exc}\n")
            sys.stderr.flush()


if __name__ == "__main__":
    main()
