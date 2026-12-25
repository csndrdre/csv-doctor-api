"""
Deterministic messy CSV/TSV normalization, encoding repair, schema inference,
and PII redaction engine. Zero heavy external dependencies.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

NULL_TOKENS = {"", "na", "n/a", "null", "none", "nan", "nil", "-", "--", "undefined"}
TRUE_TOKENS = {"true", "yes", "y", "1", "on"}
FALSE_TOKENS = {"false", "no", "n", "0", "off"}

# Precompiled regexes for speed and safety
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

US_CURRENCY_RE = re.compile(r"^([+-]?)\s*(\()?[\$£€¥]?\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?\s*(\)?)\s*(%)?$")
EU_CURRENCY_RE = re.compile(r"^([+-]?)\s*(\()?[\$£€¥]?\s*(\d{1,3}(?:\.\d{3})+),(\d+)\s*[\$£€¥]?\s*(\)?)\s*(%)?$")
EU_SIMPLE_DEC_RE = re.compile(r"^([+-]?)\s*[\$£€¥]?\s*(\d+),(\d{1,4})\s*[\$£€¥]?\s*(%)?$")
TRAILING_CURR_RE = re.compile(r"^([+-]?)\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d+))?\s*[\$£€¥]\s*$")

DATE_FORMATS_US = (
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%Y.%m.%d",
    "%m/%d/%Y",
    "%m-%d-%Y",
    "%d-%b-%Y",
    "%d %b %Y",
    "%b %d, %Y",
    "%B %d, %Y",
    "%d/%m/%Y",
)

DATE_FORMATS_EU = (
    "%Y-%m-%d",
    "%Y/%m/%d",
    "%Y.%m.%d",
    "%d/%m/%Y",
    "%d-%m-%Y",
    "%d.%m.%Y",
    "%d-%b-%Y",
    "%d %b %Y",
    "%b %d, %Y",
    "%B %d, %Y",
    "%m/%d/%Y",
)

HeaderStyle = Literal["snake_case", "camelCase", "keep"]
DateOrder = Literal["US", "EU"]


@dataclass
class CleanOptions:
    delimiter: str | None = None
    header_style: HeaderStyle = "snake_case"
    trim_whitespace: bool = True
    drop_empty_rows: bool = True
    deduplicate_rows: bool = True
    normalize_nulls: bool = True
    coerce_numbers: bool = True
    coerce_dates: bool = True
    coerce_booleans: bool = True
    date_order: DateOrder = "US"
    redact_pii: bool = False
    has_header: bool = True


@dataclass
class CleanResult:
    encoding_detected: str
    delimiter_detected: str
    headers: list[str]
    records: list[dict[str, Any]]
    clean_csv: str
    schema: list[dict[str, Any]]
    stats: dict[str, Any]
    fixes_applied: list[str] = field(default_factory=list)


def decode_bytes(raw: bytes) -> tuple[str, str]:
    """Decode arbitrary CSV bytes cleanly without crashing on Windows-1252 or UTF-8 BOM."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig"), "utf-8-sig"
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8-replace"


def sanitize_text(text: str) -> tuple[str, list[str]]:
    fixes: list[str] = []
    if "\x00" in text:
        text = text.replace("\x00", "")
        fixes.append("Removed null bytes")
    # Normalize smart quotes and non-breaking spaces
    replacements = {
        "\u00a0": " ",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
    }
    replaced = False
    for old, new in replacements.items():
        if old in text:
            text = text.replace(old, new)
            replaced = True
    if replaced:
        fixes.append("Normalized non-breaking spaces / smart punctuation")
    return text, fixes


def detect_delimiter(text: str, forced: str | None = None) -> str:
    if forced:
        return "\t" if forced == "\\t" else forced[0]
    sample_lines = [ln for ln in text.splitlines() if ln.strip()][:20]
    sample = "\n".join(sample_lines)
    if not sample:
        return ","

    candidates = [",", ";", "\t", "|"]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters="".join(candidates))
        if dialect.delimiter in candidates:
            # Guard against false sniffer picks on consistent semicolon/pipe/tab data
            counts = {d: sum(ln.count(d) for ln in sample_lines) for d in candidates}
            if counts[dialect.delimiter] > 0:
                return dialect.delimiter
    except csv.Error:
        pass

    # Fallback: pick candidate with highest consistent per-line count
    best_delim = ","
    best_score = -1.0
    for d in candidates:
        per_line = [ln.count(d) for ln in sample_lines]
        non_zero = [c for c in per_line if c > 0]
        if not non_zero:
            continue
        avg = sum(non_zero) / len(sample_lines)
        variance = sum((c - avg) ** 2 for c in per_line) / max(1, len(per_line))
        score = avg / (1.0 + variance)
        if score > best_score:
            best_score = score
            best_delim = d
    return best_delim


def normalize_header_name(name: str, style: HeaderStyle, index: int) -> str:
    cleaned = name.strip()
    if not cleaned:
        return f"column_{index + 1}" if style != "camelCase" else f"column{index + 1}"
    if style == "keep":
        return cleaned

    # Strip parentheses/symbols into spaces, split CamelCase boundaries
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", cleaned)
    s = re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()
    if not s:
        s = f"column_{index + 1}"
    if s[0].isdigit():
        s = f"col_{s}"

    if style == "snake_case":
        return s
    parts = [p for p in s.split("_") if p]
    return parts[0] + "".join(p.capitalize() for p in parts[1:])


def deduplicate_headers(headers: list[str]) -> tuple[list[str], int]:
    seen: dict[str, int] = {}
    out: list[str] = []
    dupes = 0
    for h in headers:
        if h not in seen:
            seen[h] = 1
            out.append(h)
        else:
            dupes += 1
            seen[h] += 1
            candidate = f"{h}_{seen[h]}"
            while candidate in seen:
                seen[h] += 1
                candidate = f"{h}_{seen[h]}"
            seen[candidate] = 1
            out.append(candidate)
    return out, dupes


def redact_pii_value(val: str) -> tuple[str, int]:
    hits = 0

    def _sub(pattern: re.Pattern[str], token: str, s: str) -> str:
        nonlocal hits
        new_s, n = pattern.subn(token, s)
        hits += n
        return new_s

    out = _sub(EMAIL_RE, "[REDACTED_EMAIL]", val)
    out = _sub(SSN_RE, "[REDACTED_SSN]", out)
    out = _sub(PHONE_RE, "[REDACTED_PHONE]", out)
    # Only redact card-like numbers with >=13 digits (avoid clobbering ordinary short IDs)
    def _card_repl(m: re.Match[str]) -> str:
        nonlocal hits
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19:
            hits += 1
            return "[REDACTED_CARD]"
        return m.group(0)

    out = CARD_RE.sub(_card_repl, out)
    return out, hits


def try_parse_number(val: str) -> int | float | None:
    s = val.strip()
    if not s:
        return None
    # Reject strings with letters except leading/trailing currency signs handled below
    if any(ch.isalpha() for ch in s):
        return None
    # Avoid converting phone-like or zip-like leading-zero strings (e.g. "00412")
    if re.fullmatch(r"0\d+", s):
        return None

    # Trailing currency: "1,234.50 €"
    m_tr = TRAILING_CURR_RE.match(s)
    if m_tr:
        sign = -1 if m_tr.group(1) == "-" else 1
        num_str = m_tr.group(2).replace(",", "") + (f".{m_tr.group(3)}" if m_tr.group(3) else "")
        return round(sign * float(num_str), 6) if "." in num_str else sign * int(num_str)

    # EU thousands with comma decimal: "1.234,50 €" or "€ 1.234,50"
    m_eu = EU_CURRENCY_RE.match(s)
    if m_eu:
        sign_tok, lparen, int_part, dec_part, rparen, pct = m_eu.groups()
        if bool(lparen) != bool(rparen):
            return None
        sign = -1 if (sign_tok == "-" or lparen) else 1
        val_f = sign * float(f"{int_part.replace('.', '')}.{dec_part}")
        return round(val_f / 100.0, 6) if pct else round(val_f, 6)

    # Simple EU decimal with currency or percent, e.g. "€ 49,95" or "12,5%"
    if any(sym in s for sym in ("€", "£", "$", "¥", "%")):
        m_eus = EU_SIMPLE_DEC_RE.match(s)
        if m_eus:
            sign_tok, int_part, dec_part, pct = m_eus.groups()
            sign = -1 if sign_tok == "-" else 1
            val_f = sign * float(f"{int_part}.{dec_part}")
            return round(val_f / 100.0, 6) if pct else round(val_f, 6)

    # US / standard currency, accounting negatives "(45.20)", percentages "15%"
    m_us = US_CURRENCY_RE.match(s)
    if m_us:
        sign_tok, lparen, int_part, dec_part, rparen, pct = m_us.groups()
        if bool(lparen) != bool(rparen):
            return None
        sign = -1 if (sign_tok == "-" or lparen) else 1
        clean_int = int_part.replace(",", "")
        if dec_part is not None or pct:
            val_f = sign * float(f"{clean_int}.{dec_part or '0'}")
            return round(val_f / 100.0, 6) if pct else round(val_f, 6)
        return sign * int(clean_int)

    return None


def try_parse_date(val: str, date_order: DateOrder) -> str | None:
    s = val.strip()
    if len(s) < 6 or len(s) > 32:
        return None
    # Quick guard: must contain a date separator or space
    if not any(ch in s for ch in ("-", "/", ".", " ")):
        return None
    formats = DATE_FORMATS_US if date_order == "US" else DATE_FORMATS_EU
    for fmt in formats:
        try:
            dt = datetime.strptime(s, fmt)
            if 1900 <= dt.year <= 2100:
                return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def infer_column_type(values: list[Any]) -> str:
    non_null = [v for v in values if v is not None and v != ""]
    if not non_null:
        return "empty"
    if all(isinstance(v, bool) for v in non_null):
        return "boolean"
    if all(isinstance(v, int) and not isinstance(v, bool) for v in non_null):
        return "integer"
    if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in non_null):
        return "float"
    if all(isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) for v in non_null):
        return "date"
    return "string"


def clean_csv_bytes(raw: bytes, opts: CleanOptions | None = None) -> CleanResult:
    opts = opts or CleanOptions()
    text, encoding = decode_bytes(raw)
    text, text_fixes = sanitize_text(text)
    fixes: list[str] = list(text_fixes)
    if encoding != "utf-8":
        fixes.append(f"Decoded non-UTF8 input ({encoding})")

    delimiter = detect_delimiter(text, opts.delimiter)
    if delimiter != ",":
        label = "TAB" if delimiter == "\t" else repr(delimiter)
        fixes.append(f"Normalized delimiter {label} -> ','")

    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    raw_rows = list(reader)

    if not raw_rows:
        return CleanResult(
            encoding_detected=encoding,
            delimiter_detected=delimiter,
            headers=[],
            records=[],
            clean_csv="",
            schema=[],
            stats={
                "input_rows": 0,
                "output_rows": 0,
                "empty_rows_dropped": 0,
                "duplicate_rows_dropped": 0,
                "ragged_rows_repaired": 0,
                "pii_redactions": 0,
            },
            fixes_applied=fixes,
        )

    # Trim header/data cells first if requested
    if opts.has_header:
        # Skip leading completely blank lines before header
        first_idx = 0
        while first_idx < len(raw_rows) and all(not c.strip() for c in raw_rows[first_idx]):
            first_idx += 1
        if first_idx > 0:
            fixes.append(f"Skipped {first_idx} leading blank line(s) before header")
        if first_idx >= len(raw_rows):
            raw_headers: list[str] = []
            data_rows: list[list[str]] = []
        else:
            raw_headers = raw_rows[first_idx]
            data_rows = raw_rows[first_idx + 1 :]
    else:
        max_cols = max(len(r) for r in raw_rows)
        raw_headers = [f"column_{i + 1}" for i in range(max_cols)]
        data_rows = raw_rows

    norm_headers = [normalize_header_name(h, opts.header_style, i) for i, h in enumerate(raw_headers)]
    headers, dup_header_count = deduplicate_headers(norm_headers)
    if norm_headers != [h.strip() for h in raw_headers]:
        fixes.append(f"Normalized headers ({opts.header_style})")
    if dup_header_count:
        fixes.append(f"Deduplicated {dup_header_count} duplicate header name(s)")

    expected_cols = len(headers)
    empty_dropped = 0
    ragged_repaired = 0
    dupes_dropped = 0
    pii_hits = 0
    nulls_normalized = 0
    numbers_coerced = 0
    dates_coerced = 0

    cleaned_rows_str: list[list[str | None]] = []
    seen_row_keys: set[tuple[str | None, ...]] = set()

    for row in data_rows:
        cells = [c.strip() if opts.trim_whitespace else c for c in row]
        if opts.drop_empty_rows and all(c == "" for c in cells):
            empty_dropped += 1
            continue

        if len(cells) < expected_cols:
            cells.extend([""] * (expected_cols - len(cells)))
            ragged_repaired += 1
        elif len(cells) > expected_cols and expected_cols > 0:
            # Preserve overflow safely inside last column rather than silently dropping data
            overflow = " | ".join(cells[expected_cols - 1 :])
            cells = cells[: expected_cols - 1] + [overflow]
            ragged_repaired += 1

        processed: list[str | None] = []
        for c in cells:
            if opts.normalize_nulls and c.strip().lower() in NULL_TOKENS:
                if c != "":
                    nulls_normalized += 1
                processed.append(None)
                continue
            if opts.redact_pii:
                c, hits = redact_pii_value(c)
                pii_hits += hits
            processed.append(c)

        row_key = tuple(processed)
        if opts.deduplicate_rows:
            if row_key in seen_row_keys:
                dupes_dropped += 1
                continue
            seen_row_keys.add(row_key)

        cleaned_rows_str.append(processed)

    # Column-wise boolean check (only coerce boolean if ENTIRE non-null column is boolean tokens!)
    bool_cols: set[int] = set()
    if opts.coerce_booleans and cleaned_rows_str:
        for col_idx in range(expected_cols):
            non_null = [r[col_idx] for r in cleaned_rows_str if r[col_idx] is not None]
            if non_null and all(str(v).strip().lower() in (TRUE_TOKENS | FALSE_TOKENS) for v in non_null):
                # Avoid turning pure numeric 0/1 columns into bool if user has numeric quantities? Keep only explicit text bools
                if any(str(v).strip().lower() in {"true", "false", "yes", "no"} for v in non_null):
                    bool_cols.add(col_idx)

    # Coerce values per cell
    records: list[dict[str, Any]] = []
    col_values: list[list[Any]] = [[] for _ in range(expected_cols)]

    for r in cleaned_rows_str:
        rec: dict[str, Any] = {}
        for i, h in enumerate(headers):
            raw_v = r[i]
            val: Any = raw_v
            if raw_v is not None:
                if i in bool_cols:
                    val = raw_v.strip().lower() in TRUE_TOKENS
                else:
                    parsed_num = try_parse_number(raw_v) if opts.coerce_numbers else None
                    if parsed_num is not None:
                        val = parsed_num
                        if str(parsed_num) != raw_v:
                            numbers_coerced += 1
                    elif opts.coerce_dates:
                        parsed_dt = try_parse_date(raw_v, opts.date_order)
                        if parsed_dt is not None:
                            val = parsed_dt
                            if parsed_dt != raw_v:
                                dates_coerced += 1
            rec[h] = val
            col_values[i].append(val)
        records.append(rec)

    if empty_dropped:
        fixes.append(f"Dropped {empty_dropped} empty row(s)")
    if ragged_repaired:
        fixes.append(f"Repaired {ragged_repaired} ragged row(s)")
    if dupes_dropped:
        fixes.append(f"Removed {dupes_dropped} duplicate row(s)")
    if nulls_normalized:
        fixes.append(f"Standardized {nulls_normalized} null-like token(s)")
    if numbers_coerced:
        fixes.append(f"Normalized {numbers_coerced} formatted number/currency value(s)")
    if dates_coerced:
        fixes.append(f"Standardized {dates_coerced} date value(s) to ISO-8601")
    if pii_hits:
        fixes.append(f"Redacted {pii_hits} PII item(s)")

    # Build clean RFC-4180 UTF-8 CSV output
    out_buf = io.StringIO()
    writer = csv.writer(out_buf, lineterminator="\n")
    writer.writerow(headers)
    for rec in records:
        writer.writerow(["" if rec[h] is None else rec[h] for h in headers])

    schema = []
    for i, h in enumerate(headers):
        vals = col_values[i]
        null_cnt = sum(1 for v in vals if v is None or v == "")
        non_null_vals = [v for v in vals if v is not None and v != ""]
        unique_cnt = len({str(v) for v in non_null_vals})
        schema.append(
            {
                "name": h,
                "inferred_type": infer_column_type(vals),
                "null_count": null_cnt,
                "unique_count": unique_cnt,
                "sample_values": non_null_vals[:3],
            }
        )

    return CleanResult(
        encoding_detected=encoding,
        delimiter_detected=delimiter,
        headers=headers,
        records=records,
        clean_csv=out_buf.getvalue(),
        schema=schema,
        stats={
            "input_rows": len(data_rows),
            "output_rows": len(records),
            "columns": expected_cols,
            "empty_rows_dropped": empty_dropped,
            "duplicate_rows_dropped": dupes_dropped,
            "ragged_rows_repaired": ragged_repaired,
            "nulls_normalized": nulls_normalized,
            "numbers_coerced": numbers_coerced,
            "dates_coerced": dates_coerced,
            "pii_redactions": pii_hits,
        },
        fixes_applied=fixes,
    )
