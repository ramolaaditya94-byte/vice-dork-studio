"""
Canonical Google Dork Query Builder, Escaper & Syntax Validator.
Project 6: Web Panel for Advanced Google Dorking (TSN Security Educational OSINT)
"""

import re
from datetime import datetime
from typing import Any, Dict, List, Tuple
from urllib.parse import quote_plus


OPERATOR_PREFIX_RE = re.compile(
    r"^(site|filetype|ext|intitle|allintitle|inurl|allinurl|intext|allintext|after|before|related|cache|link|inanchor):",
    re.IGNORECASE,
)


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _strip_prefix(token: str, expected_prefixes: Tuple[str, ...]) -> str:
    """Remove accidental duplicate operator prefix if user typed e.g. 'site:example.com' inside site field."""
    cleaned = token.strip()
    lower = cleaned.lower()
    for p in expected_prefixes:
        if lower.startswith(p + ":"):
            cleaned = cleaned[len(p) + 1 :].strip()
            break
    return cleaned


def _quote_if_needed(value: str) -> str:
    """Safely escape internal quotes and wrap value in double quotes if it contains whitespace or special chars."""
    v = value.strip()
    if not v:
        return ""
    # Strip matching outer quotes first so we don't double-quote
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1].strip()
    # Escape stray inner double quotes
    v = v.replace('"', "")
    if re.search(r"[\s|()]", v):
        return f'"{v}"'
    return v


def _split_multi(raw: str) -> List[str]:
    """
    Split comma-separated or newline-separated items while respecting quoted phrases.
    Example: 'admin panel, "index of", login' -> ['admin panel', 'index of', 'login']
    """
    if not raw:
        return []
    parts: List[str] = []
    current: List[str] = []
    in_quotes = False
    for ch in raw:
        if ch == '"':
            in_quotes = not in_quotes
            current.append(ch)
        elif ch in (",", "\n", ";") and not in_quotes:
            item = "".join(current).strip()
            if item:
                parts.append(item)
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts


def _normalize_domain(domain: str) -> str:
    """Clean protocol and trailing slashes from a domain or host string for site: operator."""
    d = _strip_prefix(domain, ("site",))
    d = re.sub(r"^https?://", "", d, flags=re.IGNORECASE)
    d = d.strip().rstrip("/")
    # Remove spaces
    d = re.sub(r"\s+", "", d)
    return d


def _validate_date(date_str: str) -> Tuple[bool, str]:
    if not date_str:
        return True, ""
    try:
        dt = datetime.strptime(date_str.strip(), "%Y-%m-%d")
        return True, dt.strftime("%Y-%m-%d")
    except ValueError:
        return False, date_str


def build_google_dork(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Assemble a correctly escaped Google search-operator query string from structured form fields.

    Returns a dictionary containing:
      - query: str (assembled dork string)
      - google_url: str (encoded Google search URL)
      - tokens: list of {operator, value, raw, color_class} for UI syntax highlighting
      - active_operators: list of operator keys currently in use
      - warnings: list of educational / syntax warnings
      - errors: list of validation errors
      - stats: {char_count, word_count, operator_count}
    """
    parts: List[str] = []
    tokens: List[Dict[str, str]] = []
    active_ops: List[str] = []
    warnings: List[str] = []
    errors: List[str] = []

    def add_op(op_name: str):
        if op_name not in active_ops:
            active_ops.append(op_name)

    # 1. site:
    site_raw = _clean_text(payload.get("site"))
    if site_raw:
        sites = [_normalize_domain(s) for s in _split_multi(site_raw)]
        sites = [s for s in sites if s]
        if sites:
            add_op("site")
            if len(sites) == 1:
                expr = f"site:{sites[0]}"
                parts.append(expr)
                tokens.append({"operator": "site:", "value": sites[0], "raw": expr, "kind": "site"})
            else:
                group_items = []
                tokens.append({"operator": "", "value": "(", "raw": "(", "kind": "paren"})
                for idx, s in enumerate(sites):
                    if idx > 0:
                        tokens.append({"operator": "", "value": "OR", "raw": "OR", "kind": "logic"})
                    item = f"site:{s}"
                    group_items.append(item)
                    tokens.append({"operator": "site:", "value": s, "raw": item, "kind": "site"})
                tokens.append({"operator": "", "value": ")", "raw": ")", "kind": "paren"})
                parts.append("(" + " OR ".join(group_items) + ")")

    # 2. filetype: (can come from selected pills list + custom text field)
    filetypes_list = payload.get("filetypes") or []
    if isinstance(filetypes_list, str):
        filetypes_list = _split_multi(filetypes_list)
    filetype_custom = _clean_text(payload.get("filetype_custom") or payload.get("filetype"))
    if filetype_custom:
        filetypes_list = list(filetypes_list) + _split_multi(filetype_custom)

    clean_exts: List[str] = []
    for ext in filetypes_list:
        e = _strip_prefix(_clean_text(ext), ("filetype", "ext")).lstrip(".").lower()
        e = re.sub(r"[^a-z0-9_+.-]", "", e)
        if e and e not in clean_exts:
            clean_exts.append(e)

    if clean_exts:
        add_op("filetype")
        if len(clean_exts) == 1:
            expr = f"filetype:{clean_exts[0]}"
            parts.append(expr)
            tokens.append({"operator": "filetype:", "value": clean_exts[0], "raw": expr, "kind": "filetype"})
        else:
            group_items = []
            tokens.append({"operator": "", "value": "(", "raw": "(", "kind": "paren"})
            for idx, ext in enumerate(clean_exts):
                if idx > 0:
                    tokens.append({"operator": "", "value": "OR", "raw": "OR", "kind": "logic"})
                item = f"filetype:{ext}"
                group_items.append(item)
                tokens.append({"operator": "filetype:", "value": ext, "raw": item, "kind": "filetype"})
            tokens.append({"operator": "", "value": ")", "raw": ")", "kind": "paren"})
            parts.append("(" + " OR ".join(group_items) + ")")

    # Helper for intitle / inurl / intext (supports AND or OR join mode)
    def handle_operator_field(field_key: str, op_label: str, mode_key: str, kind: str):
        raw_val = _clean_text(payload.get(field_key))
        if not raw_val:
            return
        join_mode = _clean_text(payload.get(mode_key) or "OR").upper()
        if join_mode not in ("AND", "OR"):
            join_mode = "OR"
        items = [_strip_prefix(x, (op_label, f"all{op_label}")) for x in _split_multi(raw_val)]
        items = [x for x in items if x]
        if not items:
            return
        add_op(op_label)
        if len(items) == 1:
            quoted = _quote_if_needed(items[0])
            expr = f"{op_label}:{quoted}"
            parts.append(expr)
            tokens.append({"operator": f"{op_label}:", "value": quoted, "raw": expr, "kind": kind})
        elif join_mode == "OR":
            group_items = []
            tokens.append({"operator": "", "value": "(", "raw": "(", "kind": "paren"})
            for idx, it in enumerate(items):
                if idx > 0:
                    tokens.append({"operator": "", "value": "OR", "raw": "OR", "kind": "logic"})
                quoted = _quote_if_needed(it)
                expr = f"{op_label}:{quoted}"
                group_items.append(expr)
                tokens.append({"operator": f"{op_label}:", "value": quoted, "raw": expr, "kind": kind})
            tokens.append({"operator": "", "value": ")", "raw": ")", "kind": "paren"})
            parts.append("(" + " OR ".join(group_items) + ")")
        else:
            for it in items:
                quoted = _quote_if_needed(it)
                expr = f"{op_label}:{quoted}"
                parts.append(expr)
                tokens.append({"operator": f"{op_label}:", "value": quoted, "raw": expr, "kind": kind})

    # 3. intitle:
    handle_operator_field("intitle", "intitle", "intitle_mode", "intitle")

    # 4. inurl:
    handle_operator_field("inurl", "inurl", "inurl_mode", "inurl")

    # 5. intext:
    handle_operator_field("intext", "intext", "intext_mode", "intext")

    # 6. Exact phrases ("...")
    exact_raw = _clean_text(payload.get("exact_phrases"))
    if exact_raw:
        phrases = _split_multi(exact_raw)
        if phrases:
            add_op("exact_phrase")
            phrase_mode = _clean_text(payload.get("exact_mode") or "AND").upper()
            if len(phrases) > 1 and phrase_mode == "OR":
                group_items = []
                tokens.append({"operator": "", "value": "(", "raw": "(", "kind": "paren"})
                for idx, ph in enumerate(phrases):
                    if idx > 0:
                        tokens.append({"operator": "", "value": "OR", "raw": "OR", "kind": "logic"})
                    cleaned = ph.strip().strip('"').replace('"', "")
                    expr = f'"{cleaned}"'
                    group_items.append(expr)
                    tokens.append({"operator": "", "value": expr, "raw": expr, "kind": "phrase"})
                tokens.append({"operator": "", "value": ")", "raw": ")", "kind": "paren"})
                parts.append("(" + " OR ".join(group_items) + ")")
            else:
                for ph in phrases:
                    cleaned = ph.strip().strip('"').replace('"', "")
                    if cleaned:
                        expr = f'"{cleaned}"'
                        parts.append(expr)
                        tokens.append({"operator": "", "value": expr, "raw": expr, "kind": "phrase"})

    # 7. General keywords / OR group
    keywords_raw = _clean_text(payload.get("keywords"))
    if keywords_raw:
        add_op("keywords")
        # Preserve user wildcards (*) and basic terms cleanly
        for kw in keywords_raw.split():
            parts.append(kw)
            kind = "logic" if kw in ("OR", "AND") else "keyword"
            tokens.append({"operator": "", "value": kw, "raw": kw, "kind": kind})

    # 8. Date Ranges: after: and before:
    after_raw = _clean_text(payload.get("date_after"))
    before_raw = _clean_text(payload.get("date_before"))
    after_ok, after_clean = _validate_date(after_raw)
    before_ok, before_clean = _validate_date(before_raw)

    if after_raw and not after_ok:
        errors.append("Invalid 'After' date format. Expected YYYY-MM-DD.")
    elif after_clean:
        add_op("date_range")
        expr = f"after:{after_clean}"
        parts.append(expr)
        tokens.append({"operator": "after:", "value": after_clean, "raw": expr, "kind": "date"})

    if before_raw and not before_ok:
        errors.append("Invalid 'Before' date format. Expected YYYY-MM-DD.")
    elif before_clean:
        add_op("date_range")
        expr = f"before:{before_clean}"
        parts.append(expr)
        tokens.append({"operator": "before:", "value": before_clean, "raw": expr, "kind": "date"})

    if after_ok and before_ok and after_clean and before_clean and after_clean > before_clean:
        errors.append("'After' date cannot be later than 'Before' date.")

    # 9. Exclusions: -site:, -inurl:, -filetype:, general -terms
    exclude_sites_raw = _clean_text(payload.get("exclude_sites"))
    if exclude_sites_raw:
        add_op("exclusion")
        for es in _split_multi(exclude_sites_raw):
            norm = _normalize_domain(es.lstrip("-"))
            if norm:
                expr = f"-site:{norm}"
                parts.append(expr)
                tokens.append({"operator": "-site:", "value": norm, "raw": expr, "kind": "exclude"})

    exclude_terms_raw = _clean_text(payload.get("exclusions"))
    if exclude_terms_raw:
        add_op("exclusion")
        for ex in _split_multi(exclude_terms_raw):
            ex_clean = ex.strip().lstrip("-").strip()
            if not ex_clean:
                continue
            # Support operator-based exclusions like inurl:blog or filetype:html
            m = OPERATOR_PREFIX_RE.match(ex_clean)
            if m:
                op_p = m.group(1).lower()
                val_p = ex_clean[len(op_p) + 1 :].strip()
                quoted_v = _quote_if_needed(val_p)
                expr = f"-{op_p}:{quoted_v}"
                parts.append(expr)
                tokens.append({"operator": f"-{op_p}:", "value": quoted_v, "raw": expr, "kind": "exclude"})
            else:
                quoted_v = _quote_if_needed(ex_clean)
                expr = f"-{quoted_v}"
                parts.append(expr)
                tokens.append({"operator": "-", "value": quoted_v, "raw": expr, "kind": "exclude"})

    # 10. Optional related: or inanchor:
    related_raw = _clean_text(payload.get("related"))
    if related_raw:
        norm = _normalize_domain(_strip_prefix(related_raw, ("related",)))
        if norm:
            add_op("related")
            expr = f"related:{norm}"
            parts.append(expr)
            tokens.append({"operator": "related:", "value": norm, "raw": expr, "kind": "extra"})

    query = " ".join(parts).strip()

    # Educational & Syntax Checks
    word_count = len(query.split()) if query else 0
    if word_count > 32:
        warnings.append(
            f"Google enforces a ~32-word query limit (current: {word_count} tokens). Consider simplifying OR groups."
        )
    if len(query) > 250:
        warnings.append(
            "Long queries may trigger Google CAPTCHA verification faster. Keep queries focused on authorized scope."
        )
    if query and "site" not in active_ops:
        warnings.append(
            "No 'site:' scope specified. For authorized OSINT assessments, always scope queries to domains you own or have written permission to test."
        )

    google_url = f"https://www.google.com/search?q={quote_plus(query)}" if query else ""

    return {
        "query": query,
        "google_url": google_url,
        "tokens": tokens,
        "active_operators": active_ops,
        "warnings": warnings,
        "errors": errors,
        "stats": {
            "char_count": len(query),
            "word_count": word_count,
            "operator_count": len([t for t in tokens if t["operator"]]),
        },
    }
