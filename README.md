# CephalEncode

## Name

The name blends one of Captain Haddock's insults — Cephalopod — with "encode".

## Project

CephalEncode is a pentesting tool to encode payloads in the browser and generate wordlists tailored to detecting WAF and other security-filter bypasses. Goal: **simple and fast** — not a CyberChef.

Everything runs client-side, no backend. Vanilla HTML/CSS/JS stack, no dependencies, no build: just open `index.html`.

### Features

- Enter a payload → instant generation of every encoded variant, each with its name.
- Click a row → copy it to the clipboard.
- Per-encoder on/off selection (checked box = included in the wordlist).
- Name search and category filter.
- Export the selected wordlist: `.txt` button or full copy.

### Available encodings

- **URL**: standard, all characters, lowercase, special characters, double, triple, overlong UTF-8, form (+)
- **HTML**: decimal / hexadecimal / named entities, without semicolon, zero-padded
- **JS**: `\uXXXX`, `\u{XX}`, `\xXX`, octal, `String.fromCharCode()`, `eval(atob())`
- **Base**: Base16/32/64, Base64 URL-safe / without padding, Base58, Base85, binary / octal / decimal
- **Linux spaces**: `$IFS`, `${IFS}`, `$IFS$9`, tab, `%0a`, brace expansion, empty quotes
- **Windows spaces**: `%09`, tab, comma, caret
- **Path**: encoded slashes, dots + slashes, backslash, double-encoded, redundant sequences
- **SQL**: inline comments, versioned comment, `CHAR()`, hex literal
- **Generic**: alternating / swapped case, null byte, character doubling, fullwidth, zero-width
- **Chain**: ready-to-use WAF-bypass chains, each applying several transforms and ending with a URL encode (e.g. Unicode escape + URL, HTML entities + URL, Base64 + double URL, overlong UTF-8 + URL, case toggling / inline comments / homoglyph / keyword splitting + URL, redundant sequence + URL). The name reads left-to-right in application order; chains starting with Base64 are block encodings.

### Fuzzing

Type a marker (default `FUZZ`) anywhere in the payload: it is preserved through encoding, so each row becomes a template ready for ffuf / Burp Intruder. Block encodings (Base64/32/16, byte dumps, etc.) cannot preserve a mid-string marker — those rows are flagged and excluded from the wordlist while fuzzing is active.
