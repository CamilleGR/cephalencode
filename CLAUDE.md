# CephalEncode

(Formerly "Cephalocode" — the repo directory keeps that name.)

## Objective (critical)

A **simple and fast** pentesting tool whose purpose is to **speed up the detection of vulnerabilities and WAF bypasses**.

Decision criterion for every feature: does it make detection **faster** and the tool **easier** to use?

## What it is NOT

**Not a CyberChef.** No encoding "one-upmanship" (endless chaining, complex recipes, decoding/magic, massive cartesian product) — already covered by dedicated tools. Stay focused, light, immediate.

## Technical constraints

- **100% browser**, no backend, no network calls for encoding.
- **Vanilla HTML/CSS/JS** stack, no dependencies, no build.
- UI in **English** (translated from French for broader adoption).

## Architecture

- `index.html` — structure (category sidebar + payload bar + name-search bar + table).
- `style.css` — dense dark theme.
- `encoders.js` — the 59 encoders `{ category, name, fn }` in `ENCODERS`.
- `app.js` — UI: generation, filters, selection, export.

## Done

Encoders (59, of which 14 "block" ones tagged `block: true`), category filter, per-encoder on/off selection, check/uncheck-all box (over the shown rows), name search, `.txt` export / copy (over the selection).

**Fuzzing marker**: `marker` field (default `FUZZ`). Activates as soon as the payload contains the marker. Preservation by segmentation (split on the marker, encode the segments, rejoin the marker intact) → each row = an ffuf/Burp template. `block` encoders cannot preserve the marker: those rows are flagged (⚠) and excluded from the wordlist while fuzz mode is active.

## Backlog

### To do (serves detection speed)
- **Predefined payload library** (XSS, SQLi, LFI, cmd injection) loaded in one click — next big win.
