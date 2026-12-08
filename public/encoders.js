// CephalEncode — payload encoders (100% browser, no dependencies).
// Each encoder is a function (text) -> text. The `ENCODERS` array lists,
// in display order, { category, name, fn }.

// =========================================================================
//  Low-level helpers
// =========================================================================

const utf8Bytes = (str) => new TextEncoder().encode(str);

const toHex = (n, width = 2) => n.toString(16).toUpperCase().padStart(width, "0");
const toHexLower = (n, width = 2) => n.toString(16).padStart(width, "0");

// Percent-encode every UTF-8 byte of the text (e.g. "A " -> "%41%20").
const percentEncodeAll = (str) =>
  Array.from(utf8Bytes(str), (b) => "%" + toHex(b)).join("");

const percentEncodeAllLower = (str) =>
  Array.from(utf8Bytes(str), (b) => "%" + toHexLower(b)).join("");

// "Standard" URL encoding: encodeURIComponent fits the pentest use case well.
const urlStandard = (str) => encodeURIComponent(str);

// Encode only a set of "dangerous" characters as %XX, leave the rest.
const SPECIAL_CHARS = new Set("<>\"'`/\\;&|(){}[]= \t\n\r".split(""));
const percentEncodeSpecial = (str) =>
  Array.from(str, (ch) =>
    SPECIAL_CHARS.has(ch)
      ? Array.from(utf8Bytes(ch), (b) => "%" + toHex(b)).join("")
      : ch
  ).join("");

// Overlong UTF-8 encodings: a character is encoded in more bytes than needed.
// A filter may match the raw bytes while the backend decodes them normally.
// e.g. "/" -> %C0%AF (2-byte) / %E0%80%AF (3-byte) / %F0%80%80%AF (4-byte).
const overlongUtf8 = (str) =>
  Array.from(str, (ch) => {
    const cp = ch.codePointAt(0) & 0x7ff; // keep the low 11 bits
    const b1 = 0xc0 | (cp >> 6);
    const b2 = 0x80 | (cp & 0x3f);
    return "%" + toHex(b1) + "%" + toHex(b2);
  }).join("");

const overlongUtf8_3 = (str) =>
  Array.from(str, (ch) => {
    const cp = ch.codePointAt(0) & 0xffff; // keep the low 16 bits
    const b1 = 0xe0 | (cp >> 12);
    const b2 = 0x80 | ((cp >> 6) & 0x3f);
    const b3 = 0x80 | (cp & 0x3f);
    return "%" + toHex(b1) + "%" + toHex(b2) + "%" + toHex(b3);
  }).join("");

const overlongUtf8_4 = (str) =>
  Array.from(str, (ch) => {
    const cp = ch.codePointAt(0) & 0x1fffff; // keep the low 21 bits
    const b1 = 0xf0 | (cp >> 18);
    const b2 = 0x80 | ((cp >> 12) & 0x3f);
    const b3 = 0x80 | ((cp >> 6) & 0x3f);
    const b4 = 0x80 | (cp & 0x3f);
    return "%" + toHex(b1) + "%" + toHex(b2) + "%" + toHex(b3) + "%" + toHex(b4);
  }).join("");

// Form encoding: spaces as "+".
const urlFormPlus = (str) => urlStandard(str).replace(/%20/g, "+");

// =========================================================================
//  Base N / binary
// =========================================================================

const base16 = (str) => Array.from(utf8Bytes(str), (b) => toHex(b)).join("");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const base32 = (str) => {
  const bytes = utf8Bytes(str);
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  while (out.length % 8 !== 0) out += "=";
  return out;
};

const base64 = (str) => {
  let binary = "";
  for (const byte of utf8Bytes(str)) binary += String.fromCharCode(byte);
  return btoa(binary);
};

const base64UrlSafe = (str) => base64(str).replace(/\+/g, "-").replace(/\//g, "_");
const base64NoPad = (str) => base64(str).replace(/=+$/, "");

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const base58 = (str) => {
  const bytes = utf8Bytes(str);
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = "1".repeat(zeros);
  for (let i = digits.length - 1; i >= 0; i--) out += BASE58_ALPHABET[digits[i]];
  return out;
};

// Ascii85 / Base85 (no <~ ~> delimiters, no "z" shortcut).
const base85 = (str) => {
  const bytes = utf8Bytes(str);
  let out = "";
  for (let i = 0; i < bytes.length; i += 4) {
    const chunk = bytes.slice(i, i + 4);
    const pad = 4 - chunk.length;
    let n = 0;
    for (let j = 0; j < 4; j++) n = n * 256 + (chunk[j] || 0);
    const enc = [];
    for (let j = 0; j < 5; j++) {
      enc.unshift((n % 85) + 33);
      n = Math.floor(n / 85);
    }
    out += enc.slice(0, 5 - pad).map((v) => String.fromCharCode(v)).join("");
  }
  return out;
};

const binaryPerByte = (str) =>
  Array.from(utf8Bytes(str), (b) => b.toString(2).padStart(8, "0")).join(" ");
const octalPerByte = (str) =>
  Array.from(utf8Bytes(str), (b) => b.toString(8).padStart(3, "0")).join(" ");
const decimalPerByte = (str) => Array.from(utf8Bytes(str)).join(" ");

// =========================================================================
//  HTML entities
// =========================================================================

const htmlEntitiesDecimal = (str) =>
  Array.from(str, (ch) => "&#" + ch.codePointAt(0) + ";").join("");

const htmlEntitiesHex = (str) =>
  Array.from(str, (ch) => "&#x" + ch.codePointAt(0).toString(16).toUpperCase() + ";").join("");

const HTML_NAMED = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;", " ": "&nbsp;" };
const htmlEntitiesNamed = (str) =>
  Array.from(str, (ch) => HTML_NAMED[ch] || ch).join("");

// Without the trailing semicolon (tolerated by some parsers).
const htmlEntitiesNoSemicolon = (str) =>
  Array.from(str, (ch) => "&#" + ch.codePointAt(0)).join("");

// Decimal with zero padding (e.g. "<" -> "&#0000060;").
const htmlEntitiesPadded = (str) =>
  Array.from(str, (ch) => "&#" + String(ch.codePointAt(0)).padStart(7, "0") + ";").join("");

// =========================================================================
//  JavaScript escapes
// =========================================================================

// Iterate per UTF-16 code unit to match JS string semantics.
const codeUnits = (str) => {
  const units = [];
  for (let i = 0; i < str.length; i++) units.push(str.charCodeAt(i));
  return units;
};

const jsUnicode = (str) => codeUnits(str).map((c) => "\\u" + toHex(c, 4)).join("");
const jsUnicodeCurly = (str) =>
  Array.from(str, (ch) => "\\u{" + ch.codePointAt(0).toString(16) + "}").join("");
const jsHex = (str) =>
  codeUnits(str).map((c) => (c <= 0xff ? "\\x" + toHex(c) : "\\u" + toHex(c, 4))).join("");
const jsOctal = (str) =>
  codeUnits(str).map((c) => (c <= 0xff ? "\\" + c.toString(8) : "\\u" + toHex(c, 4))).join("");
const jsFromCharCode = (str) => "String.fromCharCode(" + codeUnits(str).join(",") + ")";
const jsEvalAtob = (str) => "eval(atob('" + base64(str) + "'))";

// =========================================================================
//  Space / separator escaping (command injection)
// =========================================================================

const replaceSpaces = (str, token) => str.split(" ").join(token);

// Brace expansion: "cat /etc/passwd" -> "{cat,/etc/passwd}".
const braceExpansion = (str) => {
  const parts = str.split(" ").filter((p) => p.length > 0);
  if (parts.length < 2) return str;
  return "{" + parts.join(",") + "}";
};

// Empty quotes inside words: "cat" -> 'c""at' (keyword-detection evasion).
const emptyQuotes = (str) =>
  str
    .split(" ")
    .map((w) => (w.length > 1 ? w[0] + '""' + w.slice(1) : w + '""'))
    .join(" ");

// Windows caret between each character of a word: "cmd" -> "c^m^d".
const caretEscape = (str) =>
  str
    .split(" ")
    .map((w) => w.split("").join("^"))
    .join(" ");

// =========================================================================
//  Path traversal / LFI
// =========================================================================

const pathSlashesEncoded = (str) => str.replace(/\//g, "%2f");
const pathDotsSlashesEncoded = (str) => str.replace(/\./g, "%2e").replace(/\//g, "%2f");
const pathBackslash = (str) => str.replace(/\//g, "\\");
const pathDoubleEncoded = (str) => str.replace(/\./g, "%252e").replace(/\//g, "%252f");
const pathRedundant = (str) => str.split("../").join("....//");

// =========================================================================
//  SQL
// =========================================================================

const sqlCommentSpaces = (str) => replaceSpaces(str, "/**/");
const sqlVersionedComment = (str) => "/*!" + str + "*/";
const sqlChar = (str) => "CHAR(" + Array.from(utf8Bytes(str)).join(",") + ")";
const sqlHexLiteral = (str) => "0x" + base16(str).toLowerCase();

// =========================================================================
//  Generic multi-context transforms
// =========================================================================

const alternateCase = (str) => {
  let out = "", i = 0;
  for (const ch of str) {
    out += i % 2 === 0 ? ch.toUpperCase() : ch.toLowerCase();
    i++;
  }
  return out;
};

const swapCase = (str) =>
  Array.from(str, (ch) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase())).join("");

const nullByteSuffix = (str) => str + "%00";

// Repeat path characters (. / \) to confuse path/traversal normalisation.
const PATH_CHARS = new Set([".", "/", "\\"]);
const repeatPathChars = (str, n) =>
  Array.from(str, (ch) => (PATH_CHARS.has(ch) ? ch.repeat(n) : ch)).join("");
const doublePathChars = (str) => repeatPathChars(str, 2);
const triplePathChars = (str) => repeatPathChars(str, 3);

// Fullwidth characters / homoglyphs (bypass via Unicode normalization).
const fullwidth = (str) =>
  Array.from(str, (ch) => {
    const c = ch.codePointAt(0);
    if (c === 0x20) return "　"; // ideographic space
    if (c >= 0x21 && c <= 0x7e) return String.fromCodePoint(c + 0xfee0);
    return ch;
  }).join("");

const zeroWidthInsert = (str) => Array.from(str).join("​");

// =========================================================================
//  Chaining helpers (WAF-bypass encoding chains)
// =========================================================================

// Compose encoders left-to-right: pipe(f, g)(s) === g(f(s)).
const pipe = (...fns) => (s) => fns.reduce((acc, f) => f(acc), s);

// HTML hex entities, code point zero-padded to 6 digits (e.g. "<" -> "&#x00003C;").
const htmlEntitiesHexPadded = (str) =>
  Array.from(str, (ch) => "&#x" + toHex(ch.codePointAt(0), 6) + ";").join("");

// Alternate the HTML entity form per character: named / decimal / hex (i % 3).
const htmlEntitiesMixed = (str) =>
  Array.from(str, (ch, i) => {
    const cp = ch.codePointAt(0);
    if (i % 3 === 0) return HTML_NAMED[ch] || "&#" + cp + ";";
    if (i % 3 === 1) return "&#" + cp + ";";
    return "&#x" + cp.toString(16).toUpperCase() + ";";
  }).join("");

// Alternate per character between URL (%XX) and HTML decimal (&#NN;).
const mixedUrlHtml = (str) =>
  Array.from(str, (ch, i) =>
    i % 2 === 0 ? percentEncodeAll(ch) : "&#" + ch.codePointAt(0) + ";"
  ).join("");

// Insert a null byte (\x00) between each character — signature-breaking fuzz,
// not always functional (depends on how the target reads the input).
const junkChars = (str) => Array.from(str).join("\x00");

// =========================================================================
//  Encoder table (display order)
// =========================================================================

// `category` populates the sidebar and drives table filtering.
// `block: true` = whole-input encoding (bytes / global construction):
// a fuzzing marker cannot be preserved in the middle of it.
const ENCODERS = [
  // URL / percent
  { category: "URL", name: "URL encoded", fn: urlStandard },
  { category: "URL", name: "URL encoded (all characters)", fn: percentEncodeAll },
  { category: "URL", name: "URL encoded (lowercase)", fn: percentEncodeAllLower },
  { category: "URL", name: "URL encoded (special characters)", fn: percentEncodeSpecial },
  { category: "URL", name: "Double URL encoded", fn: (s) => urlStandard(urlStandard(s)) },
  { category: "URL", name: "Double URL encoded (all characters)", fn: (s) => percentEncodeAll(percentEncodeAll(s)) },
  { category: "URL", name: "Triple URL encoded", fn: (s) => urlStandard(urlStandard(urlStandard(s))) },
  { category: "URL", name: "URL encoded — overlong UTF-8 (2-byte)", fn: overlongUtf8 },
  { category: "URL", name: "URL encoded — overlong UTF-8 (3-byte)", fn: overlongUtf8_3 },
  { category: "URL", name: "URL encoded — overlong UTF-8 (4-byte)", fn: overlongUtf8_4 },
  { category: "URL", name: "URL encoded — form (+ for space)", fn: urlFormPlus },

  // HTML entities
  { category: "HTML", name: "HTML entities (decimal)", fn: htmlEntitiesDecimal },
  { category: "HTML", name: "HTML entities (hexadecimal)", fn: htmlEntitiesHex },
  { category: "HTML", name: "HTML entities (named)", fn: htmlEntitiesNamed },
  { category: "HTML", name: "HTML entities (without semicolon)", fn: htmlEntitiesNoSemicolon },
  { category: "HTML", name: "HTML entities (decimal, zero-padded)", fn: htmlEntitiesPadded },

  // JavaScript
  { category: "JS", name: "JS — unicode \\uXXXX", fn: jsUnicode },
  { category: "JS", name: "JS — unicode \\u{XX}", fn: jsUnicodeCurly },
  { category: "JS", name: "JS — hexadecimal \\xXX", fn: jsHex },
  { category: "JS", name: "JS — octal", fn: jsOctal },
  { category: "JS", name: "JS — String.fromCharCode()", fn: jsFromCharCode, block: true },
  { category: "JS", name: "JS — eval(atob())", fn: jsEvalAtob, block: true },

  // Base N / binary
  { category: "Base", name: "Base16", fn: base16, block: true },
  { category: "Base", name: "Base32", fn: base32, block: true },
  { category: "Base", name: "Base64", fn: base64, block: true },
  { category: "Base", name: "Base64 URL-safe", fn: base64UrlSafe, block: true },
  { category: "Base", name: "Base64 without padding", fn: base64NoPad, block: true },
  { category: "Base", name: "Base58", fn: base58, block: true },
  { category: "Base", name: "Base85 (ascii85)", fn: base85, block: true },
  { category: "Base", name: "Binary (per byte)", fn: binaryPerByte, block: true },
  { category: "Base", name: "Octal (per byte)", fn: octalPerByte, block: true },
  { category: "Base", name: "Decimal (per byte)", fn: decimalPerByte, block: true },

  // Linux spaces
  { category: "Linux", name: "Linux spaces — $IFS", fn: (s) => replaceSpaces(s, "$IFS") },
  { category: "Linux", name: "Linux spaces — ${IFS}", fn: (s) => replaceSpaces(s, "${IFS}") },
  { category: "Linux", name: "Linux spaces — $IFS$9", fn: (s) => replaceSpaces(s, "$IFS$9") },
  { category: "Linux", name: "Linux spaces — tab", fn: (s) => replaceSpaces(s, "\t") },
  { category: "Linux", name: "Linux spaces — newline (%0a)", fn: (s) => replaceSpaces(s, "%0a") },
  { category: "Linux", name: "Linux spaces — brace expansion {a,b,c}", fn: braceExpansion },
  { category: "Linux", name: "Linux spaces — empty quotes", fn: emptyQuotes },

  // Windows spaces
  { category: "Windows", name: "Windows spaces — tab (%09)", fn: (s) => replaceSpaces(s, "%09") },
  { category: "Windows", name: "Windows spaces — tab (literal)", fn: (s) => replaceSpaces(s, "\t") },
  { category: "Windows", name: "Windows spaces — comma", fn: (s) => replaceSpaces(s, ",") },
  { category: "Windows", name: "Windows — caret (c^m^d)", fn: caretEscape },

  // Path traversal / LFI
  { category: "Path", name: "Path — encoded slashes (%2f)", fn: pathSlashesEncoded },
  { category: "Path", name: "Path — encoded dots + slashes", fn: pathDotsSlashesEncoded },
  { category: "Path", name: "Path — Windows backslash (\\)", fn: pathBackslash },
  { category: "Path", name: "Path — double-encoded", fn: pathDoubleEncoded },
  { category: "Path", name: "Path — redundant sequences (....//)", fn: pathRedundant },
  { category: "Path", name: "Path — doubled chars (. / \\)", fn: doublePathChars },
  { category: "Path", name: "Path — tripled chars (. / \\)", fn: triplePathChars },

  // SQL
  { category: "SQL", name: "SQL — inline comments (/**/ for spaces)", fn: sqlCommentSpaces },
  { category: "SQL", name: "SQL — versioned comment (/*! */)", fn: sqlVersionedComment },
  { category: "SQL", name: "SQL — CHAR()", fn: sqlChar, block: true },
  { category: "SQL", name: "SQL — hex literal (0x...)", fn: sqlHexLiteral, block: true },

  // Generic transforms
  { category: "Generic", name: "Alternating case", fn: alternateCase },
  { category: "Generic", name: "Swapped case", fn: swapCase },
  { category: "Generic", name: "Null byte (%00 suffix)", fn: nullByteSuffix },
  { category: "Generic", name: "Fullwidth characters (homoglyphs)", fn: fullwidth },
  { category: "Generic", name: "Zero-width spaces (U+200B)", fn: zeroWidthInsert },
];

// =========================================================================
//  Chain (WAF-bypass encoding chains) — appended to ENCODERS
// =========================================================================

// Name order = application order (leftmost link first, urlStandard last).
// `block: true` only on chains that start with base64 (byte-level, no marker).
const u = urlStandard;
const CHAINS = [
  { category: "Chain", name: "URL encoded", fn: u },
  { category: "Chain", name: "Double URL encoded", fn: pipe(u, u) },
  { category: "Chain", name: "Triple URL encoded", fn: pipe(u, u, u) },
  { category: "Chain", name: "Unicode escape + URL", fn: pipe(jsUnicode, u) },
  { category: "Chain", name: "Unicode escape + double URL", fn: pipe(jsUnicode, u, u) },
  { category: "Chain", name: "HTML named + URL", fn: pipe(htmlEntitiesNamed, u) },
  { category: "Chain", name: "HTML decimal + URL", fn: pipe(htmlEntitiesDecimal, u) },
  { category: "Chain", name: "HTML hex + URL", fn: pipe(htmlEntitiesHex, u) },
  { category: "Chain", name: "HTML decimal 0-padded + URL", fn: pipe(htmlEntitiesPadded, u) },
  { category: "Chain", name: "HTML hex 0-padded + URL", fn: pipe(htmlEntitiesHexPadded, u) },
  { category: "Chain", name: "Mixed HTML entities + URL", fn: pipe(htmlEntitiesMixed, u) },
  { category: "Chain", name: "Base64 + URL", fn: pipe(base64, u), block: true },
  { category: "Chain", name: "Base64 + double URL", fn: pipe(base64, u, u), block: true },
  { category: "Chain", name: "Hex escape (\\xXX) + URL", fn: pipe(jsHex, u) },
  { category: "Chain", name: "Octal escape + URL", fn: pipe(jsOctal, u) },
  // Second URL pass re-encodes the % of the overlong bytes (double effect on the bytes).
  { category: "Chain", name: "Overlong UTF-8 + URL", fn: pipe(overlongUtf8, u) },
  { category: "Chain", name: "Case toggling + URL", fn: pipe(alternateCase, u) },
  // junkChars = \x00 inserted between chars: signature-breaking fuzz, not always functional.
  { category: "Chain", name: "Junk/null + URL", fn: pipe(junkChars, u) },
  // sqlVersionedComment (/*!…*/) to avoid duplicating the /**/-spaces chain (#22).
  { category: "Chain", name: "Versioned comment + URL", fn: pipe(sqlVersionedComment, u) },
  { category: "Chain", name: "Inline comments + case + URL", fn: pipe(alternateCase, sqlCommentSpaces, u) },
  { category: "Chain", name: "Change spaces (tab) + URL", fn: pipe((s) => replaceSpaces(s, "\t"), u) },
  { category: "Chain", name: "Change spaces (/**/) + URL", fn: pipe(sqlCommentSpaces, u) },
  { category: "Chain", name: "Homoglyph + URL", fn: pipe(fullwidth, u) },
  { category: "Chain", name: "Homoglyph + double URL", fn: pipe(fullwidth, u, u) },
  { category: "Chain", name: "Keyword splitting + URL", fn: pipe(emptyQuotes, u) },
  { category: "Chain", name: "Keyword split + comments + URL", fn: pipe(emptyQuotes, sqlCommentSpaces, u) },
  // junkChars = \x00 inserted between chars: signature-breaking fuzz, not always functional.
  { category: "Chain", name: "Case + junk + URL", fn: pipe(alternateCase, junkChars, u) },
  { category: "Chain", name: "Unicode + HTML + URL", fn: pipe(jsUnicode, htmlEntitiesDecimal, u) },
  { category: "Chain", name: "Base64 + Unicode + URL", fn: pipe(base64, jsUnicode, u), block: true },
  { category: "Chain", name: "Overlong UTF-8 + double URL", fn: pipe(overlongUtf8, u, u) },
  { category: "Chain", name: "Mixed (URL+HTML) + URL", fn: pipe(mixedUrlHtml, u) },
  { category: "Chain", name: "Whitespace alt + case + double URL", fn: pipe((s) => replaceSpaces(s, "\t"), alternateCase, u, u) },
  // pathRedundant rewrites ../ -> ....// (path traversal); no-op if the payload has no ../.
  { category: "Chain", name: "Redundant sequence + URL", fn: pipe(pathRedundant, u) },
  { category: "Chain", name: "Redundant sequence + double URL", fn: pipe(pathRedundant, u, u) },
];
ENCODERS.push(...CHAINS);
