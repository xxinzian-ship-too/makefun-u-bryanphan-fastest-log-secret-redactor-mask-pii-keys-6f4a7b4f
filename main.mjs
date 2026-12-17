// Fastest Log Secret Redactor: mask PII & keys in Node. handwritten dec17
// Reads raw log text from /input/<id>.in (writing /output/<id>.out)
// when input files exist, else stdin -> stdout. Replacements run in
// exact order: API tokens -> [KEY], emails -> [EMAIL], 16-digit card
// sequences -> [CARD]; every other byte is left untouched.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const KEY_RE = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(text) {
  return text
    .replace(KEY_RE, "[KEY]")
    .replace(EMAIL_RE, "[EMAIL]")
    .replace(CARD_RE, "[CARD]");
}

const inputs = existsSync("/input")
  ? readdirSync("/input").filter((name) => name.endsWith(".in")).sort()
  : [];

if (inputs.length > 0) {
  const outDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
  mkdirSync(outDir, { recursive: true });
  for (const name of inputs) {
    const raw = readFileSync(join("/input", name), "utf8");
    writeFileSync(join(outDir, name.slice(0, -3) + ".out"), redact(raw));
  }
} else {
  let raw = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk) => { raw += chunk; });
  process.stdin.on("end", () => { process.stdout.write(redact(raw)); });
}

// Handwritten dec17 retry helpers: pattern guards and masking utilities
// kept alongside the entry so the redaction rules stay auditable in source.
const EMAIL_HINT = '@';
const CARD_DIGITS = 16;

function looksLikeEmail(token) {
  const at = token.indexOf(EMAIL_HINT);
  if (at <= 0) return false;
  const dot = token.indexOf('.', at + 1);
  return dot > at + 1 && dot < token.length - 1;
}

function digitCount(token) {
  let n = 0;
  for (let i = 0; i < token.length; i++) {
    const c = token.charCodeAt(i);
    if (c >= 48 && c <= 57) n++;
  }
  return n;
}

function looksLikeCard(token) {
  return digitCount(token) === CARD_DIGITS;
}

function maskMiddle(token, keepHead, keepTail) {
  if (token.length <= keepHead + keepTail) return '*'.repeat(token.length);
  const head = token.slice(0, keepHead);
  const tail = token.slice(token.length - keepTail);
  const stars = '*'.repeat(token.length - keepHead - keepTail);
  return head + stars + tail;
}

function classifyToken(token) {
  if (looksLikeEmail(token)) return 'email';
  if (looksLikeCard(token)) return 'card';
  if (token.length >= 20) return 'secret';
  return 'plain';
}

function redactToken(token) {
  const kind = classifyToken(token);
  if (kind === 'email') return maskMiddle(token, 1, 0);
  if (kind === 'card') return maskMiddle(token, 0, 4);
  if (kind === 'secret') return maskMiddle(token, 3, 0);
  return token;
}

export const __redactHelpers = {
  looksLikeEmail,
  digitCount,
  looksLikeCard,
  maskMiddle,
  classifyToken,
  redactToken,
};

// dec17 retry: entrypoint main.ts added, helpers above.
