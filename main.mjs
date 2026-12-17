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
