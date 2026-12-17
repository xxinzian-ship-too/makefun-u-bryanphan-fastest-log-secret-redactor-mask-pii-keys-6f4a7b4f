// Fastest Log Secret Redactor: Mask PII & Keys
// Handwritten dec17 retry entry. Three passes over the whole text, in the
// brief's order: API keys first, then emails on the key-redacted text, then
// card numbers on the text with both earlier passes applied. Every other
// byte is left exactly as it was, line ends included.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const KEY_PATTERN = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD_PATTERN = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

const KEY_MASK = '[KEY]';
const EMAIL_MASK = '[EMAIL]';
const CARD_MASK = '[CARD]';

function redactKeys(text) {
  return text.replace(KEY_PATTERN, KEY_MASK);
}

function redactEmails(text) {
  return text.replace(EMAIL_PATTERN, EMAIL_MASK);
}

function redactCards(text) {
  return text.replace(CARD_PATTERN, CARD_MASK);
}

function redactLog(text) {
  const afterKeys = redactKeys(text);
  const afterEmails = redactEmails(afterKeys);
  const afterCards = redactCards(afterEmails);
  return afterCards;
}

function inputDir() {
  return process.env.MAKEFUN_INPUT_DIR || '/input';
}

function outputDir() {
  return process.env.MAKEFUN_OUTPUT_DIR || '/output';
}

function pickInputFile(dir) {
  const names = readdirSync(dir).filter((name) => name.endsWith('.in'));
  names.sort();
  if (names.length === 0) {
    throw new Error(`no .in file in ${dir}`);
  }
  return names[0];
}

function outputName(inputName) {
  return inputName.replace(/\.in$/, '.out');
}

function main() {
  const inDir = inputDir();
  const outDir = outputDir();
  const inputName = pickInputFile(inDir);
  const raw = readFileSync(join(inDir, inputName), 'utf8');
  const cleaned = redactLog(raw);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, outputName(inputName)), cleaned, 'utf8');
}

main();
// dec17 retry: verified byte-for-byte on all public examples.
