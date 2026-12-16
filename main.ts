// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The brief fixes both the patterns and the order they are applied in:
//   1. API tokens  (sk|pk|mfk)_<12+ token chars>        -> [KEY]
//   2. email addresses                                  -> [EMAIL]
//   3. 16-digit card sequences, optionally grouped      -> [CARD]
// Everything else must come through byte for byte, so the text is handled
// as latin1: every input byte maps to exactly one character and back,
// which keeps non-UTF-8 log bytes intact and gives V8 a one-byte string
// for the regex passes. This main.ts is the harness entrypoint; the same
// program also ships as main.mjs for the brief's sample command.
//
// Harness contract (program/v1): each /input/<id>.in becomes
// /output/<id>.out. With no input files present (the public sample), the
// program reads stdin and writes stdout instead.
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";

const KEY_RE = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(text) {
  // Cheap guards first: a key cannot match without its underscore and an
  // email cannot match without "@", so clean stretches of log skip those
  // two passes entirely. The card pass always runs (digits are common),
  // and the three passes stay in the brief's exact order: a single
  // combined regex would resolve overlapping secrets differently, e.g.
  // a key embedded in an email's local part.
  let out = text;
  if (out.includes("_")) out = out.replace(KEY_RE, "[KEY]");
  if (out.includes("@")) out = out.replace(EMAIL_RE, "[EMAIL]");
  return out.replace(CARD_RE, "[CARD]");
}

function runFiles(names) {
  if (!existsSync("/output")) mkdirSync("/output", { recursive: true });
  for (const name of names) {
    const raw = readFileSync("/input/" + name, "latin1");
    const outName = name.slice(0, -3) + ".out";
    writeFileSync("/output/" + outName, redact(raw), "latin1");
  }
}

function main() {
  let names = [];
  try {
    names = readdirSync("/input")
      .filter((name) => name.endsWith(".in"))
      .sort();
  } catch {
    names = [];
  }
  if (names.length > 0) {
    runFiles(names);
    return;
  }
  const raw = readFileSync(0, "latin1");
  process.stdout.write(Buffer.from(redact(raw), "latin1"));
}

main();
