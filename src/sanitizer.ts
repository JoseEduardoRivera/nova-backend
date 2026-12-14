export type RedactionType = 'EMAIL' | 'CREDIT_CARD' | 'SSN';

export interface SanitizeResult {
  /** Normalized message with PII replaced by <REDACTED: TYPE>. */
  redacted: string;
  /** How many items of each type were redacted. */
  counts: Record<RedactionType, number>;
}

const tag = (type: RedactionType): string => `<REDACTED: ${type}>`;

/** Zero-width / invisible characters commonly used to split PII and dodge regexes. */
const INVISIBLE = /[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿]/g;

/**
 * Every quantifier is bounded so the patterns cannot backtrack catastrophically (ReDoS).
 */
const EMAIL =
  /(?:[\p{L}\p{N}._%+-]{1,64}|"[^"\r\n]{1,64}")[ \t]{0,2}@[ \t]{0,2}[\p{L}\p{N}-]{1,63}(?:[ \t]{0,2}\.[\p{L}\p{N}-]{1,63}){0,8}[ \t]{0,2}\.[\p{L}]{2,24}/giu;

/** "john [at] example [dot] com", "john(at)example(dot)com" */
const OBFUSCATED_EMAIL =
  /[A-Z0-9._%+-]{1,64}\s{0,3}[[(<{]\s{0,3}at\s{0,3}[\])>}]\s{0,3}[A-Z0-9-]{1,63}(?:\s{0,3}[[(<{]\s{0,3}dot\s{0,3}[\])>}]\s{0,3}[A-Z0-9-]{1,63}){1,8}/gi;

/** Separators people (and attackers) put between digit groups: spaces, dots, slashes, underscores, any dash. */
const SEP = '[\\s.\\-_/\\u2010-\\u2015\\u2212]{1,3}';

/** 13-19 digits optionally separated by SEP. Luhn is checked afterwards. */
const CARD_CANDIDATE = new RegExp(`\\b\\d(?:(?:${SEP})?\\d){12,30}\\b`, 'g');

/** 123-45-6789 (any SEP) or exactly nine consecutive digits. */
const SSN = new RegExp(`\\b\\d{3}${SEP}\\d{2}${SEP}\\d{4}\\b|\\b\\d{9}\\b`, 'g');

/** Code points of the digit "0" for the common non-ASCII decimal digit sets (NFKC does not fold these). */
const DIGIT_ZEROS = [
  0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6, 0x0d66, 0x0de6,
  0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0,
  0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0,
];

function foldDigits(text: string): string {
  return text.replace(/\p{Nd}/gu, (ch) => {
    const cp = ch.codePointAt(0)!;
    if (cp < 128) return ch;
    const zero = DIGIT_ZEROS.find((z) => cp >= z && cp <= z + 9);
    return zero === undefined ? ch : String(cp - zero);
  });
}

function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Redacts credit cards inside a candidate run of digits. A run can hold more than one
 * number (or a card next to an SSN), so we look for the longest Luhn-valid group-aligned
 * window of 13-19 digits and recurse on whatever is left on each side.
 */
function redactCards(candidate: string, onHit: () => void): string {
  const positions: number[] = [];
  for (let i = 0; i < candidate.length; i++) {
    const c = candidate.charCodeAt(i);
    if (c >= 48 && c <= 57) positions.push(i);
  }
  const digits = positions.map((p) => candidate[p]).join('');

  // Windows must start and end on a group boundary (start/end of the run or next to a
  // separator). This keeps "1234567890123456" from being cut into a random Luhn-valid
  // sub-window while still separating glued numbers like "123-45-6789 4111111111111111".
  const startsGroup = (i: number) => i === 0 || positions[i]! - positions[i - 1]! > 1;
  const endsGroup = (i: number) => i === positions.length - 1 || positions[i + 1]! - positions[i]! > 1;

  for (let len = Math.min(19, digits.length); len >= 13; len--) {
    for (let start = 0; start + len <= digits.length; start++) {
      if (!startsGroup(start) || !endsGroup(start + len - 1)) continue;
      if (!luhn(digits.slice(start, start + len))) continue;
      const from = positions[start]!;
      const to = positions[start + len - 1]! + 1;
      onHit();
      return (
        redactCards(candidate.slice(0, from), onHit) +
        tag('CREDIT_CARD') +
        redactCards(candidate.slice(to), onHit)
      );
    }
  }
  return candidate;
}

/**
 * Strips emails, credit cards and SSNs from free text.
 *
 * Pipeline: Unicode NFKC (folds full-width digits / look-alike characters to ASCII)
 * -> remove invisible characters -> fold other scripts' digits (Arabic-Indic, Devanagari...) -> emails -> cards -> SSNs.
 * Cards run before SSNs so a 16-digit number is never half-eaten by the 9-digit rule.
 *
 * The bias is deliberately "fail closed": when in doubt (e.g. a Luhn-valid window inside a
 * long digit run) the text is redacted. The returned text is the normalized form.
 */
export function sanitize(input: string): SanitizeResult {
  const counts: Record<RedactionType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };

  let text = foldDigits(input.normalize('NFKC').replace(INVISIBLE, ''));

  const email = () => {
    counts.EMAIL++;
    return tag('EMAIL');
  };
  text = text.replace(EMAIL, email).replace(OBFUSCATED_EMAIL, email);

  text = text.replace(CARD_CANDIDATE, (m) => redactCards(m, () => counts.CREDIT_CARD++));

  text = text.replace(SSN, () => {
    counts.SSN++;
    return tag('SSN');
  });

  return { redacted: text, counts };
}
