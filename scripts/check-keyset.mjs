#!/usr/bin/env node
// Checks a published keyset file, or compares two. A keyset is public by design (the service serves it at
// /.well-known/aethel-verify/keys.json), and this repo commits each release's keyset under service/keysets/.
// This check is what makes that safe: the file may contain exactly the fields of a keyset and nothing else, so a
// seed or any other secret cannot be hidden in it. It does NOT verify the root signature (the deployed harness
// does, against the pinned root: "keys.json verifies against the Sepolia root").
//
//   node scripts/check-keyset.mjs validate <file>
//   node scripts/check-keyset.mjs same <file> <file|->     (- reads JSON on stdin)
//   node scripts/check-keyset.mjs expiry <file> <days>     (fails if every key expires within <days>)
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const TOP = ["payload", "signature"];
const PAYLOAD = ["format", "issued_at", "keys"];
const KEY = ["key_id", "not_after", "not_before", "public_key"];
const FORMAT = "aethel-verify/keyset/v1";
const B64URL = /^[A-Za-z0-9_-]+$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_BYTES = 65536;

const isObject = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const sameFields = (obj, allowed) =>
  Object.keys(obj).length === allowed.length && allowed.every((k) => Object.hasOwn(obj, k));

/** The problems with a keyset object, as a list of strings. Empty means it is acceptable. */
export function validate(keyset) {
  const problems = [];
  if (!isObject(keyset)) return ["the keyset is not a JSON object"];
  if (Buffer.byteLength(JSON.stringify(keyset), "utf8") > MAX_BYTES) problems.push("the keyset is larger than 64 KiB");
  if (!sameFields(keyset, TOP)) {
    return [`top level must have exactly ${TOP.join(" and ")}; found ${Object.keys(keyset).join(", ") || "nothing"}`];
  }
  for (const k of TOP) {
    if (typeof keyset[k] !== "string" || !B64URL.test(keyset[k])) problems.push(`${k} is not a base64url string`);
  }
  if (problems.length > 0) return problems;
  if (keyset.signature.length < 100) problems.push("signature is too short to be a signature");

  let payload;
  try {
    payload = JSON.parse(Buffer.from(keyset.payload, "base64url").toString("utf8"));
  } catch {
    return [...problems, "payload is not base64url-encoded JSON"];
  }
  if (!isObject(payload)) return [...problems, "payload is not a JSON object"];
  if (!sameFields(payload, PAYLOAD)) {
    return [...problems, `payload must have exactly ${PAYLOAD.join(", ")}; found ${Object.keys(payload).join(", ")}`];
  }
  if (payload.format !== FORMAT) problems.push(`payload.format must be ${FORMAT}`);
  if (!Number.isInteger(payload.issued_at) || payload.issued_at <= 0) problems.push("payload.issued_at must be a positive integer");
  if (!Array.isArray(payload.keys) || payload.keys.length < 1 || payload.keys.length > 16) {
    return [...problems, "payload.keys must list between 1 and 16 keys"];
  }
  const seen = new Set();
  payload.keys.forEach((key, i) => {
    const at = `keys[${i}]`;
    if (!isObject(key) || !sameFields(key, KEY)) {
      problems.push(`${at} must have exactly ${KEY.join(", ")}${isObject(key) ? `; found ${Object.keys(key).join(", ")}` : ""}`);
      return;
    }
    if (typeof key.key_id !== "string" || !KEY_ID.test(key.key_id)) problems.push(`${at}.key_id is not a plain key id`);
    else if (seen.has(key.key_id)) problems.push(`${at}.key_id ${key.key_id} appears more than once`);
    else seen.add(key.key_id);
    for (const f of ["not_before", "not_after"]) {
      if (!Number.isInteger(key[f]) || key[f] <= 0) problems.push(`${at}.${f} must be a positive integer`);
    }
    if (Number.isInteger(key.not_before) && Number.isInteger(key.not_after) && key.not_before >= key.not_after) {
      problems.push(`${at} has not_before at or after not_after`);
    }
    if (typeof key.public_key !== "string" || !B64URL.test(key.public_key) || key.public_key.length < 100 || key.public_key.length > 8192) {
      problems.push(`${at}.public_key is not a base64url public key of a plausible size`);
    }
  });
  return problems;
}

/** Key order must not matter when two keysets are compared. */
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (isObject(value)) return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
}

/** Read and parse JSON, refusing input over the size cap before parsing it. */
const readJson = (where) => {
  const raw = readFileSync(where === "-" ? 0 : where);
  if (raw.length > MAX_BYTES) throw new Error(`${where} is larger than 64 KiB`);
  return JSON.parse(raw.toString("utf8"));
};

/** Seconds until the last key in a valid keyset stops being valid. */
export function secondsLeft(keyset, nowSeconds) {
  const payload = JSON.parse(Buffer.from(keyset.payload, "base64url").toString("utf8"));
  return Math.max(...payload.keys.map((k) => k.not_after)) - nowSeconds;
}

function main(argv) {
  const [cmd, a, b] = argv;
  if (cmd === "validate" && a) {
    const problems = validate(readJson(a));
    if (problems.length > 0) {
      console.error(`keyset ${a}: refused:\n  - ${problems.join("\n  - ")}`);
      return 1;
    }
    console.log(`keyset ${a}: ok (public fields only)`);
    return 0;
  }
  if (cmd === "same" && a && b) {
    const left = readJson(a);
    const right = readJson(b);
    for (const [name, k] of [[a, left], [b, right]]) {
      const problems = validate(k);
      if (problems.length > 0) {
        console.error(`keyset ${name}: refused:\n  - ${problems.join("\n  - ")}`);
        return 1;
      }
    }
    if (canonical(left) !== canonical(right)) {
      console.error(`keyset: ${a} and ${b} differ`);
      return 1;
    }
    console.log(`keyset: ${a} and ${b} are the same`);
    return 0;
  }
  if (cmd === "expiry" && a && /^\d+$/.test(b ?? "")) {
    const keyset = readJson(a);
    const problems = validate(keyset);
    if (problems.length > 0) {
      console.error(`keyset ${a}: refused:\n  - ${problems.join("\n  - ")}`);
      return 1;
    }
    const days = secondsLeft(keyset, Math.floor(Date.now() / 1000)) / 86400;
    if (days < Number(b)) {
      console.error(`keyset ${a}: the last key expires in ${days.toFixed(1)} days, under ${b}; stage a successor key`);
      return 1;
    }
    console.log(`keyset ${a}: the last key expires in ${days.toFixed(1)} days`);
    return 0;
  }
  console.error("usage: check-keyset.mjs validate <file> | same <file> <file|-> | expiry <file> <days>");
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (e) {
    console.error(`keyset: ${e.message}`);
    process.exit(1);
  }
}
