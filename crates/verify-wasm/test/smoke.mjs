// Headless smoke test for the wasm ABI: no browser, no bindings, just the
// exported functions. Run after ./build.sh:
//
//   node test/smoke.mjs /tmp/wasm-demo/events.jsonl /tmp/wasm-demo/head.txt
//
// Asserts the good chain verifies, a one-byte edit fails, a matching head
// verifies, and a truncated tail is caught only when a head is supplied.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const wasmPath = join(here, "..", "web", "ocx_verify_wasm.wasm");
const eventsPath = resolve(process.argv[2] ?? "/tmp/wasm-demo/events.jsonl");
const headPath = process.argv[3] ?? "/tmp/wasm-demo/head.txt";

const module = await WebAssembly.compile(readFileSync(wasmPath));
const exportsList = WebAssembly.Module.exports(module).map((e) => `${e.name}:${e.kind}`);
const importsList = WebAssembly.Module.imports(module).map((i) => `${i.module}.${i.name}`);
console.log(`wasm      ${wasmPath} (${readFileSync(wasmPath).byteLength} bytes)`);
console.log(`exports   ${exportsList.join(", ")}`);
console.log(`imports   ${importsList.length ? importsList.join(", ") : "(none)"}`);

const { exports: x } = await WebAssembly.instantiate(module, {});

function verifyBytes(events, head = new Uint8Array(0)) {
  const ep = events.length ? x.alloc(events.length) : 0;
  if (events.length) new Uint8Array(x.memory.buffer, ep, events.length).set(events);
  let hp = 0;
  if (head.length) {
    hp = x.alloc(head.length);
    new Uint8Array(x.memory.buffer, hp, head.length).set(head);
  }
  const rc = x.verify(ep, events.length, hp, head.length);
  const ptr = x.result_ptr();
  const len = x.result_len();
  const text = new TextDecoder().decode(new Uint8Array(x.memory.buffer, ptr, len).slice());
  if (ep) x.dealloc(ep, events.length);
  if (hp) x.dealloc(hp, head.length);
  return { rc, out: JSON.parse(text), text };
}

const good = new Uint8Array(readFileSync(eventsPath));
const headText = readFileSync(headPath, "utf8").trim();
const headBytes = new TextEncoder().encode(headText);

const intact = verifyBytes(good);
console.log(`\nintact    rc=${intact.rc} ${intact.text}`);
assert.equal(intact.rc, 0);
assert.equal(intact.out.ok, true);
assert.equal(intact.out.events, 9);
assert.equal(intact.out.errors.length, 0);
assert.match(intact.out.head, /^sha256:[0-9a-f]{64}$/);

const tampered = new Uint8Array(good);
const needle = new TextEncoder().encode('"tokens_in":1130');
const at = Buffer.from(tampered).indexOf(Buffer.from(needle));
assert.ok(at > 0, "needle not found in events file");
const digit = tampered[at + needle.length - 1];
tampered[at + needle.length - 1] = digit === 0x30 ? 0x31 : 0x30;
const broken = verifyBytes(tampered);
console.log(`tampered  rc=${broken.rc} ${broken.text}`);
assert.equal(broken.rc, 1);
assert.equal(broken.out.ok, false);
assert.equal(broken.out.events, 9);
assert.ok(broken.out.errors.length >= 1);

const withHead = verifyBytes(good, headBytes);
console.log(`head ok   rc=${withHead.rc} ${withHead.text}`);
assert.equal(withHead.rc, 0);
assert.equal(withHead.out.ok, true);
assert.equal(withHead.out.head, intact.out.head);

const wrongHead = new TextEncoder().encode(
  headText.slice(0, -1) + (headText.endsWith("0") ? "1" : "0"),
);
const pinned = verifyBytes(good, wrongHead);
console.log(`head bad  rc=${pinned.rc} ${pinned.text}`);
assert.equal(pinned.rc, 1);
assert.equal(pinned.out.ok, false);

// Drop the last line: internally consistent, so only the head check notices.
const lines = new TextDecoder().decode(good).trimEnd().split("\n");
const truncated = new TextEncoder().encode(lines.slice(0, -1).join("\n") + "\n");
const noHead = verifyBytes(truncated);
const truncPinned = verifyBytes(truncated, headBytes);
console.log(`truncated (no head)   rc=${noHead.rc} ${noHead.text}`);
console.log(`truncated (with head) rc=${truncPinned.rc} ${truncPinned.text}`);
assert.equal(noHead.out.ok, true, "truncation without a head must still verify");
assert.equal(truncPinned.out.ok, false, "truncation with a head must fail");

console.log("\nall assertions passed");
