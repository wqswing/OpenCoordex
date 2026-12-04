# ocx-verify-wasm

Browser-side verifier for OpenCoordex audit chains. It compiles the
`opencoordex-spec` audit code to `wasm32-unknown-unknown`, exposes it through a
hand-written C ABI, and ships a single self-contained HTML page. Drag in
`events.jsonl` (and optionally the `head.txt` written by `ocx-spec run`) and the
page tells you whether the hash chain is intact.

Nothing is uploaded. The page `fetch`es one `.wasm` file from the same origin
and calls it directly.

## Build

Requirements: Rust 1.92+ with `rustup`, and the `wasm32-unknown-unknown` target
(the script installs it on first run).

```sh
cd crates/verify-wasm
./build.sh
```

`build.sh` runs:

```sh
rustup target add wasm32-unknown-unknown        # only if missing
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/ocx_verify_wasm.wasm web/
```

Output: `web/ocx_verify_wasm.wasm` (~157 KiB, no imports).

## Run it

```sh
python3 -m http.server 8000 --directory web
# open http://localhost:8000/
```

The page must be served over HTTP. Opening `index.html` as a `file://` URL
fails because browsers refuse to `fetch()` the `.wasm` from a `file://` origin;
that is a browser same-origin rule, not something the page can work around.

To produce a chain to test with:

```sh
cd crates/spec
cargo run -- run ../../docs/spec/examples/vendor-onboarding.yaml \
  --seed 2 --key demo --out /tmp/wasm-demo
# /tmp/wasm-demo/events.jsonl and /tmp/wasm-demo/head.txt
```

Drop both files on the page. `head.txt` is optional; when supplied, the `head=`
line in it is used to pin the expected tail hash.

## Headless check

The same ABI can be exercised without a browser (Node 18+):

```sh
node test/smoke.mjs /tmp/wasm-demo/events.jsonl /tmp/wasm-demo/head.txt
```

The test asserts that the intact chain verifies, that flipping one digit in a
`tokens_in` value breaks it, that a matching head verifies, that a wrong head
fails, and that a truncated tail only fails when a head is supplied.

## What it verifies

For every line of the JSONL file, in file order:

1. It parses as an `opencoordex.audit.node/v1` event.
2. `prev_hash` equals the previous event's `hash` (the first event must point at
   the all-zero genesis hash).
3. Recomputing the SHA-256 over the canonical JSON of every field except `hash`
   and `sig` reproduces the stored `hash`.

If a head digest is supplied, the last event's hash must equal it. This is the
only check that catches a truncated or extended file: a shorter prefix of a
valid chain is itself a valid chain.

## What it does **not** do

- **No signature verification.** Ed25519 signatures over `hash` are neither
  checked nor required. An attacker who rewrites the whole file can recompute
  every hash.
- **No authenticity or trust anchor.** Hashing proves internal consistency, not
  who produced the file. Real assurance needs a head hash (or signature) that
  came from somewhere you already trust.
- **No truncation detection without a head.** Drop the last lines and the
  remaining prefix verifies. Supply `head.txt` to catch it.
- **No semantic validation.** It does not re-run the workflow, check node
  statuses, budgets, approvals, or the workflow digest; it only checks the
  chain arithmetic. Use `ocx-spec audit` (or the CLI) for the rest.
- **Unknown JSON fields are ignored.** They are also not covered by the hash,
  because the event is re-serialised from the typed struct before hashing. Do
  not treat extra fields as authenticated.
- **Single-threaded, one result at a time.** The result buffer is overwritten by
  the next `verify` call; copy it before calling again.
- **No streaming.** The whole file is read into wasm memory. Chains of a few
  hundred MB will hit wasm32's 4 GiB address space / the browser's limits;
  ordinary runs are a few KiB per event.
- **Not a general wasm component.** The ABI below is bespoke and versionless;
  the page and the module are built together.

## ABI

All pointers are byte offsets into the exported `memory`. There are no imports:
`WebAssembly.Module.imports()` is empty.

| Export | Signature | Meaning |
| --- | --- | --- |
| `alloc` | `(len: usize) -> *mut u8` | Reserve `len` bytes for the caller. |
| `dealloc` | `(ptr: *mut u8, len: usize)` | Release a buffer from `alloc`; `len` must match. |
| `verify` | `(events_ptr, events_len, head_ptr, head_len) -> i32` | Verify. `head` may be `(0, 0)`. |
| `result_ptr` | `() -> *const u8` | UTF-8 JSON of the last result. |
| `result_len` | `() -> usize` | Length of that JSON. |

`verify` returns `0` = OK, `1` = broken, `2` = input was not UTF-8. The return
code is a convenience; the JSON in the result buffer is authoritative.

Result shape:

```json
{"ok": true, "events": 9, "head": "sha256:1dae…", "errors": []}
```

`head` echoes the supplied head when one was given (normalised to lowercase
`sha256:<hex>`), otherwise the last event's hash. `errors` is empty iff `ok`.

Call order from JS:

```js
const { instance } = await WebAssembly.instantiate(bytes, {});
const x = instance.exports;
const p = x.alloc(data.length);
new Uint8Array(x.memory.buffer, p, data.length).set(data); // re-create the view after alloc
const rc = x.verify(p, data.length, 0, 0);
const json = new TextDecoder().decode(
  new Uint8Array(x.memory.buffer, x.result_ptr(), x.result_len()).slice(),
);
x.dealloc(p, data.length);
```

## Build notes

`opencoordex-spec` depends on `ed25519-dalek`/`rand_core`, which pull in
`getrandom`. `getrandom` 0.2 refuses to compile for `wasm32-unknown-unknown`
unless its `js` feature is on, and `js` drags in `wasm-bindgen` — which this
crate deliberately avoids. The fix is confined to the wasm crate:

```toml
getrandom = { version = "0.2", features = ["custom"], default-features = false }
```

Feature unification turns on getrandom's pluggable backend for the whole graph,
and `src/lib.rs` provides the `__getrandom_custom` symbol, which always returns
`UNSUPPORTED`. Verification never needs entropy; only key generation would, and
this module cannot sign. `opencoordex-spec` itself is unchanged and gains no
dependencies.

## Layout

```text
crates/verify-wasm/
├── Cargo.toml
├── build.sh                 # target check + release build + copy into web/
├── src/lib.rs               # C ABI, head parsing, result JSON
├── test/smoke.mjs           # headless assertions against the built .wasm
└── web/
    ├── index.html           # single-file UI, inline CSS/JS
    └── ocx_verify_wasm.wasm # build artefact
```
