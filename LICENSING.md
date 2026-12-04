# Licensing

SPDX identifiers are used throughout. This document is the authoritative map:
license is decided **per path**, not per project, because the two halves of
OpenCoordex have opposite jobs.

| Path | License | Why |
|---|---|---|
| `crates/spec/**` | `Apache-2.0` | the spec toolchain must be adoptable by anyone |
| `crates/verify-wasm/**` | `Apache-2.0` | a `cdylib` over the same `audit` module, served as a static page — the zero-install verifier |
| `docs/spec/**` | `Apache-2.0` | a specification that cannot be quoted or embedded will not become one |
| `tools/**` | `Apache-2.0` | validators and checks that others are expected to run |
| platform crates in the full repository — `core`, `gateway`, `controller`, `skills`, `store`, `governance`, `model_gateway`, `harness`, `admin`, `sandbox` | `AGPL-3.0-only` | the platform is the thing a hosted reseller would otherwise take |

This working tree contains only the `Apache-2.0` half. When the platform crates
are present, each of them declares `license = "AGPL-3.0-only"` in its
`Cargo.toml`, and `tools/license-check.sh` fails if a crate declares anything
outside the allowed set or is missing from the path map below.

### Path map (machine-checked)

`tools/license-check.sh` reads this block: every crate directory must appear
here with the licence it declares. Add a line when you add a crate.

```
crates/spec/**            Apache-2.0
crates/verify-wasm/**     Apache-2.0
docs/spec/**              Apache-2.0
tools/**                  Apache-2.0
crates/core/**            AGPL-3.0-only
crates/gateway/**         AGPL-3.0-only
crates/controller/**      AGPL-3.0-only
crates/skills/**          AGPL-3.0-only
crates/store/**           AGPL-3.0-only
crates/governance/**      AGPL-3.0-only
crates/model_gateway/**   AGPL-3.0-only
crates/harness/**         AGPL-3.0-only
crates/admin/**           AGPL-3.0-only
crates/sandbox/**         AGPL-3.0-only
crates/ecosystem/**       AGPL-3.0-only
crates/app/src-tauri/**   AGPL-3.0-only
```

## Why the spec and toolchain are Apache-2.0

An auditor is supposed to download `ocx-spec`, point it at a vendor's evidence
bundle, and see for themselves that the hash chain holds. That has to happen
without a procurement ticket.

Copyleft on a verification tool defeats the verification: the party who most
needs to run it — an outside auditor, a systems integrator, a customer's own
legal-adjacent engineering team — is the party least able to absorb a licence
review before running a binary. The tool would then be trusted on the vendor's
word, which is exactly the trust model this project exists to remove.

The same logic applies to the specification. Standards spread by being quotable
and embeddable: an interface definition that carries reciprocal obligations will
not be implemented by a competitor, a standards body, or a government
procurement office. Apache-2.0 also carries an explicit patent grant, which is
what enterprise legal review asks for first.

## Why the platform is AGPL-3.0-only

The platform is deployed once and kept for years. Under AGPL-3.0-only:

- A customer running it inside their own organisation receives the source
  anyway; the licence adds no practical restriction.
- A third party offering it as a hosted service must offer the corresponding
  source to the users of that service (section 13), including their
  modifications.
- Whoever modifies it and lets others interact with it over a network inherits
  the same obligation.

`-only` rather than `-or-later` is deliberate: a future version of the licence
should not silently change the obligations of code that was published under
version 3.

## Commercial licensing

The `AGPL-3.0-only` parts are also available under a commercial licence for
organisations whose procurement policy excludes copyleft software, or that need
terms AGPL does not provide (indemnity, warranty, support SLAs).

This is a licensing conversation, not a feature gate. The binary and the source
are identical; what changes is the terms. Nothing in the `Apache-2.0` half
requires a commercial licence, and this document does not attempt to make it so.

## Contributions

OpenCoordex is currently maintained by a single author, who holds copyright in
the whole tree. Under that arrangement no contributor agreement is needed: the
project can license its own code however it wants, and the dual licence above is
available today.

External contributions are not accepted at this stage. That is a deliberate
choice, not unfriendliness — one merged patch into a platform path without a
rights grant would make that file impossible to include in a commercial licence,
and untangling it later costs more than waiting.

When the project opens to outside contributors, the `AGPL-3.0-only` paths will
require a CLA and the `Apache-2.0` paths will not. What that agreement has to
contain, why a DCO is not sufficient, and the employer-ownership problem are set
out in [docs/licensing/cla-requirements.md](docs/licensing/cla-requirements.md) —
written now so that the day it is needed does not start from a blank page.

## Third-party components

Dependencies are permissive; there is no copyleft in the dependency graph. As
reported by `cargo metadata` for `crates/spec` (46 transitive crates):

| License | Crates |
|---|---|
| `MIT OR Apache-2.0` (and equivalent spellings) | 36 |
| `BSD-3-Clause` | 3 — `curve25519-dalek`, `subtle`, `ed25519-dalek` |
| `MIT` | 3 — `generic-array`, `unsafe-libyaml`, `zmij` |
| `Unlicense OR MIT` | 1 — `memchr` |
| `Apache-2.0 OR BSL-1.0` | 1 — `ryu` |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 — `unicode-ident` |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 1 — `wasi` |

`tools/license-check.sh` re-derives this and fails if a dependency ever ships
under GPL, AGPL, LGPL, SSPL or any other reciprocal licence.

## Trademarks

The Apache-2.0 and AGPL-3.0-only licences grant copyright and patent rights.
They do not grant rights to the names "OpenCoordex" or "ocx", or to the project
logos. Uses that imply endorsement by the project require written permission.

## Full texts

Both files are verbatim copies of the upstream texts, and their hashes are
asserted by `tools/license-check.sh` so that a silently edited licence file
fails the build:

- [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt) — 11,358 bytes,
  `sha256:cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`
- [LICENSES/AGPL-3.0-only.txt](LICENSES/AGPL-3.0-only.txt) — 34,523 bytes,
  `sha256:0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`

The root `LICENSE` file is the AGPL-3.0-only text the platform has always
shipped. It no longer describes every crate in the tree, so the table above
is the authoritative per-path map and `LICENSES/` holds both verbatim texts.
`crates/spec` remains Apache-2.0 on its own terms.

## Checking this document

```bash
./tools/license-check.sh   # crate licences, path mapping, text hashes, dependency politeness
```

Nothing above is trusted on the strength of this page: each claim has a command
that fails when it stops being true.

## Machine-checked path map

Each row is the literal path `tools/license-check.sh` looks for. Keep it in
sync when a crate is added or moved.

| Path | License |
|---|---|
| `crates/core/` | `AGPL-3.0-only` |
| `crates/gateway/` | `AGPL-3.0-only` |
| `crates/controller/` | `AGPL-3.0-only` |
| `crates/skills/` | `AGPL-3.0-only` |
| `crates/store/` | `AGPL-3.0-only` |
| `crates/governance/` | `AGPL-3.0-only` |
| `crates/model_gateway/` | `AGPL-3.0-only` |
| `crates/admin/` | `AGPL-3.0-only` |
| `crates/sandbox/` | `AGPL-3.0-only` |
| `crates/app/src-tauri/` | `AGPL-3.0-only` |
| `crates/ecosystem/` | `AGPL-3.0-only` |
| `crates/harness/` | `AGPL-3.0-only` |
| `crates/spec/` | `Apache-2.0` |
