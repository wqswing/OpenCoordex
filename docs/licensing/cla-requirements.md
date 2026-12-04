# CLA requirements

> **Status: deferred, not active.** OpenCoordex is maintained by a single author
> who holds copyright in the whole tree, so no contributor agreement is needed
> today and no external contributions are being accepted. This document exists
> for the day a second contributor appears; nothing in it is a current blocker.

Working document, not a contract. It states what the project needs a
contributor licence agreement to accomplish, so counsel can draft the actual
text. Nothing here is legal advice and none of it should be signed as written.

Context: OpenCoordex is dual-licensed. `crates/spec/**`, `docs/spec/**` and
`tools/**` are Apache-2.0; the platform crates are AGPL-3.0-only, and the same
platform is also sold under a commercial licence. Selling that commercial
licence is only possible if the project holds sufficient rights in **every**
line of the platform.

## 1. The one requirement that drives everything

Dual licensing needs the right to **relicense**. Not merely the right to
distribute under AGPL — that is what an ordinary inbound=outbound contribution
already gives — but the right for the project to offer the same code to a
customer under different, non-copyleft terms.

Everything below follows from that sentence. Any CLA that omits a relicensing
grant is decorative: it will pass review and still block the commercial
contract.

## 2. DCO is not enough (and why)

| Instrument | What it certifies | Relicensing? |
|---|---|---|
| DCO 1.1 sign-off | contributor may submit the code under the project's existing licence | **No** |
| Individual CLA with licence grant | broad copyright grant to the project, including sublicensing | **Yes** |
| Copyright assignment | ownership transfers to the project | Yes, but heavier |

A DCO is a statement about provenance, not a transfer of rights. It is the right
tool for the Apache-2.0 half, where inbound equals outbound. It is the wrong
tool for the AGPL-3.0-only half, because the project must be able to grant a
commercial licence that the contributor never agreed to.

## 3. Two tracks

**Track A — `Apache-2.0` paths.** Inbound = outbound. A DCO sign-off
(`git commit -s`) is sufficient. No CLA, no bot, no friction. This is deliberate:
the people we most want contributing are the ones least willing to fill in forms.

**Track B — `AGPL-3.0-only` paths.** CLA required before merge.

The split must be enforced by path, not by intent. A contributor who touches
`crates/spec/src/exec.rs` and `crates/gateway/src/server.rs` in the same PR falls
under Track B for the whole PR, because the review cost of splitting is higher
than the cost of one signature.

## 4. What the Track B grant must contain

1. **Copyright licence — broad enough to matter.** Perpetual, worldwide,
   non-exclusive, royalty-free, irrevocable; to reproduce, prepare derivative
   works of, publicly display, publicly perform, sublicense and distribute the
   contribution and such derivative works, **under any licence terms, including
   proprietary terms**. The "including proprietary" phrase is the load-bearing
   one; without it the rest is decoration.

2. **Patent licence.** Perpetual, worldwide, non-exclusive, royalty-free,
   irrevocable, for patent claims necessarily infringed by the contribution
   alone or in combination with the project, with defensive termination if the
   licensee sues over the project.

3. **Relicensing / sublicensing right, stated separately.** Even where the
   copyright grant implies it, an explicit clause is worth having: counsel and
   customers both look for it, and ambiguity here is what a due-diligence
   reviewer flags.

4. **Moral rights.** To the extent permitted by law, a waiver; where waiver is
   not possible (notably under Chinese and some EU regimes), a consent not to
   exercise moral rights in a way that interferes with the licences above. This
   clause is jurisdiction-sensitive and must be drafted, not copied.

5. **Representations.**
   - the contribution is the contributor's original work;
   - the contributor has the legal authority to grant the licence;
   - the contribution does not knowingly infringe third-party rights;
   - if an employer has rights in the work, the employer has consented (see §5).

6. **No obligation to use.** The project may accept, modify or reject anything.

7. **No warranty, no support obligation.**

8. **Notification duty.** If any representation later becomes inaccurate, the
   contributor must say so.

## 5. The employer problem

In most jurisdictions, work created by an employee within the scope of
employment belongs to the employer, not the employee. An individual CLA signed
by someone whose employer owns the code grants nothing.

Therefore:

- **Individual CLA (ICLA)** — for people contributing on their own time, with an
  explicit statement that no employer has rights in the contribution.
- **Corporate CLA (CCLA)** — for companies contributing on their behalf, with a
  schedule listing authorised employees, plus a mechanism to update the schedule
  without re-signing everything.

Shipping only an ICLA is the common mistake: it looks complete, and it fails in
due diligence exactly when a large customer asks who owns the platform.

## 6. The current-code question

The repository is maintained by one author. Commit history nonetheless shows two
accounts, `Anotonia` (115 commits) and `wqswing` (4). If both belong to the same
legal person — the expected case — there is nothing to negotiate; the only task
is to be able to say so on paper if a customer's counsel asks.

Worth confirming before the first commercial contract, not before the first
commit:

- both accounts are the same legal person;
- no part of the code was written under an employment or contracting
  relationship that gave a third party rights;
- no external patch has been merged without a rights grant (a one-line check of
  `git log --format='%an'` answers it).

If any of those is not true, the affected files need a written assignment
before they can be included in a commercial licence.

## 7. Operational mechanics

- **Where signatures live:** a CLA bot (CLA Assistant or a GitHub App) keyed to
  paths, storing signatures in a public repo; or a signed PDF per contributor,
  recorded in `docs/licensing/signatures/` with the date and the commit range.
- **What CI checks:** that every PR touching a Track B path has a recorded
  signature for its author. A label is not a check.
- **What happens to a PR from an unsigned author on a Track B path:** closed
  with a pointer to the CLA and an offer to re-open after signing. Not merged
  "temporarily".
- **What the CLA does not cover:** comments, documentation and review feedback
  (covered by the DCO for Apache paths; a short sentence in Track B can cover
  the rest).

## 8. Open questions for counsel

1. Licence-back (recommended) or assignment? Assignment is simpler to reason
   about in due diligence; licence-back is far easier to sell to contributors
   and enough for dual licensing.
2. Governing law and forum: Spain, China, or the project's jurisdiction of
   incorporation? This matters more than the clause wording.
3. Moral-rights language for EU and Chinese contributors — waiver, consent, or
   a jurisdiction-specific annex?
4. Is a CCLA schedule ("all employees") acceptable, or must each employee sign?
5. Do we need a separate trademark licence, or is the reservation in
   `LICENSING.md` sufficient?
6. Retroactive scope: does the CLA cover prior commits by the same author, or
   do we need a separate assignment for the existing history?

## 9. Done means

- [ ] CLA text drafted and reviewed by counsel, in English, with a Chinese
      courtesy translation if the first market is China.
- [ ] ICLA and CCLA both exist; CCLA has a schedule mechanism.
- [ ] Path-based enforcement in CI, tested by opening a PR that touches a
      Track B file without a signature.
- [ ] Existing contributions documented (§6), so the commercial licence can be
      offered without a footnote.
- [ ] `LICENSING.md` "Contributions" section updated from "no CLA text exists"
      to point at the signed documents.
