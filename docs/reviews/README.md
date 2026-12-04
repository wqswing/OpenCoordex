# Reviews

Independent audits of code that is already in the repository. They are kept next
to the code rather than in a separate wiki so that a finding and the `file:line`
it refers to age together.

| Date | Subject | Commit | Verdict |
|---|---|---|---|
| 2026-12-02 | `crates/harness` (evaluation harness) | upstream `4a4ad59` | Not usable for long or large runs: no persistence, no progress, no cancel, serial-only. See [harness-audit.md](harness-audit.md). |

Each review ends with a reproduction appendix — commands that re-derive the
findings — because a review that cannot be re-run is an opinion.
