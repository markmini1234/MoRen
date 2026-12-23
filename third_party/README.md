# Upstream source snapshots

These repositories are vendored for source-level integration and must not be
executed from their upstream lockfiles without first reviewing their runtime
dependencies.

| Project | Commit | License | Status |
|---|---|---|---|
| Shannon | `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0` | AGPL-3.0 | Cloned and pinned |
| PentAGI | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | MIT | Cloned and pinned |
| ARTEX Global | `e71b3b3cc66435c99a406b46b704ac3c57145401` | AGPL-3.0 | Selected reference modules |
| Hack Skills | `b10dc8f87bfa323278bceb0260093ffbf819bf3b` | MIT | All 103 skills imported into built-in capability catalog |
| Recon Skills | `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0` | MIT | All 89 redteam skills imported into built-in capability catalog |

BaaRai/ARTEX at `5265fc1619dff6dcbe8ad6b77ba5f582534f7101` was audited as a
source reference rather than copied as a runtime snapshot: its 17 shipped
skills were reviewed and six tool-agnostic methods were adapted into the
built-in capability catalog without importing the ARTEX-specific scripts or
tool names. See `docs/ba-rai-artex-skill-audit.md`.

The Python engine under `backend/app` contains the native integration. The
snapshots are the source of truth for behavior comparison and licensed code
adaptation.
