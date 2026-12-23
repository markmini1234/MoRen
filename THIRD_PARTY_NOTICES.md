# Third-party notices

This project is distributed under AGPL-3.0-only for internal use and for
distribution in compliance with the license terms. Upstream snapshots remain
subject to their own licenses and copyright notices.

## Project-managed toolchain (installed at runtime, not committed)

`scripts/install-toolchain.sh` downloads pinned upstream releases into the local
toolchain directory. The binaries are not part of the source repository, and
their upstream licenses continue to apply.

- **Nuclei** `3.11.1`: MIT, <https://github.com/projectdiscovery/nuclei>
- **Nuclei Templates** `10.5.4` (`e7a2f7f0267cc447568b0463bf398a85685e6793`): MIT, <https://github.com/projectdiscovery/nuclei-templates>
- **Semgrep** `1.182.0`: LGPL-2.1-or-later, <https://github.com/semgrep/semgrep>
- **OWASP ZAP** `2.17.1` Core, Python scripts and `zaproxy` client: Apache-2.0, <https://github.com/zaproxy/zaproxy>
- **Eclipse Temurin JRE** `17.0.21.1+2`: GPL-2.0 with Classpath Exception, <https://github.com/adoptium/temurin17-binaries>
- **PyYAML** `6.0.5`: MIT, <https://github.com/yaml/pyyaml>
- **setuptools** `80.9.0`: MIT, <https://github.com/pypa/setuptools>
- **Nmap** `7.993` and its included libpcap build: Nmap Public Source License, <https://nmap.org/book/man-legal.html>
- **CodeQL CLI**: not installed or redistributed. The CLI is governed by separate GitHub Terms and Conditions; only the user may supply it through `AIPENTEST_CODEQL_BIN`.

## Shannon

- Repository: <https://github.com/KeygraphHQ/shannon>
- Pinned commit: `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0`
- License: AGPL-3.0
- Source snapshot: `third_party/shannon/`
- License text: `third_party/shannon/LICENSE`

## PentAGI

- Repository: <https://github.com/vxcontrol/pentagi>
- Pinned commit: `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b`
- License: MIT
- Source snapshot: `third_party/pentagi/`
- License text: `third_party/pentagi/LICENSE`
- Notice: `third_party/pentagi/NOTICE`

## ARTEX Global

- Local checkout: `/Users/markjie/Ducter/projects/artex-global`
- Pinned commit: `e71b3b3cc66435c99a406b46b704ac3c57145401`
- License: AGPL-3.0
- Source snapshot: `third_party/artex-global/`
- Included reference modules: `traffic`, `evidence`, `guard`, `intercept`, `skills/api-recon`, `skills/playwright-cli`, `skills/scopesentry`
- License text: `third_party/artex-global/LICENSE`

## BaaRai/ARTEX

- Repository: <https://github.com/BaaRai/ARTEX>
- Pinned commit: `5265fc1619dff6dcbe8ad6b77ba5f582534f7101`
- License: AGPL-3.0
- Audited source: `skills/` (17 skill packs), plus runtime references in `agent/`, `db/`, `guard/`, `intercept/`, `evidence/`, and `traffic/`
- Integrated content: six platform-adapted skill methods in `backend/app/agent_capabilities.py`; no upstream scripts are executed and no ARTEX-native tool names are presented as available
- Audit: `docs/ba-rai-artex-skill-audit.md`
- License text: the AGPL-3.0 text already included at `third_party/shannon/LICENSE`

## Hack Skills

- Repository: <https://github.com/yaklang/hack-skills>
- Pinned commit: `b10dc8f87bfa323278bceb0260093ffbf819bf3b`
- License: MIT
- Source snapshot: `third_party/hack-skills/`
- License text: `third_party/hack-skills/LICENSE`
- Imported content: all 103 `skills/*/SKILL.md` skill packs, exposed as built-in agent capabilities

## Recon Skills

- Repository: <https://github.com/uphiago/recon-skills>
- Pinned commit: `fd7e2e8105e8c83c5a3820bfd67082a754a69ac0`
- License: MIT
- Source snapshot: `third_party/recon-skills/`
- License text: `third_party/recon-skills/LICENSE`
- Imported content: all 89 `redteam/*/SKILL.md` skill packs, exposed as built-in agent capabilities
