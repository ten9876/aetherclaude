# Vendored CodeGuard rules

The rule files under `rules/` are vendored **verbatim** (no changes) from
**Project CodeGuard** (a Coalition for Secure AI / OASIS project), release
**2.0.0**, `skills/codeguard/references/`:

- Source: <https://github.com/cosai-oasis/project-codeguard> · <https://project-codeguard.org>
- License: the rules are licensed under Creative Commons Attribution 4.0
  International (CC BY 4.0) — <https://creativecommons.org/licenses/by/4.0/>.
  Project CodeGuard's tooling is Apache-2.0; none of it is vendored here.
- Vendored rules (2026-12-13, from 2.0.0):
  - `hardcoded-credentials.md`, `crypto-algorithms.md`,
    `digital-certificates.md` — the three rules that always apply.
  - `write-memory-safe-systems-code.md` — the C/C++ memory-safety rule
    (`codeguard-0-safe-c-functions.md` in 1.5.0). AetherSDR is C/C++, and
    the fixer did not open the on-demand rules it was pointed at.
- Earlier copies came from 1.5.0 (2026-08-06 and 2026-10-01). 2.0.0 moved the
  rules from `sources/rules/core/codeguard-N-*.md` to
  `skills/codeguard/references/*.md`, dropped their YAML frontmatter and
  revised their text.

`bin/run-agent.sh` injects all four into the `implement-fix` prompt as a
secure-by-default floor. Only this subset is vendored so the fixer's context
stays small and deterministic. The full set lives on the Mini in the Project
CodeGuard plugin checkout
(`~/.claude/plugins/marketplaces/project-codeguard/skills/codeguard/references/`),
which the `security-audit` subagent reads. Update in lockstep with that plugin
(`claude plugin marketplace update project-codeguard`, then
`claude plugin update codeguard-security@project-codeguard`).
