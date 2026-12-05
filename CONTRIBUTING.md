# Contributing

Thanks for helping. Bug reports, new detection rules and fixes are all welcome.

## Setup

You need Node.js 24 or newer (the hybrid key exchange check needs OpenSSL 3.5+).

```bash
npm install
cp .env.example .env.local   # only needed for chat and monitoring
npm run dev
```

## Before you open a pull request

CI runs the same checks:

```bash
npx tsc --noEmit
npm run lint
npm run build
npx tsx cli/scan.ts samples --fail-on none   # the CLI should still work
```

The project has no unit test framework yet. Verify a rule change by running it against a file that should trigger it and one that should not, and add the fixture to `samples/` when it is useful for others. CI expects `samples/` to keep producing critical findings.

## Where things live

| To change | Edit |
| --- | --- |
| Rules for live endpoints | `src/lib/policy.ts` (and `src/lib/fixes.ts` for config snippets) |
| Rules for config files | `src/lib/config-scan.ts` |
| Rules for source code | `src/lib/code-scan.ts` |
| Rules for certificates and keys | `src/lib/cert-scan.ts` |
| Which files are scanned | `src/lib/file-kinds.ts` |
| The "fix this first" plan and standards text | `src/lib/plan.ts` |
| CBOM output | `src/lib/export.ts` (endpoints) and `src/lib/repo-cbom.ts` (repositories) |
| CLI and GitHub Action | `cli/scan.ts`, `action.yml` |

## Writing a rule

- Give it a stable `ruleId`, a severity, a plain explanation of why it matters, and a concrete fix that can be pasted.
- Cite a source for any date or requirement. Do not state anything about a deadline or standard from memory.
- Prefer false negatives over noisy false positives for source code, and say in the finding text when a match may be harmless.
- Do not state that P-256 or any other algorithm is broken. That has not been confirmed.

## Pull requests

- Keep them focused, with a short description of what changed and how you checked it.
- Never include real keys, tokens or private certificates in a commit, including in `samples/`. Public certificates are fine.
- By contributing you agree your work is released under the [MIT license](LICENSE).
