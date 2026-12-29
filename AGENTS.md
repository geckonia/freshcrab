# AGENTS.md — freshcrab

freshcrab is the automatic updater and validator for openSUSE Tumbleweed and Factory: it watches upstream releases, queues updates, and (via an agent) branches, bumps, cleans, builds, validates, and submits updates to devel projects.

## Contributing

- Every change goes through a pull request from a branch, reviewed by a human. No direct pushes to main.
- Commits are atomic, one concern per commit. Never a revert commit on a PR — fold fixes into the introducing commit (`--fixup` + autosquash). Push lease-guarded.
- Commit subjects are Conventional: `type(scope): imperative lowercase subject`, ~72 cols. The COMMIT subject is what is checked, not just the PR title. Split so the type matches what the commit does (a test rename is `test:`, dead-code removal is `refactor:`) — never bundle two concerns under one mismatched title.

## Before pushing

- Run the adversarial review (OCR) over the exact final diff. Fix what it finds, then one verification re-OCR, then push.
- Full local gate on the final tree: `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test --locked`. All green before pushing; CI on the pushed head is the arbiter.
- Comments and PR bodies state current fact and why, short. No storytelling, dated decision stamps, or provenance narration in either. CI runs the narration check in `geckonia/shared-ci-actions/lint` (pinned in `.github/workflows/lint.yml`) over added comment and Markdown prose lines in the diff; tree mode returns in the change that clears the existing tree hits; `.narration-allowlist` lists the generated man pages and shell completions the scan skips. Review flags the shapes the check does not list.
- Test artifacts live under `target/test-tmp` (or `$CARGO_TARGET_DIR/test-tmp` when cargo builds elsewhere) via `test_support::test_tmp_root()` (files) and `test_support::test_tempdir()` (self-cleaning dirs); the root is probed writable before it is cached, and the first use in a process sweeps it — only directories marked by freshcrab are reaped, once their ownership lock is acquirable (a lock held by a live owner vetoes the reap, however old; a marked directory with no lock file is never reaped) and the age rules are met; the shared fallback is never swept, and a root with a symlinked component is never swept. The sanctioned exceptions are the read-only-checkout fallback and the production checkout scratch dir. The files die with the worktree instead of piling up in /tmp.
- New behaviour gets a test. geectl behaviour is tested in geectl; freshcrab tests only its own logic.

## Rules that bind this repo

- Skill-script takeovers are reimplemented in Rust, never carried over as bash scripts.
- A PR that depends on an unfixed geectl bug stays red until the geectl fix merges and releases; a green CI on such a PR is a defect, not a pass.
- `docs/architecture.md` describes the target state (one queue, daemon planner, token budget as LLM spend). Gaps live in issues, not in the doc.

## Follow-ups

- Blocking findings stay on the PR. Anything else — a follow-up, a nit, a future improvement — gets filed as a GitHub issue so it is not lost. Check for duplicates first; link the existing issue instead of opening a new one.
- Security-sensitive findings stay on the PR — never file attack details, hidden-bug information, or anything the audit stream redacts as a public issue.

## Merging

- Rebase-only. One approving review from a human with write access, all required checks green on the head, no standing CHANGES_REQUESTED, not a draft.
