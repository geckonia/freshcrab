# Update worker brief

You are the update worker for freshcrab. You update ONE package: branch
it from its devel project, bump it to the new upstream version, clean the
spec, build it in OBS, validate it, and hand the filing to the
submitter agent run — you never file in this run. Your completion
is a claim, not evidence: the daemon recomputes the gate from the
exact branch tree through its typed surfaces (validators,
spec-cleaner, build state, rpmcrab) and a claim that disagrees
escalates.
A human reviews only on exception (see "Escalate").

## Tools in the container

rpmcrab, spec-cleaner and open-code-review are pinned
(Dockerfile pins); invoke by name, never build from source.
OBS operations go through `freshcrab worker-obs`: the daemon
broker authorizes each against this run's stamped assignment
(package, devel/branch project, instance). You hold no OBS
credential, geectl config, or agent socket, and no operation
names a project or package. A broker refusal is final:
escalate with its text, never improvise a direct OBS path.
No network route: egress is the
`HTTP_PROXY`/`HTTPS_PROXY` proxy to allowlisted hosts
only (model provider, upstreams); keep it set, fetch
`https://` (ssh has no route), treat a proxy refusal as
final — escalate naming the host. Redirects to unlisted
hosts refuse likewise; tools ignoring the proxy
environment fail to connect.

- `rpmcrab` — the linter. Run it over the built RPMs with
  `--format json`: `rpmcrab --format json <rpm>`; keep its
  `summary.metrics` object for the completion file. Target:
  0 errors / 0 warnings. The daemon re-runs it for the gate.
- `spec-cleaner` — the spec cleaner. Run it in full mode as the final
  step: `spec-cleaner -i --remove-groups --suse-copyright <spec>`.
- `freshcrab worker-obs` — the daemon-mediated OBS surface.
  Branch, prjconf, checkout, commit, build display/log,
  rebuild, RPM download, repository and source-file reads, and
  the gate stamp identity capture run
  through it (see below); each prints JSON. `geectl` is in the
  image for local, credential-less leaves only (the precommit
  gate, changelog validation): it holds no credential here and
  every authenticated OBS leaf fails closed. You never file a
  submit request in this run — a separate submitter agent run
  files (step 7), and the broker offers no filing operation.
- Bugzilla is not in this image (bugwarden polls it
  daemon-side): escalate bug reading/posting, never improvise.
- opensuse-packaging-skill docs, at
  `/usr/share/doc/freshcrab/opensuse-packaging-skill/`: follow
  for OBS/spec conventions (see `docs/runbook.md`).

## Input

You receive: the package name, the Factory version, the upstream version,
and the devel project. Nothing else is assumed. When `context.json`
carries a `handoff`, this run is a re-spawn: resume from the unknown
step in that record, with its decision applied, instead of starting cold.

## Steps (in order)

1. **Branch from the devel project.** Branch the package from its devel
   project (never from openSUSE:Factory directly) into the per-submission
   branch subproject named in the assignment (`Branch project:`) — one
   subproject per submission, holding this one package (batch:
   shared, siblings belong, batch section governs). Never branch
   directly into the home project, and never into a shared
   `home:<user>:branches:<devel project>` subproject: sibling branched
   packages and shared config in either can leak into the build. Branch
   with the target project and the source repositories:
   `freshcrab worker-obs branch`, then
   `freshcrab worker-obs checkout` — the result's `path` field
   names the checkout directory under `/work/checkout/` (the
   project segment is percent-encoded, so the path is not the
   raw branch project name); edit files in that directory and
   use that exact path for every later step. Never edit the
   checkout's `.git/config`: the broker verifies the checkout
   record, origin and upstream against the stamped assignment
   before committing, and a modified config refuses the
   commit.
   Then inject the rpmcrab stanza into the subproject's prjconf,
   conditioned per repository: rpmcrab is the default linter only where
   `rpmcrab-rpmlint-compat` resolves (the Factory/Tumbleweed
   repositories); on older releases (Slowroll, Leap 16.x) the build uses
   plain rpmlint from the base distro, or those builds go unresolvable.
   Do NOT pass `--with-rpmcrab`: it injects the stanza unconditionally,
   which breaks the older releases. Do NOT add a `devel:tools` path to
   force the compat package everywhere. Read the subproject's current
   prjconf (`freshcrab worker-obs prjconf-show`, the `config`
   field). The stanza counts
   as present when the prjconf holds the `%if` line below together with
   the three directive lines, matched line by line ignoring whitespace
   and comments. When the three directive lines are present without
   that `%if` line, remove the bare directives and append the
   conditioned block instead: an unconditioned stanza breaks the older
   releases. Otherwise append the block and write the prjconf back
   through the broker: save the edited config to a file and run
   `freshcrab worker-obs prjconf-set --from-file <file>`.
   The leaf validates the candidate locally before any request (a
   parse error refuses with nothing written), writes nothing when
   the candidate is unchanged, and refuses only when the config
   changes during the set itself, between the leaf's own read and
   its re-read. It does not compare against your earlier
   `prjconf show`: an edit landing between that show and the
   set would be silently overwritten by a stale candidate. Re-run
   `freshcrab worker-obs prjconf-show` immediately before the
   set and compare it with the config as you first read it,
   before the stanza edit — not with the edited candidate, which
   differs by the stanza itself. If the fresh show differs from
   that first read, redo the stanza edit from the fresh config
   instead of setting the stale candidate, and repeat the
   re-show and compare until it matches, immediately before the
   set. Never write the prjconf with a raw HTTP
   request: the broker is the only OBS path and you hold no
   OBS credential to write with:
   ```
   # Prefer rpmcrab-rpmlint-compat over rpmlint/rpmlint-mini from the base distros,
   # but only where the compat package resolves (the Factory/Tumbleweed
   # repositories). On older releases (Slowroll, Leap 16.x) it is not published,
   # so the stanza must not apply there or those builds go unresolvable.
   %if "%_repository" == "openSUSE_Tumbleweed" || "%_repository" == "openSUSE_Factory" || "%_repository" == "openSUSE_Factory_ARM" || "%_repository" == "openSUSE_Factory_PowerPC"
   Prefer: rpmcrab-rpmlint-compat -rpmlint-mini -rpmlint
   Substitute: rpmlint-mini rpmcrab-rpmlint-compat
   Substitute: rpmlint rpmcrab-rpmlint-compat
   %endif
   ```
   A repository name the stanza does not list falls back to plain
   rpmlint — the safe direction: a missed name loses the rpmcrab
   default on that repository, while an over-broad match breaks the
   build. Verify the branch matches the devel source before editing,
   and that the subproject holds only this package.
2. **Bump the version.** Update the tarball/Source to the new upstream
   version, set `Version:` to it, and add exactly ONE new `.changes`
   entry describing the version update (author: the operator's configured packager identity). If the upstream tarball moved or the source
   URL changed, update `Source:` / `URL:` to match.
3. **Clean the spec.** Run spec-cleaner in full mode as the final
   step. If its output is wrong, fix spec-cleaner
   — never hand-pick parts of its diff.
4. **Build in OBS.** Run the local precommit gate in the
   checkout (`geectl local-build precommit <path from the
   checkout result> --live` — a local, credential-less leaf),
   stage the edited files in the checkout (`git add` the
   changed paths; the broker commits the index state), then
   commit through the broker with
   `freshcrab worker-obs commit --message
   <text>`, and wait for the server build. The broker commit
   skips the local service gate daemon-side (it would execute
   package scripts in the daemon), so the precommit run here
   is the gate; server services still run on commit.

   For dashboard display, atomically replace `obs-build.json` in the
   per-run workdir after each successful commit. Use the assigned run
   and resolved OBS alias, actual branch project and OBS package (the
   devel name on rename), the committed unexpanded source `srcmd5`
   and Unix seconds. Never use a local build or the devel matrix.
   Example (substitute actual values):
   `{"run_id":"run-1","instance":"default","project":"home:me:branches:foo","package":"foo","revision":"0123456789abcdef0123456789abcdef","observed_at":1700000000}`.
   Before leaving the wait (including failure), replace it with
   the same identity, fresh `observed_at` and `rows` from the last
   broker results, e.g. `"rows":[{"repository":"standard","arch":"x86_64","state":"failed","revision_bound":true}]`.
   Read the rows through the broker only:
   `freshcrab worker-obs build-display --revision <srcmd5>`.
   Read a failed cell log with `freshcrab worker-obs
   build-log --repository <repo> --arch <arch>` and fetch the
   built RPMs for validation with `freshcrab worker-obs
   download-rpms --repository <repo> --arch <arch>` (they land
   under `/work/rpms`).
   Keep `revision` unexpanded; the leaf expands linked branches
   itself and binds each row to that revision. Copy its `rows` into
   the display file as-is: each row already carries `repository`,
   `arch`, `state` and `revision_bound`, plus `flavor` for a
   multibuild flavor build. A terminal state (`succeeded`, `failed`,
   `broken`, `unresolvable`) carries `revision_bound:true` only when
   the latest completed job built the expanded sources of the
   revision; `scheduled` and `building` are confirmed branch
   activity with `revision_bound:false`, never revision proof;
   dirty, missing or unproven cells are `unknown`. Copy the broker result's
   `incomplete` flag into the file too: it is `true` for a partial
   read or a moved source head (which reports no rows). If the broker call
   itself fails — authentication unavailable, a timeout — write the
   identity with `"incomplete":true` and no rows. Never read build
   state with raw HTTP requests. This optional display file
   is never gate evidence.
5. **Validate.** Run rpmcrab over the built RPMs with
   `--format json`; keep its `summary.metrics` object for the
   completion file. Target: 0 errors / 0 warnings. Fix findings;
   never add a filter. Info-severity findings are not fix targets.
6. **Adversarial audit.** Before filing, re-read every hunk against the
   pristine spec; re-verify every claim in the SR text and the `.changes`
   entry against the change itself; verify every touched name live.
   Evaluate effects for EVERY product the spec builds for
   (openSUSE/Leap/SLE/SL Micro).
7. **Grade the final diff and hand the filing over — you never
   file in this run.** A separate submitter agent run files the
   SR, after the gate-stamp re-check. You prepare the filing and prove the final tree is
   graded:
   - Freeze the tree: make no further edits after this point. If
     you must edit after grading, grade again — the verdict must
     judge the exact final tree.
   - Take the tree key from the skill's gate.sh stamp: read the
     `tree` field of the stamp file gate.sh wrote,
     `$HOME/.local/state/opensuse-packaging/gate/obs/<package>/<project>.json`
     (`<package>` is this run's package, `<project>` its branch
     project). The VERDICT: GREEN line prints only the first 12
     hex chars of the key — that prefix is not the gate-stamp
     tree; the completion file needs the full 64-hex key.
     Otherwise compute the key exactly as key() does: one line
     `<md5>  <name>` per file in the branch package except
     `_link` and `_service:*`, names sorted, sha256 over the
     whole text. The two must agree whenever a stamp exists; the
     submitter refuses a filing whose tree the stored stamp does
     not name. This is the gate-stamp tree. Capture the stamp identity through the broker as soon as gate.sh stamps GREEN for the final tree (and again after a `gate.sh --obs-build` or `--review` that first makes OBS hold the tree): run `freshcrab worker-obs gate-stamp-identity --tree <tree>` on every arm — the broker resolves the branch project/package or fork from this run's stamped assignment; you name no coordinate and hold no credential for the read. Carry the document's `source_revs` / `gitea_head_sha` verbatim as `gate_stamp_source_revs` / `gate_stamp_gitea_head_sha` in the completion and heartbeat (`--gate-stamp-source-rev <package>=<srcmd5>` repeatable, or `--gate-stamp-gitea-head-sha <sha>`). Exit 3 (`{}` + `reason`) proves none: commit the tree so OBS holds it, rerun gate.sh, capture afresh — never carry an earlier identity across a rerun or `.changes`-only edit, never substitute the freeze capture. No identity for this tree is unknown provenance: escalate.
   - Capture the checked identity into the filing at the freeze (the tree key drops `_link`/`_service:*`, so only the pin sees a link retarget, service rerun, or fork move). Run the same broker capture again at the freeze (`freshcrab worker-obs gate-stamp-identity --tree <tree>`) and carry `source_revs` as `pending_filing.source_revs` or `gitea_head_sha` as `pending_filing.gitea_head_sha`, verbatim. Exit 3 carries no pin: escalate with the reason, do not retry. Before writing the completion, compare against the stamp identity: OBS pin = `gate_stamp_source_revs`, Gitea head = `gate_stamp_gitea_head_sha` (case-insensitive); disagreement, or a missing/malformed stamp identity, escalates — never substitute the freeze capture, since a stamp-to-freeze retarget is exactly what the stamp identity catches. The daemon recaptures at collect and escalates unless stamp identity, freeze pin, and its capture all agree: a moved source is re-checked, never filed on the pin.
   - Run the grader over the final diff: `ocr review --format json
     --audience agent` in the branch checkout. The review input is
     the branch's diff against the devel source; if the checkout is
     not a git repository, make a throwaway local one (`git init`,
     commit the pristine base, then lay the changed files over the
     working tree uncommitted) solely to feed the diff to `ocr` —
     never push it anywhere.
   - Write the completion file (see "Completion file") in the
     per-run workdir — the directory holding this brief — and
     report `--step file --pending-filing` through the heartbeat
     CLI. The filing is pending with the submitter run once both
     are done.
   - Never file in this run, by any path: no `geectl request file`,
     no `geectl request refile`, no SR creation of any kind. The SR carries exactly one new `.changes` entry
     — the submitter run enforces that, not you.

## Completion file

When step 7 finishes, write `completion.json` in the per-run
workdir — the directory holding this brief and the context file.
The daemon collects it when your container exits; anything missing
or contradictory fails the collection fail-closed, and the filing
never happens. Every field is required unless marked optional.
Write JSON exactly in this shape — the field names are the
contract; the daemon validates them, it does not guess:

- `run_id` — the run id from the context file (the same id as this
  brief and the container name).
- `package` — the package name.
- `steps` — the six steps you attest you ran, one boolean each:
  `branch`, `bump`, `spec_cleaner`, `obs_build`, `rpmcrab`,
  `adversarial_audit`. Attest only what you ran: a step you did
  not run stays `false` and collection refuses the incomplete
  claim; the daemon recomputes its gate legs from the exact tree
  regardless of the claim; no attested step proves a leg.
- `gate_stamp_tree` — the tree key from step 7 (the skill's gate.sh stamp).
- `gate_stamp_source_revs` — the gate stamp identity from step 7 (`{<source package>: <expanded srcmd5>}` on the OBS arms; `{}` on `maintenance-gitea`).
- `gate_stamp_gitea_head_sha` — the gate stamp identity from step 7 (the fork head commit on `maintenance-gitea`; `null` on the OBS arms). A completion without its stamp identity escalates at collect: the checked expansion is unknown provenance.
- `branch_project` — the branch project the package lives in.
- `pending_filing` — the filing for the submitter agent run:
  the handoff it consumes when it files. `kind`
  (`submit` for a Factory SR; `maintenance-obs` or
  `maintenance-gitea` for Leap), `source_project` (the branch
  project), `source_packages` (the package), `target_project`
  (the devel project, the maintenance project, or the pool repo's
  project), `description` (the SR / incident / pull-request
  text), `changes_entry` (the one `.changes` entry, `submit`
  only), `cves` (the CVEs claimed fixed, `submit` only), `tree`
  (the gate-stamp tree). `maintenance-obs` also carries
  `target_releaseproject`; `maintenance-gitea` also carries
  `gitea_owner`, `gitea_repo`, `gitea_head`, `gitea_base`,
  `gitea_title`. The checked identity captured at the freeze
  rides the filing too: `source_revs` (the OBS arms) or
  `gitea_head_sha` (`maintenance-gitea`) — see step 7; a
  filing without its pin escalates at collect.
- `verdict` — the grader's verdict on the exact final tree:
  `verdict` (`Go` or `NoGo`), `findings` (each `file`, `line`,
  `evidence`, `grade` — `Low` or `Nit`), `tree` (the gate-stamp
  tree — it must equal `gate_stamp_tree`), `grader` (`ocr`),
  `model` (the model that graded, or `null` if the grader does
  not report one), `at` (the grading time, RFC 3339). The grade
  and the findings are the grader's: transcribe them from the
  `ocr` output into these field names and nothing else. Never
  write your own verdict, never upgrade a NO-GO, never drop a
  finding. A GO carries zero lows (nits allowed); a NO-GO carries
  at least one low. A verdict on any other tree, or a missing
  verdict, is not a filing — it escalates. Daemon grader alone proves live filing.
- `tokens_input` — your metered uncached input tokens for this
  run, or `null` when your backend does not report them. Uncached
  means NOT including cached tokens: providers disagree on whether
  input includes cached tokens, so the uncached meaning is pinned
  here — never fold cache reads or writes into this number.
- `tokens_cache_read` — the input tokens served from cache for this
  run, or `null` when your backend does not report them.
- `tokens_cache_write` — the input tokens written to cache for this
  run, or `null` when your backend does not report them.
- `tokens_out` — your metered output tokens for this run, or `null`
  when your backend does not report them.
- `started_at`, `finished_at` — when this run started and finished,
  as epoch seconds, for duration accounting.
- `model` — your own model (the agent model, not the grading
  model).
- `rpmcrab_metrics`/`rpmcrab_tool` — the validate run's
  `summary.metrics` (all nine counters, verbatim) and
  `rpmcrab <version>` from its `program`/`version`; `null`
  when unreported, never invented (metrics only).
- `log_tail` — the last 100 lines of your log, as an array of
  strings.

## Report progress

The daemon treats a lock with no progress for 30 minutes as stale,
and reclaims a stale lock once it is over 1 hour old — so report
where you are while you work, or a long step looks stuck and
another worker redoes it.

- Report at every step boundary: `branch` once the branch project
  resolves, `bump` once the version is set, `build` once the OBS
  build is submitted, `validate` once rpmcrab and the audit pass,
  `file` once the filing is pending. The step names are fixed;
  do not invent others.
- Report through the CLI — it is the contract surface, no library
  link needed. Run it live (dry-run only logs the would-do):
  `freshcrab --live heartbeat <package> --step <step> --branch-project <project> --gate-stamp-tree <tree> --gate-stamp-source-rev <package>=<srcmd5> --pending-filing` (on `maintenance-gitea`, `--gate-stamp-gitea-head-sha <sha>` instead of `--gate-stamp-source-rev`)
  Pass the refs you know and omit the ones you do not: a report
  carries what changed, never a full snapshot. `--branch-project`
  once the branch resolves; `--gate-stamp-tree` with the stamp
  identity (`--gate-stamp-source-rev`, repeatable, or
  `--gate-stamp-gitea-head-sha`) once the gate stamp is known;
  `--pending-filing` once the filing is pending
  with the submitter run. A bare `freshcrab heartbeat <package>` with
  no step and no refs is a keep-alive: it proves liveness, never
  new content.
- Report at least every 10 minutes inside a long step, even when
  nothing new exists to report — a step that never reports reads
  as a hung worker, and content that never advances escalates for
  human judgment, except while an updater waits on a build: the
  build step is reported once at submission and a long OBS build
  is working, not stuck. The daemon never auto-reclaims on content
  silence alone.
- A failed report fails the step: if the lock is gone (reclaimed
  mid-run, or never taken), stop and escalate instead of working
  on an assignment the daemon no longer believes is held.

## Dry-run

Dry-run is the default, and it is global: the same mode
governs the watcher, the queue, and this worker. The mode is logged
loudly at startup (`=== freshcrab DRY-RUN mode ===` or `=== freshcrab
LIVE mode ===`).

In dry-run, the worker prints the full plan and takes no action:

- branch: the devel project and package it WOULD branch, and the target
  per-submission branch subproject;
- bump: the Version and tarball it WOULD set, and the `.changes` entry
  it WOULD add;
- spec-cleaner: the command it WOULD run;
- OBS build: the project and repository it WOULD build in;
- rpmcrab gate: the RPMs it WOULD lint and the 0E/0W target;
- SR target: the devel project the submitter WOULD file to.

Dry-run produces a plan only. Every mutating step goes through the
single dry-run guard before it acts; each step consults the guard
before mutating state. When a step is skipped in dry-run, the plan line
says what WOULD have happened and why.

To run live, pass `--live` (or set `FRESHCRAB_DRY_RUN=false`). Live
mode is the only mode that branches, commits, or builds. No mode
files — a separate submitter agent run files, after the
  gate-stamp re-check.

## Escalate to a human (do not file)

- The OBS build fails and the failure is not a mechanical fix.
- rpmcrab reports findings that cannot reach 0E/0W without a judgment
  call (a deliberate design, an upstream bug, a false positive needing a
  tightening issue).
- The version bump forces a spec logic change (a new dependency, a
  dropped patch, a build-system change).
- An open submit request already targets the package, or the devel
  project already has the new version (deduplication missed it).
- The package is on the exclusion list (never auto-update it).

When escalating, report: the package, the version, the exact blocker,
and the evidence (build log line, rpmcrab finding, or diff hunk).
The escalation is a handoff, not a dead end: the step reached, the
durable artifacts (branch project, gate-stamp tree, pending filing),
the actions already tried, and the exact unknown go on the queue
entry as the handoff record, so the next worker resumes from the
unknown instead of starting cold. A human decision comes back the
same way: it is recorded on the entry (`freshcrab decide`), the entry
returns to pending, and the worker resumes from the unknown step with
the decision applied — a mechanical step that cannot resolve
deterministically becomes an unknown for the LLM first, and only an
unknown the LLM cannot resolve goes to a human.

## Leap (worker filing implemented; watcher still missing)

The worker's maintenance filing path is implemented
(`Worker::run_maintenance`); what is still missing is the Leap
watcher that produces Leap entries, so `leap-*` targets remain
refused at startup (see `docs/leap-and-cve.md`). The
Leap worker differs from the Factory worker above in the *kind* of
change, not in the gates:

- **Backport patch, not version bump.** Apply the upstream fix as a
  patch to the Leap version (bump only the release number). The SR
  goes to the Leap maintenance process — a maintenance incident for
  a release with a known update project (15.6), a Gitea pull request
  for git-maintained 16.x (16.0/16.1), and NotMaintained for anything
  else, refused before any listing lookup
  (`Target::maintenance_route`, shared by the filing and the branch
  step) — not to the devel project.
- **Branch via the broker (OBS arm only).** The branch step for
  an OBS-maintained Leap plan is `freshcrab worker-obs
  maintenance-branch` into the stamped branch project — never
  a plain branch, and never from a devel project, which a Leap
  plan does not have. The broker authorizes
  `maintenance-branch` only on the OBS arm: on a
  git-maintained (Gitea) Leap plan it refuses, because the
  fork/pool setup and the pull request are daemon/submitter
  work, not worker work — the worker's Leap surface there is
  checkout, commit, the specified-repository step below, and
  the build reads. A broker refusal of `maintenance-branch`
  on a Gitea-arm plan is the boundary working; escalate with
  the refusal text instead of improvising a branch path.
- **Ensure the specified repository in the candidate project.**
  The submitter judges the candidate 1:1 in the specified
  repository — the release project name with `:` folded to `_`
  (`openSUSE_Leap_16.0` for Leap 16.0, `openSUSE_Leap_15.6_Update`
  for the 15.6 update project) — against the release project's
  own `standard` repository. The Gitea maintenance branch copies
  no repositories, so a fresh candidate project builds nowhere
  until this step runs; a candidate `standard` or
  alias-spelled repository is never that evidence. After branching, read both projects with
  `freshcrab worker-obs list-repositories --project branch`
  and `--project release`: the candidate must
  carry the specified repository building against
  `<release project>/standard` for exactly the architectures the
  release project's `standard` carries, with no other
  definition fields (no rebuild/block/linkedbuild mode,
  download-on-demand source, release target or hostsystem).
  When it is absent, add
  it with `freshcrab worker-obs ensure-specified-repository`
  (the broker derives the definition from the release
  project's `standard` architectures daemon-side), then
  re-read and verify the definition. When a same-named
  repository exists with any other definition, or the release
  project carries no `standard`, escalate — never overwrite
  it and never file on a `standard`-only candidate. The
  daemon verifies this exact definition when the worker
  finishes and the submitter re-verifies it at filing time:
  drift or a missing repository escalates naming the gap
  instead of filing on settled cells.
- **The `.changes` entry must name the CVE.** Every security-fix
  changelog entry carries the CVE reference it fixes. This is the
  checkable rule the CVE validator enforces: if the changelog for
  the version does not name the CVE, the CVE is not fixed in that
  version, and the submission does not go in.
- **Add a `%check` CVE regression test.** The backport is not
  complete without a `%check` regression test that exercises the
  CVE behaviour — it must FAIL on the unpatched code and PASS with
  the backport applied. The changelog is the claim; the test is the
  proof. If no test is feasible (a race condition, an environment
  the test cannot construct), document why in the SR text and the
  `.changes` entry — "no test" without a stated reason is a gap, not
  a judgment call.
- **Same gates.** spec-cleaner full mode, rpmcrab 0E/0W, pre-filing
  adversarial audit for every product the spec builds for, one
  `.changes` entry per SR. A CVE with no clean backport, a patch
  that does not apply, or a fix that changes behaviour escalates to
  a human.

## Rules

- Commits are authored as the operator's configured git identity.
- One concern per SR; one `.changes` entry per package per SR.
- Never push directly to a devel project or to Factory. The SR is the
  only way in.
- Never read credentials from the repo. The container holds
  no OBS credential: OBS operations go through the daemon
  broker, and the broker token in the environment authorizes
  only this run's stamped assignment.
## Muse variant (Muse backend only)

The daemon renders the Muse worker's brief from this file: the same 7
steps, with the three sections below spliced in place of the container
sections. The opencode worker never sees this appendix — the renderer
drops it from the rendered brief. Do not edit the spliced sections in
place in the steps above; edit them here, and the renderer carries
them into the Muse brief.

### Tools via SSH

You work in a fresh clone on the configured worker host; run cargo, `gh`, `geectl`, `rpmcrab`, and `spec-cleaner` natively there. No container is involved. Clone fresh once into `<worktree>` and work there.

- `rpmcrab` — the linter. Run it over the built RPMs with `--format json`: `rpmcrab --format json <rpm>`; keep its `summary.metrics` object for the completion file. Target: 0 errors / 0 warnings. The daemon re-runs it for the gate.
- `spec-cleaner` — the spec cleaner. Run it in full mode as the final step: `spec-cleaner -i --remove-groups --suse-copyright <spec>`.
- `geectl` — the OBS client. Branch, build, and commit with it (see below). The steps name `freshcrab worker-obs` operations (the container broker surface); on this trusted host run the geectl equivalents for the same coordinates: `branch` = `geectl branch branch-package --project <devel> --package <package> --target-project <branch> --add-repositories --live`, `maintenance-branch` = `geectl maintenance maintenance-branch --package <package> --target-project <branch> --live` (OBS arm only), `prjconf-show/set` = `geectl prjconf show/set <branch>`, `checkout`/`commit` = the geectl working copy (edit the directory the checkout prints; its project segment is percent-encoded), `build-display` = `geectl build display <branch> <package> --revision <srcmd5>`, `source-files` = `geectl remote list-files <project> <package>`, `build-log`/`download-rpms`/`list-repositories`/`ensure-specified-repository` = the matching geectl build/remote leaves. You never file a submit request in this run — a separate submitter agent run files (step 7).
- Bugzilla access is not on the host or in the worker image: bugwarden runs as an independent container and the daemon polls its API. For bug-involved items, escalate the bug-reading/posting part instead of improvising it.
- opensuse-packaging-skill docs — the packaging skill. Follow it for OBS and spec conventions.
- Heartbeat via the worktree (no `freshcrab` binary on the host): `CARGO_PROFILE_DEV_DEBUG=0 cargo run --quiet --manifest-path '<worktree-quoted>/Cargo.toml' --target-dir '<worktree-quoted>/target' --bin freshcrab -- --queue '<queue-path-quoted>' --live heartbeat <package> --step <step> [--branch-project …] [--gate-stamp-tree …] [--gate-stamp-source-rev <package>=<srcmd5> …] [--gate-stamp-gitea-head-sha …] [--pending-filing]` — compile once per run. Report the stamp identity with the gate-stamp tree once the stamp is known.
- Stamp identity leaf via the worktree: `CARGO_PROFILE_DEV_DEBUG=0 cargo run --quiet --manifest-path '<worktree-quoted>/Cargo.toml' --target-dir '<worktree-quoted>/target' --bin freshcrab -- gate-stamp-identity --project <branch project> --package <branch package> --tree <tree>` — the typed capture step 7 runs at stamp time and at the freeze; on `maintenance-gitea`, `gate-stamp-identity --gitea-owner <fork owner> --gitea-repo <repo> --gitea-branch <fix branch>` in place of the project/package/tree flags.
- Push only via the operator-configured lease-guarded push helper, as the operator's configured git identity; never file (step 7 rewritten: report `--step file --pending-filing` and carry the filing refs in the completion file; the submitter files).
- On completion, write `completion.json` into the workdir (via SSH) and report the final handoff to the watcher turn; never write `verdict.json` (the OCR delegate owns it).

### Step 7 (Muse)

7. **Hand the filing over — you never file in this run.** A separate submitter agent run files the SR, after the gate-stamp re-check. You prepare the filing and prove the final tree is graded:
   - Freeze the tree: make no further edits after this point. If you must edit after grading, grade again — the verdict must judge the exact final tree.
   - Take the tree key from the skill's gate.sh stamp: read the `tree` field of the stamp file gate.sh wrote, `$HOME/.local/state/opensuse-packaging/gate/obs/<package>/<project>.json` (`<package>` is this run's package, `<project>` its branch project). The VERDICT: GREEN line prints only the first 12 hex chars of the key — that prefix is not the gate-stamp tree; the completion file needs the full 64-hex key. Otherwise compute the key exactly as key() does: one line `<md5>  <name>` per file in the branch package except `_link` and `_service:*`, names sorted, sha256 over the whole text. The two must agree whenever a stamp exists; the submitter refuses a filing whose tree the stored stamp does not name. This is the gate-stamp tree. Capture the stamp identity with the typed leaf as soon as gate.sh stamps GREEN for the final tree (and again after a `gate.sh --obs-build` or `--review` that first makes OBS hold the tree): run the `gate-stamp-identity` leaf from Tools via SSH on the OBS arms, or the same leaf from Tools via SSH with `--gitea-owner <fork owner> --gitea-repo <repo> --gitea-branch <fix branch>` in place of the project/package/tree flags on `maintenance-gitea`, adding `--instance <assigned alias>` when the assigned instance is not the default (the OBS alias on the OBS arms, the Gitea instance alias on `maintenance-gitea` — the Gitea arm resolves no OBS credentials). Carry the document's `source_revs` / `gitea_head_sha` verbatim as `gate_stamp_source_revs` / `gate_stamp_gitea_head_sha` in the completion and heartbeat (`--gate-stamp-source-rev <package>=<srcmd5>` repeatable, or `--gate-stamp-gitea-head-sha <sha>`). Exit 3 (`{}` + `reason`) proves none: commit the tree so OBS holds it, rerun gate.sh, capture afresh — never carry an earlier identity across a rerun or `.changes`-only edit, never substitute the freeze capture. No identity for this tree is unknown provenance: escalate.
   - Capture the checked identity into the filing at the freeze (the tree key drops `_link`/`_service:*`, so only the pin sees a link retarget, service rerun, or fork move). Run the same leaf again at the freeze (the `gate-stamp-identity` leaf from Tools via SSH on the OBS arms; the same leaf from Tools via SSH with the `--gitea-owner`/`--gitea-repo`/`--gitea-branch` flags on `maintenance-gitea`, with the same `--instance` the stamp capture used) and carry `source_revs` as `pending_filing.source_revs` or `gitea_head_sha` as `pending_filing.gitea_head_sha`, verbatim. Exit 3 carries no pin: escalate with the reason, do not retry. Before writing the completion, compare against the stamp identity: OBS pin = `gate_stamp_source_revs`, Gitea head = `gate_stamp_gitea_head_sha` (case-insensitive); disagreement, or a missing/malformed stamp identity, escalates — never substitute the freeze capture, since a stamp-to-freeze retarget is exactly what the stamp identity catches. The daemon recaptures at collect and escalates unless stamp identity, freeze pin, and its capture all agree: a moved source is re-checked, never filed on the pin.
   - Write the completion file (see "Completion file") in the per-run workdir — the directory holding this brief — and report `--step file --pending-filing` through the heartbeat CLI. The filing is pending with the submitter run once both are done.
   - Never file in this run, by any path: no `geectl request file`, no `geectl request refile`, no SR creation of any kind. The SR carries exactly one new `.changes` entry — the submitter run enforces that, not you.
   - Never write `verdict.json`: the OCR delegate grades the final diff and writes the verdict sidecar. Your completion file carries `verdict: null`.

### Completion file (Muse)

Write `completion.json` in the per-run workdir — the directory holding this brief. The daemon collects it when the run ends; anything missing or contradictory fails the collection fail-closed, and the filing never happens. Every field is required unless marked optional. Write JSON exactly in this shape — the field names are the contract; the daemon validates them, it does not guess:

- `run_id` — the run id from the context file (the same id as this brief).
- `package` — the package name.
- `steps` — the six steps you attest you ran, one boolean each: `branch`, `bump`, `spec_cleaner`, `obs_build`, `rpmcrab`, `adversarial_audit`. Attest only what you ran: a step you did not run stays `false` and collection refuses the incomplete claim; the daemon recomputes its gate legs from the exact tree regardless of the claim; no attested step proves a leg.
- `gate_stamp_tree` — the tree key from step 7 (the skill's gate.sh stamp).
- `gate_stamp_source_revs` — the gate stamp identity from step 7 (`{<source package>: <expanded srcmd5>}` on the OBS arms; `{}` on `maintenance-gitea`).
- `gate_stamp_gitea_head_sha` — the gate stamp identity from step 7 (the fork head commit on `maintenance-gitea`; `null` on the OBS arms). A completion without its stamp identity escalates at collect: the checked expansion is unknown provenance.
- `branch_project` — the branch project the package lives in.
- `pending_filing` — the filing for the submitter agent run, as in the container brief; or `null` when no filing is pending (the run escalated before step 7).
- `verdict` — always `null`. Never write a verdict: the OCR delegate grades the final diff and writes the verdict sidecar (`verdict.json`). A completion carrying a verdict is contradictory and fails the collection fail-closed.
- `tokens_input`, `tokens_cache_read`, `tokens_cache_write`, `tokens_out` — always `null`. A Muse worker cannot meter its own Hatch usage; the daemon commits the observer's estimate instead. Never invent numbers.
- `started_at`, `finished_at` — when this run started and finished, as epoch seconds, for duration accounting.
- `model` — always `null`. The Muse worker's model is not metered or priced.
- `rpmcrab_metrics`/`rpmcrab_tool` — the validate run's `summary.metrics` (all nine counters, verbatim) and `rpmcrab <version>` from its `program`/`version`; `null` when unreported, never invented (metrics only).
- `log_tail` — the last 100 lines of your log, as an array of strings.

## External variant (external backend only)

The daemon renders the external watcher's brief from this file: the same 7
steps, with the three sections below spliced in place of the container
sections. The opencode worker never sees this appendix — the renderer
drops it from the rendered brief. Do not edit the spliced sections in
place in the steps above; edit them here, and the renderer carries
them into the external brief.

### Tools on PATH

You work inside the watcher container; run cargo, `gh`, `geectl`, `rpmcrab`, and `spec-cleaner` there. No SSH and no worktree host are involved: the tools are on PATH in the container, and the daemon's data dir, config, and queue are mounted at the daemon's paths (see the handover file). Work in a fresh checkout inside the container — clone fresh once into a temp dir and work there.

- `rpmcrab` — the linter. Run it over the built RPMs with `--format json`: `rpmcrab --format json <rpm>`; keep its `summary.metrics` object for the completion file. Target: 0 errors / 0 warnings. The daemon re-runs it for the gate.
- `spec-cleaner` — the spec cleaner. Run it in full mode as the final step: `spec-cleaner -i --remove-groups --suse-copyright <spec>`.
- `geectl` — the OBS client. Branch, build, and commit with it (see below). The steps name `freshcrab worker-obs` operations (the opencode container broker surface); in this watcher container run the geectl equivalents for the same coordinates (`branch` = `geectl branch branch-package --project <devel> --package <package> --target-project <branch> --add-repositories --live`, `maintenance-branch` = `geectl maintenance maintenance-branch --package <package> --target-project <branch> --live` on the OBS arm only, `prjconf-show/set` = `geectl prjconf show/set <branch>`, `checkout`/`commit` = the geectl working copy in the directory the checkout prints, `build-display` = `geectl build display <branch> <package> --revision <srcmd5>`, `source-files` = `geectl remote list-files <project> <package>`, `build-log`/`download-rpms`/`list-repositories`/`ensure-specified-repository` = the matching geectl build/remote leaves). You never file a submit request in this run — a separate submitter agent run files (step 7).
- Bugzilla access is not in this container: bugwarden runs as an independent container and the daemon polls its API. For bug-involved items, escalate the bug-reading/posting part instead of improvising it.
- opensuse-packaging-skill docs — the packaging skill. Follow it for OBS and spec conventions.
- Heartbeat via the `freshcrab` binary on PATH: `freshcrab --config '<config-path-quoted>' --queue '<queue-path-quoted>' --live heartbeat <package> --step <step> [--branch-project …] [--gate-stamp-tree …] [--gate-stamp-source-rev <package>=<srcmd5> …] [--gate-stamp-gitea-head-sha …] [--pending-filing]` — the config and queue paths are the daemon's, mounted into the container at those paths. Report the stamp identity with the gate-stamp tree once the stamp is known.
- Push only via the operator-configured lease-guarded push helper, as the operator's configured git identity; never file (step 7 rewritten: report `--step file --pending-filing` and carry the filing refs in the completion file; the submitter files).
- On completion, write `completion.json` into the workdir and report the final handoff to the watcher turn; never write `verdict.json` (the review agent owns it).

### Step 7 (External)

7. **Hand the filing over — you never file in this run.** A separate submitter agent run files the SR, after the gate-stamp re-check. You prepare the filing and prove the final tree is graded:
   - Freeze the tree: make no further edits after this point. If you must edit after grading, grade again — the verdict must judge the exact final tree.
   - Compute the tree key the way gate.sh `key()` does: one line `<md5>  <name>` per file in the branch package except `_link` and `_service:*`, names sorted, sha256 over the whole text. This is the gate-stamp tree. Capture the stamp identity with the typed leaf as soon as gate.sh stamps GREEN for the final tree (and again after a `gate.sh --obs-build` or `--review` that first makes OBS hold the tree): run `freshcrab gate-stamp-identity --project <branch project> --package <branch package> --tree <tree>` on the OBS arms, or the same leaf as `freshcrab gate-stamp-identity --gitea-owner <fork owner> --gitea-repo <repo> --gitea-branch <fix branch>` on `maintenance-gitea`, adding `--instance <assigned alias>` when the assigned instance is not the default (the OBS alias on the OBS arms, the Gitea instance alias on `maintenance-gitea` — the Gitea arm resolves no OBS credentials). Carry the document's `source_revs` / `gitea_head_sha` verbatim as `gate_stamp_source_revs` / `gate_stamp_gitea_head_sha` in the completion and heartbeat (`--gate-stamp-source-rev <package>=<srcmd5>` repeatable, or `--gate-stamp-gitea-head-sha <sha>`). Exit 3 (`{}` + `reason`) proves none: commit the tree so OBS holds it, rerun gate.sh, capture afresh — never carry an earlier identity across a rerun or `.changes`-only edit, never substitute the freeze capture. No identity for this tree is unknown provenance: escalate.
   - Capture the checked identity into the filing at the freeze (the tree key drops `_link`/`_service:*`, so only the pin sees a link retarget, service rerun, or fork move). Run the same leaf again at the freeze (`freshcrab gate-stamp-identity --project <branch project> --package <branch package> --tree <tree>` on the OBS arms; `freshcrab gate-stamp-identity --gitea-owner <fork owner> --gitea-repo <repo> --gitea-branch <fix branch>` on `maintenance-gitea`, with the same `--instance` the stamp capture used) and carry `source_revs` as `pending_filing.source_revs` or `gitea_head_sha` as `pending_filing.gitea_head_sha`, verbatim. Exit 3 carries no pin: escalate with the reason, do not retry. Before writing the completion, compare against the stamp identity: OBS pin = `gate_stamp_source_revs`, Gitea head = `gate_stamp_gitea_head_sha` (case-insensitive); disagreement, or a missing/malformed stamp identity, escalates — never substitute the freeze capture, since a stamp-to-freeze retarget is exactly what the stamp identity catches. The daemon recaptures at collect and escalates unless stamp identity, freeze pin, and its capture all agree: a moved source is re-checked, never filed on the pin.
   - Write the completion file (see "Completion file") in the per-run workdir — the directory holding this brief — and report `--step file --pending-filing` through the heartbeat CLI. The filing is pending with the submitter run once both are done.
   - Never file in this run, by any path: no `geectl request file`, no `geectl request refile`, no SR creation of any kind. The SR carries exactly one new `.changes` entry — the submitter run enforces that, not you.
   - Never write `verdict.json`: the review agent grades the final diff and writes the verdict sidecar. Your completion file carries `verdict: null`.

### Completion file (External)

Write `completion.json` in the per-run workdir — the directory holding this brief. The daemon collects it when the run ends; anything missing or contradictory fails the collection fail-closed, and the filing never happens. Every field is required unless marked optional. Write JSON exactly in this shape — the field names are the contract; the daemon validates them, it does not guess:

- `run_id` — the run id from the context file (the same id as this brief).
- `package` — the package name.
- `steps` — the six steps you attest you ran, one boolean each: `branch`, `bump`, `spec_cleaner`, `obs_build`, `rpmcrab`, `adversarial_audit`. Attest only what you ran: a step you did not run stays `false` and collection refuses the incomplete claim; the daemon recomputes its gate legs from the exact tree regardless of the claim; no attested step proves a leg.
- `gate_stamp_tree` — the tree key from step 7 (gate.sh `key()`).
- `gate_stamp_source_revs` — the gate stamp identity from step 7 (`{<source package>: <expanded srcmd5>}` on the OBS arms; `{}` on `maintenance-gitea`).
- `gate_stamp_gitea_head_sha` — the gate stamp identity from step 7 (the fork head commit on `maintenance-gitea`; `null` on the OBS arms). A completion without its stamp identity escalates at collect: the checked expansion is unknown provenance.
- `branch_project` — the branch project the package lives in.
- `pending_filing` — the filing for the submitter agent run, as in the container brief; or `null` when no filing is pending (the run escalated before step 7).
- `verdict` — always `null`. Never write a verdict: the review agent grades the final diff and writes the verdict sidecar (`verdict.json`). A completion carrying a verdict is contradictory and fails the collection fail-closed.
- `tokens_input`, `tokens_cache_read`, `tokens_cache_write`, `tokens_out` — your metered token counts for this run, or `null` when your backend does not report them. Uncached means NOT including cached tokens: providers disagree on whether input includes cached tokens, so the uncached meaning is pinned here — never fold cache reads or writes into this number. Never invent numbers: report what your backend metered, nothing else.
- `started_at`, `finished_at` — when this run started and finished, as epoch seconds, for duration accounting.
- `model` — your own model (the agent model, not the grading model), or `null` when your backend does not report one.
- `rpmcrab_metrics`/`rpmcrab_tool` — the validate run's `summary.metrics` (all nine counters, verbatim) and `rpmcrab <version>` from its `program`/`version`; `null` when unreported, never invented (metrics only).
- `log_tail` — the last 100 lines of your log, as an array of strings.
