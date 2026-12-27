# Leap and CVE validation

freshcrab validates CVEs and submits updates to Leap beside
Factory. The Leap watcher produces security entries for the
configured `leap_cves` on a maintained Leap release, in testing
mode; the CVE data-source integration (fetching the CVE list
from the SUSE CVE database) is the remaining producer work.
Leap maintenance filing is implemented in the worker
(see "Worker brief changes for Leap" below): the forge routes by
release (`Target::maintenance_route`, one helper shared by the
filing and the executor's branch step) — an OBS incident for a
release with a known update project (15.6), a Gitea pull request
for git-maintained 16.x (16.0/16.1), and NotMaintained for anything
else (15.5/15.4 are end-of-life; an unknown version has no
maintenance to file to), refused before any listing lookup —
through geectl's unified maintenance submission. The watcher
reads the Leap spec and changelog from the Leap project and
queues a security entry when a newer upstream release exists
and a listed CVE is absent from the changelog. The pieces are:
`src/target.rs` (distribution targets + the per-target update
policy), `src/cve.rs` (the CVE validation rule), the target/kind
on queue entries with security-first ordering, and the config
`targets:` / `leap_cves:` lists with Leap gated to testing mode.

## Security first

Keeping stuff secure is of central importance, because automated
agents get exploited:

- **(a) Security fixes are the highest-priority work the system
  does.** The queue ranks CVE-driven (security) updates above routine
  version bumps, and the dispatcher drains security entries first.
  When a security fix and a routine bump are both pending, the
  security fix goes first — always. The happy-path rollover of all
  packages stays behind every security fix.
- **(b) CVE validation is the verification that a security fix
  actually landed.** A version number going up proves nothing — on Leap
  it usually stays put. The changelog check (below) is the verification:
  the package's own record says the CVE is fixed in this version, or the
  changelog names no CVE.
- **(c) The system itself must stay secure.** Credentials live outside
  the repo, the image, and the fixtures — OBS and GitHub credentials come
  only via environment variables / mounted secrets. The CVE
  sources are public reads and add no new credential surface. Every
  submit request still goes through the review gate (branch
  protection, required review, green CI), and the agent keeps the dedup
  and review checks in the path — CVE validation is an *additional*
  check on top of them.
  A compromised or tricked agent that can file submit requests to
  the distro is a supply-chain risk, so the checks stay in the path
  for every submission, security or not.

## Goal

Extend freshcrab to validate CVEs and submit updates to Leap (in
addition to Factory). Concretely, for a given Leap release and a
given package:

- know which CVEs affect that package on that Leap release,
- determine whether each CVE is already fixed in the Leap package,
- and where it is not, produce an update (a backported patch) and
  submit it through the Leap maintenance process.

## Why Leap is different: backports, not version bumps

Factory is rolling: when upstream releases 2.0, Factory moves to
2.0, and "is this fixed?" is answered by comparing versions. Leap
is stable: its packages stay on the version they shipped with, and
security fixes arrive as **backported patches** — the fix is applied
to the old version, the version number does not rise (only the
release number does), and the fix is recorded in the changelog.

So for Leap the version comparison is the wrong test. A CVE is
"fixed" when the backported patch is present, not when the version
number rises. The watcher/queue must therefore distinguish two
kinds of work:

- **Factory: "version bump available"** — upstream is newer than
  Factory (plain RPM version comparison).
- **Leap: "CVE fixed by backport"** — the CVE is fixed when the
  Leap package's changelog names it (below), regardless of the
  version number.

## CVE validation: the changelog carries the CVE

The validation rule is:

> **Every security-fix changelog (`.changes`) entry must carry the
> CVE reference it fixes.**

CVE validation works by comparing the package's changelog entries
against the CVE list:

- If the changelog for a given version names the CVE, the CVE is
  fixed in that version.
- Otherwise, the CVE is unfixed in that version.

The changelog is the package's own record of what it contains, so
it is the ground truth for "does this build contain the fix" —
stronger than the version number, which a backport leaves alone.
The check itself is implemented in `src/cve.rs` as
`changelog_names_cve` (case-insensitive on the CVE id, and a match
must not be a prefix of a longer number, so `CVE-2026-123`
skips a changelog naming `CVE-2026-1234`).

This also gives the worker a checkable rule: **a Leap backport
submission's `.changes` entry must name the CVE.** A submission
whose changelog names no CVE it claims to fix is rejected by the
validator — the fix is unverifiable, so it stays out.

## %check CVE regression tests: the proof, not just the claim

The changelog entry is the tracking layer (the CVE is *claimed*
fixed). The `%check` regression test is the correctness layer (the
CVE is *actually* fixed). The rule is:

> **For a Leap backport — and any CVE fix — the worker must add a
> `%check` regression test that exercises the CVE behaviour, where
> feasible. The test must FAIL on the unpatched code and PASS with
> the backport applied.**

Why it exists: a green build proves the code compiles, not that the
hole is closed. A regression test that fails
without the patch and passes with it is the proof the fix works.
It also guards against regressions: if the patch is later dropped,
or the code drifts so the fix stops applying, the test goes red
in `%check` instead of the vulnerability coming back unnoticed.

The test lives in the package (in `%check`, or in the package's
test suite run from `%check`), and it travels with the backport —
it is part of the submission, not an afterthought. Checking its
presence is part of the Leap validation work; there is no
validator trait seam in the code (the stub seam was removed —
the real checks are the worker's `changelog_names_cve` rule and
geectl's expected-refs changelog validation in the gates).
A submission is complete only when
both halves hold: the changelog names the CVE **and** a regression test
is present (or a documented reason why none is feasible — below).

**Feasibility caveat ("where feasible").** Some CVEs have no
practical reproducer — timing and race conditions, ones needing a
specific environment or hardware, or ones whose trigger cannot be
constructed in a test. In those cases the worker **documents why
no test was added** (in the submission: the SR text and the
`.changes` entry note it). "No test" without a stated reason is a gap,
not a judgment call — the reviewer must be able to see that the
question was asked and answered.

## CVE sources (what to consult)

CVE validation needs two inputs per (Leap release, package):

- **The CVE list: which CVEs affect this package on this release.**
  The operator lists them in the config `leap_cves:` entries
  (`package:CVE-YYYY-NNNN`). The data-source integration reads
  the **SUSE CVE database**
  (`suse.com/security/cve/CVE-YYYY-NNNN`): each CVE page carries the
  "Status of this issue by product and package" table (e.g. Already
  fixed / Released / Not affected), the SUSE Bugzilla entries, and
  the SUSE Security Advisories (`SUSE-SU-...`) that delivered the
  fix. That table is the per-product, per-package answer to "does
  this CVE affect us, and is it fixed". The exact machine-readable
  access to it (API vs the per-CVE pages) is still open — verify an
  endpoint before assuming it; until it lands, the operator list
  is the CVE input and no endpoint is assumed.
- **The package changelog: what the Leap package actually
  contains.** The `.changes` file from OBS for the package on the
  Leap project (authenticated read — same as the Factory
  spec reads). This is the text `changelog_names_cve` runs
  over.
- **OBS maintenance data (corroboration).** Leap 15.x updates are
  delivered through maintenance incidents (`openSUSE:Maintenance`):
  an incident references the CVEs it fixes, and the fixed packages
  land in the release's update project (e.g.
  `openSUSE:Leap:15.6:Update`, verified to exist). An open incident
  for a CVE is corroboration that a fix is in flight; the changelog
  check remains the deciding test.

One caveat: `openSUSE:Leap:16.0:Update` is absent (404) — Leap 16.0's
update delivery takes a different shape from 15.6's `:Update` project.
The Leap SR target per release is routed by the worker: a maintenance
incident for 15.6, a Gitea pull request for git-maintained 16.x (see
"Different SR target" below).

## Components

### Per-distribution target model

`src/target.rs`: a `Target` is `Factory` or `Leap { version }`
(`"factory"`, `"leap-16.0"`, `"leap-15.6"`), with `obs_project()`
(`openSUSE:Factory`, `openSUSE:Leap:16.0`) and `is_implemented()`
(Factory, and a Leap release with a maintenance route). Config
carries a `targets:` list (default `[factory]`). Exactly one
target runs: queue entries are keyed by package, so a Factory
and a Leap entry for one package would collide on one entry —
the startup gate refuses more than one target, a Leap target
outside testing mode, and a Leap target without listed CVEs
and an explicit package list. A discovery entry whose package
is already queued live for another target is skipped with a
warning, never refreshed into the other target's work; a
terminal (done/cancelled) entry is finished work and refreshes
in place into the new target's entry, with testing graduation
reset — proof earned filing one target never releases the
other target's testing hold. A Leap entry holds for testing
review whatever run files it, so one left in the queue across
a restart onto Factory cannot file live.

### CVE validation step in the pipeline

Where it sits: the watcher, per target.

```
watcher (one target)
  Factory: collectors -> confirm -> version compare -> queue entry
  Leap:    listed CVEs -> Leap spec + changelog -> collectors ->
           confirm -> backport-aware policy -> security entry
queue (Factory dedup: devel already fixed? open SR? in flight?)
dispatcher (security first, then routine; SR cap consumed security-first)
worker (backport patch + .changes naming the CVE, or version bump)
```

For Factory, the version comparison alone decides. For Leap, the
backport-aware policy decides: a newer upstream release queues
only while a listed CVE is absent from the Leap changelog; a
changelog naming every listed CVE is the backport already
landed and queues nothing, however new upstream is. The entry
carries the unfixed CVEs. A package with no listed CVE is not
Leap work and is not probed; an unread changelog fails the
check closed. The rule is `changelog_names_cve` /
`unfixed_cves` in `src/cve.rs`. Leap entries skip the Factory
devel/open-SR dedup: their dedup is the changelog policy plus
geectl's open-incident check at filing time. The
data-source-backed CVE list is the remaining producer work and
builds on the same rule.

### Queue ordering: security first

Queue entries carry a kind — `Routine` (version bump) or `Security`
(CVE-driven). `Queue::pending()` returns security entries before
routine ones, keeping insertion order within a kind. The dispatcher
drains security entries first, and the daily SR cap is
consumed by security entries first. The Factory path is routine-only;
the ordering rule is in place, so CVE-driven
entries slot in above routine ones.

### Worker brief changes for Leap

The Leap worker differs from the Factory worker in the *kind* of
change, not in the gates:

- **Backport patch, not version bump.** The worker applies the
  upstream fix as a patch to the Leap version (or takes the patch
  from the upstream fix commit), bumps only the release number,
  and adds exactly one `.changes` entry **naming the CVE**.
- **Different SR target.** The update goes to the Leap maintenance
  process, not to the devel project — implemented in the worker
  (`Worker::run_maintenance`), routed by release through geectl's
  one maintenance operation. For 15.6 it files a maintenance
  incident: the maintained instances are listed and the instance
  whose source project is the target's update project is selected
  (the listing's source project is the update project, e.g.
  `openSUSE:Leap:15.6:Update` — maintenance happens there, the
  release project is frozen), the incident files from the branch
  project the listing names (source package is the branch package
  name, e.g. `foo.openSUSE_Leap_15.6_Update`), the target is
  `openSUSE:Maintenance`, and the release project is the target's
  update project when known (`15.6` → `openSUSE:Leap:15.6:Update`)
  and otherwise omitted (geectl documents the server stores a
  filing-time-resolved value when none is filed; what it resolves
  from is unverified). Cleanup is opted in explicitly at every
  payload builder: OBS deletes the branch package (and its project
  when it was the last package) when the request is accepted;
  cleanup applies to home branch sources only, so a filing naming
  a devel or shared source refuses, and a direct submit filing
  naming another user's home branch refuses as a wrong source
  (its source is the per-submission branch under the acting home
  project; the maintenance branch is the server-derived instance
  target and may be another maintainer's home branch). The
  maintenance release project derives from the entry target's
  route only: a filing naming a different release project, or a
  kind that does not match the entry route, escalates instead of
  judging against the named baseline. For
  a git-maintained release (16.0/16.1, no `:Update` project) it
  files a Gitea pull request instead: the pool repo
  (`pool/<package>`) and codestream branch (e.g. `slfo-1.2` for
  leap-16.0) come from the gateway's pool resolution, the fork owner
  from the Gitea login, and the fix branch is `{package}-leap-{version}`
  in the token owner's fork (created by the live executor's apply
  step before filing). The caller names the forge explicitly in the
  maintenance target; there is no silent fallback. The
  open-incident dedup is geectl's filing-time check; a duplicate
  found there escalates with the blocking id for human triage (the
  dedup identity carries no fix/CVE identity, so the open incident
  may be another maintainer's or for a different CVE), and there is
  no worker-side open-incident check.
  - **SLE/SLFO routing.** Before either maintenance arm (and
  again in the submitter before any direct filing, submit or
  maintenance), the package's SLE/SLFO membership in the entry
  target is read through geectl's `sle_membership` leaf (the
  target's `OSRT:Config` routing, mirroring check_source's
  decline; live verdicts: Leap 15.6 `bash` is SLE-base in
  `SUSE:SLE-15-SP6:GA`, Leap 16.0 `bash` is SLFO, Factory
  `bash` is not SLE). Only a not-SLE verdict takes the
  community route. An SLFO package refuses naming the Leap
  feature-request route
  (https://code.opensuse.org/leap/features/issues) with its
  packagelist coordinates. A membership read that fails
  escalates/defers fail-closed — unjudgeable is never not-SLE
  and never defaults to Factory or community Leap filing.
  The forward hop to Factory carries geectl's own live
  SLE/SLFO filing refusal.
  - **SLE incident arm.** An SLE-base package on the OBS arm
  (Leap 15.6) routes to the SLE maintenance incident instead
  of refusing outright, gated fail-closed on discovery: the
  maintained-instances listing must prove an instance whose
  source project is the SLE update project derived from the
  membership verdict (`SUSE:SLE-15-SP6:GA` ->
  `SUSE:SLE-15-SP6:Update`; an SLE project shape with no
  proven update sibling names no project and refuses). The
  incident targets `openSUSE:Maintenance` — verified live as
  the one maintenance-kind project; `SUSE:Maintenance` does
  not exist — with the instance's source project as the
  release project (`SUSE:SLE-15-SP6:Update` verified live as
  kind `maintenance_release`, the kind the payload requires).
  The submitter re-proves membership and discovery at filing
  time before any POST. Live discovery today returns no
  instance for real SLE-base packages (see the caveat below),
  so the arm currently refuses naming that exact blocker —
  no guessed update project, no community-filing fallback —
  and files only once discovery proves the instance. Leap
  stays in testing mode, so a proven incident still holds
  for human approval before any live filing.
  - **Live verification caveat (2026-11-21).** The path is
  implemented against geectl's API contract and tested against
  it, but it is not verified end to end against
  api.opensuse.org: the maintained-instances listing returns no
  instances for real Leap packages there (verified live for
  `vim`, `curl`, `bash`, `nfs-utils`, `python3`, `openssl`,
  `git` — all 404 "no packages found by search criteria", and
  `osc maintained nfs-utils` fails the same way). The cause is
  verified by reading the projects' attributes directly:
  `openSUSE:Leap:15.6:Update`, `SUSE:SLE-15-SP6:Update` and
  `openSUSE:Backports:SLE-15-SP6:Update` carry no `OBS:Maintained`
  attribute. Only
  15.6 has a known update project; 16.0 and 16.1 have no `:Update`
  project at all (verified live), and Leap 16.x is Git-tracked
  (`scmsync`), so the OBS incident model here covers the 15.x
  line. The Git-based maintenance flow is implemented on the filing
  side (the Gitea arm above); what stays open is discovery for the
  OBS arm (listing vs explicit `:Update` branch) and live
  verification of both arms end to end.
- **Same gates.** spec-cleaner full mode, rpmcrab 0E/0W,
  pre-filing adversarial audit evaluated for every product the spec
  builds for, one `.changes` entry per SR, and the CVE changelog
  rule as an additional check: the entry must name the CVE, or the
  submission stays out.
- **Escalation.** A CVE with no clean backport, a patch that does
  not apply, or a fix that changes behaviour escalates to a human
  — same as any other judgment call.

## Extension points in the code

- `src/target.rs` — `Target` (Factory / Leap), `obs_project()`,
  the `is_implemented()` gate, and the `UpdatePolicy` trait with
  `FactoryPolicy` (plain version comparison) and `LeapPolicy`
  (backport-aware: newer upstream plus an unfixed listed CVE).
- `src/cve.rs` — `CveId` (re-exported from geectl), the
  `changelog_names_cve` check, and `unfixed_cves`. No validator
  trait seam: the Leap integration builds on the rule directly.
- `src/watcher.rs` — the watcher carries its `target`, the
  listed `leap_cves`, and a replaceable `policy` (`with_policy`,
  tests). An unmaintained Leap release fails loudly before any
  network I/O.
- `src/factory.rs` — the project-parameterized OBS reads
  (`get_spec_from`, `get_changes_from`, `get_service_from`,
  `list_packages_from`) the Leap watcher reads the Leap project
  through; the Factory forms wrap them.
- `src/queue.rs` — entries carry `target`, `kind`
  (`UpdateKind::Routine` / `UpdateKind::Security`), and `cves`;
  `pending()` orders security first. A same-version security
  re-check whose CVE set moved refreshes the queued entry's
  set in place (grow or shrink), preserving queue position,
  status, attempts, lock, and pending filing; an unchanged
  set is the ordinary in-flight skip. Queue files without
  target/kind fields load with Factory/Routine defaults.
- `src/config.rs` / `config.yaml` — the `targets:` list (default
  `[factory]`) and `leap_cves:`; `Config::validate_targets` is
  the startup gate, and a config reload cannot switch targets
  or change the Leap scope (the mode boundary holds the startup
  target list, the listed CVEs, and — for a Leap target — the
  explicit package list, and refuses an exclusion naming a
  listed Leap package; changing them takes a restart).

## Remaining work

- The CVE data-source integration (fetching the CVE list from
  the SUSE CVE database; the changelog read and the rule are in
  place), including a CVE fixed only in an unreleased commit or
  a same-version patch, which the newer-upstream policy does
  not produce.
- Live verification of the maintenance path end to end, and the
  maintenance-discovery question above (listing vs explicit
  `:Update` branch). Leap runs in testing mode until it lands:
  filings hold for human approval.
- More than one target at once (Factory beside Leap, or two
  Leap releases): the queue entry identity must carry the
  target first.
- A maintained-only Leap scope: the explicit `packages:` list
  is the Leap sweep scope.
