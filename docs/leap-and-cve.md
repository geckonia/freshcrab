# Leap and CVE validation

freshcrab validates CVEs and submits updates to Leap beside
Factory. Several targets run together (Factory beside a Leap
release, or two Leap releases): queue entries are keyed by
(target, package, instance), so a Factory routine entry and a
Leap security entry for one package coexist, and the
dispatcher drains security entries first across targets. The
Leap watcher produces security entries for the configured
`leap_cves` on a maintained Leap release, in testing mode.
Each listed public CVE the changelog does not name is
corroborated per-CVE against the SUSE CSAF/VEX tree (exact
Leap 15.6/16.0/16.1 product/package, fail-closed, evidence only:
the operator listing and the changelog decide queueing).
Discovery also runs from the CSAF tree's `changes.csv`
index under a persisted watermark/cache with a per-sweep
budget (below): an exact Leap 16.0/16.1 `known_affected`
hit for a maintained package joins the operator list for
that target, and the changelog still decides queueing.
The maintained package set of a git-maintained release
(16.0/16.1) is read through geectl's
`maintained_packages` leaf — the composition the Leap
project's meta records, component by component — and
scopes discovery admission on every bound. The explicit
`packages:` list is a narrowing override: configured, it
bounds every target's sweep and must name the listed
packages; empty, the maintained set bounds the Leap
sweep instead (listed and discovered packages inside it
are checked even when the resolved Factory scope does
not name them, listed public packages outside it are
not checked, and an unread set skips public Leap work
fail-closed — the public part of a package carrying an
embargoed listing beside it included; only the embargoed
hold still lands, unless a noted auth rejection during
the maintained read breaks the sweep first, in which case
the hold lands on the next clean cycle). A
release with no proven maintained set (15.6) still needs
the explicit list. A non-empty operator `leap_cves:`
list stays required: discovery covers changes since its
bootstrap window, not history.
Leap has its own CVEs: a listed public CVE absent from the
Leap changelog queues a Leap security entry even when no newer
upstream release exists and Factory has no entry for it (a
Leap-only CVE, fixed by backport at the shipped version; SLE
and Leap can carry fixes Factory does not know yet). A listed
embargoed CVE (`package:CVE-YYYY-NNNN:embargoed` in
`leap_cves:`) absent from the changelog queues a held entry
instead and files nothing: every filing surface (OBS
incident, Gitea pull request, a `.changes` entry naming the
CVE) is public and no private surface is proven, so embargoed
work waits for disclosure. The held entry carries no CVE id,
never dispatches, creates no Factory entry, and holds any
sibling entry for the package (a Factory bump could carry
the embargoed fix public), including another Factory alias
of the same devel package, whose bump or forward carries
the same source tree under the devel name; removing the
marking after disclosure (a restart — the reload boundary
holds `leap_cves`) lets the public path queue and file it.
An operator `package_overrides` `skip` on such a package
suppresses its public part the same way the maintained
bound does: only the embargoed hold lands, and when the
embargoed CVE is already named in the changelog the public
listing beside it queues nothing, fetches no CSAF
corroboration document for it, and probes no collector —
the skip note rides the coverage and the dry-run line
stays redacted. (The pre-sweep CSAF discovery scan still
reads public CSAF documents in testing mode; admission
excludes embargoed packages, their hits counted redacted
and never named.)
Leap maintenance filing is implemented in the worker
(see "Worker brief changes for Leap" below): the forge routes by
release (`Target::maintenance_route`, one helper shared by the
filing and the executor's branch step) — an OBS incident for a
release with a known update project (15.6), a Gitea pull request
for git-maintained 16.x (16.0/16.1), and NotMaintained for anything
else (15.5/15.4 are end-of-life; an unknown version has no
maintenance to file to), refused before any listing lookup —
through geectl's unified maintenance submission. The watcher
reads the Leap spec and changelog from the component
project the maintained set records the package in (the
Leap project itself, its Backports and SLFO components —
most maintained packages exist only in a component, not
in the Leap project; a package recorded in several
components is judged against every one of them, and
components shipping different versions refuse the check
fail-closed) and queues a security entry when a listed
public CVE is absent from any component changelog — at the newer upstream
version when one is confirmed, at the shipped version when none is. An
embargoed CVE absent from the changelog queues held before
any collector probes a public source, and holds the package's
public CVEs with it. The pieces are:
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
  only via environment variables / mounted secrets. Public CVE
  sources are public reads and add no new credential surface;
  an embargoed CVE is operator input only, is never looked up
  in a public source, and its id is carried on no queue, log,
  notification, changelog, or filing surface. Every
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
validator — the fix is unverifiable, so it stays out. The rule
is for public CVEs: an embargoed CVE must not be named in a
`.changes` entry, SR/PR text, comment, log, or notification
before disclosure, so embargoed work is held, never filed
with the name redacted.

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
  (`package:CVE-YYYY-NNNN`, or
  `package:CVE-YYYY-NNNN:embargoed` for an undisclosed CVE).
  The operator list needs no Factory presence and no public
  disclosure: Leap-only and embargoed CVEs enter here, and an
  embargoed entry is never checked against a public source.
  The same CVE listed with both markings, or with an unknown
  suffix, refuses config load — an unread embargo state never
  defaults to public, and the error names neither package nor
  CVE. The data-source integration reads
  the **SUSE CVE database**
  (`suse.com/security/cve/CVE-YYYY-NNNN`): each CVE page carries the
  "Status of this issue by product and package" table (e.g. Already
  fixed / Released / Not affected), the SUSE Bugzilla entries, and
  the SUSE Security Advisories (`SUSE-SU-...`) that delivered the
  fix. That table is the per-product, per-package answer to "does
  this CVE affect us, and is it fixed". SUSE publishes CSAF/VEX
  documents (one JSON document per CVE under
  `ftp.suse.com/pub/projects/security/csaf-vex/<year>/`), and
  the tree names openSUSE Leap 16.0 and 16.1 products: a
  probed document (`cve-2026-151076.json`) places the exact
  `openSUSE Leap 16.0:<package>` and
  `openSUSE Leap 16.1:<package>` ids in `known_affected`,
  with the package related as a component of each Leap
  product. Leap 15.6 is named the same way in
  `known_affected` / `known_not_affected` (bare
  `openSUSE Leap 15.6:<package>` ids, package related as a
  component of the Leap 15.6 product); a fixed package on
  any of these releases rides `recommended` under a NEVRA
  id (`openSUSE Leap <version>:<package>-<version>-<release>`),
  which judges nothing for the bare package — no name is
  stripped out of a NEVRA to claim a fix.
  The tree is keyed by CVE id with no proven package index, so
  discovery reads the tree's root `changes.csv` index
  (82,021 documents, most-recent-first, roughly a thousand
  changed documents per day, bulk-regeneration days far
  more) from a persisted watermark instead of scanning the
  whole tree. The cost bound is measured: the 200 most
  recently changed documents total 120 MB and took 89 s
  sequential, so one sweep fetches at most 64 documents and
  16 MiB of document bytes (cache hits and compacted
  segments are already-judged progress and charge neither
  budget, so a judged backlog larger than either bound
  still catches up; a 32 MiB index byte cap bounds the
  prefix walk, covering the whole live index with
  headroom), and judges the rest from the persisted cache
  on later sweeps (state beside the queue file, in the
  store namespace; a dry-run sweep advances only the
  shadow watermark). A backlog larger than the
  16,384-entry judged-document cache — a paused daemon or
  a bulk-regeneration burst — compacts each contiguous
  judged segment into a persisted timestamp interval and
  evicts its cache entries, so catch-up progresses in-band
  sweep by sweep without manual state deletion; a fetch
  failure or a deferred entry is a gap no interval claims,
  including when the gap shares the timestamp of the
  judged entries below it (compaction claims only below
  the gap timestamp and same-timestamp judged entries
  stay cached), a scan stopped on an unjudgeable index
  line, out-of-order entry, or index read error does not
  compact at scan end over the entry it stopped at, and
  hits are reported in the sweep that judges them. Only
  a segment the interval cannot claim — more entries at
  one timestamp than the cache holds, an index prefix
  past the walk cap, or a backlog fragmented by gaps
  into more than 1,024 disjoint compacted intervals —
  fails loud incomplete with the watermark kept. An entry
  appearing backdated inside an already-compacted
  interval is the same index trust the watermark makes.
  Sweep cadence against daily churn is not proven here: a busy day needs many sweeps at the
  fetch budget, and the lag reports incomplete on the
  coverage rather than silently skipping. The watermark
  advances only past judged entries: a budget-exhausted,
  unread-index, truncated-index (ending before any entry
  older than the watermark), or fetch-failed scan reports
  incomplete on the coverage and keeps its cache progress,
  and a corrupt state file fails closed rather than
  resetting and silently skipping history; saving refuses
  a state the loader would reject, for shape or size.
  Bootstrap (no watermark) judges the newest window
  within budget and claims coverage only for that window
  (the advance is refused while the oldest judged entry
  is above a compacted interval's start, where it would
  persist a loader-rejected shape; progress is kept in
  the cache and intervals); older history stays the
  operator list's. Only an exact Leap 16.0/16.1 `known_affected` product/package
  hit (product-tree relationship required, no conflicting
  or unknown status) is discovered, and the watcher admits
  it only for a package in the maintained set of a swept
  Leap release, inside the scope bound (the explicit
  narrowing list when configured, the maintained set
  minus exclusions when not): it joins the operator list
  for that target and the changelog rule queues or not,
  exactly as a listed CVE. A hit outside the maintained
  set or the bound admits nothing and widens nothing, and
  an unread maintained set admits nothing for its
  release; a hit for an embargoed
  package is counted redacted and admits nothing, and a
  document naming an embargoed CVE is never fetched,
  cached, or named. Leap 15.6 discovery does not run (no
  proven maintained set to scope admission; its CSAF
  product mapping is proven and corroboration below uses
  it). A `recommended` NEVRA candidate in a discovery
  document is judged no-hit, like `fixed`, so it cannot
  make the document unjudgeable and lose the
  `known_affected` hits beside it; conflicting
  `known_affected` + `recommended` on one exact id stays
  unjudgeable. A document with no vulnerability entries
  at all — the shape for a public CVE with no SUSE
  product status yet, carrying no product tree either —
  judges clean with no hits only when its tracking id
  names the path CVE and the product tree carries no
  Leap discovery candidate the absent entry leaves
  unjudged; a missing or mismatched tracking id, or a
  Leap candidate beside no vulnerability entry, stays
  unjudgeable, so the unjudgeable count keeps
  meaning a shape break. Beside discovery, the
  integrated shape is per-listed-CVE corroboration
  (`src/collectors/suse_cve.rs`): for each operator-listed
  public CVE the Leap changelog does not name, the watcher
  fetches that CVE's document and judges the exact Leap
  15.6/16.x product/package status, fail-closed — an unread or
  malformed document, a different CVE, a missing product
  relationship, an absent product/package, or a conflicting
  or unknown status is uncorroborated, never fixed or
  not-affected. The verdict rides the sweep coverage as
  evidence for the testing-mode operator; it never queues
  or suppresses work, because the operator listing and the
  changelog rule decide. An embargoed CVE is never fetched:
  the package holds before any public probe, and discovery
  skips its document the same way.
- **The package changelog: what the Leap package actually
  contains.** The `.changes` file from OBS for the package in
  the component project the maintained set records it in
  (authenticated read — same as the Factory spec reads;
  an OBS-incident release and an unjudgeable maintained
  set read the Leap project itself). A package in several
  components is fixed only when every component changelog
  names the CVE. This is the text `changelog_names_cve`
  runs over.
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
carries a `targets:` list (default `[factory]`). Several
targets run together: queue entries are keyed by (target,
package, instance), and identity, dedup, refresh, locks, SR
reservations, and queue-file compaction all carry the target.
The startup gate refuses a duplicated target, any Leap target
outside testing mode, a Leap target without listed CVEs, an
explicit package list that does not name a listed package,
and a Leap target with no proven maintained set (15.6)
without an explicit package list; `leap_cves` without a Leap
target is refused. A discovery entry queues beside a live or
terminal entry for another target, never refreshing into the
other target's work; testing graduation is per entry, so proof
earned filing one target never releases another target's
testing hold. A Leap entry holds for testing review whatever
run files it, so one left in the queue across a restart onto
Factory cannot file live. A package-only operator lookup
(claim, heartbeat, event, decision) that matches several
targets acts on none of them, unless a decision fingerprint
answers exactly one entry.

### CVE validation step in the pipeline

Where it sits: the watcher, per target.

```
watcher (testing mode, Leap target: the maintained set is
  read per release; one bounded CSAF discovery scan admits
  known_affected hits inside the maintained set and the
  scope bound as discovered listings for that target)
watcher (each configured target, per package)
  Factory: collectors -> confirm -> version compare -> queue entry
  Leap:    listed + discovered CVEs -> Leap spec + changelog ->
           embargoed unfixed -> held entry (no collector probe)
           public unfixed -> CSAF corroboration (evidence) ->
           collectors -> confirm -> candidate entry, or
           Leap-only entry at the shipped version when no
           candidate queues
queue (Factory dedup: devel already fixed? open SR? in flight?)
dispatcher (security first, then routine; SR cap consumed security-first)
worker (backport patch + .changes naming the CVE, or version bump)
```

For Factory, the version comparison alone decides. For Leap, the
backport-aware policy decides: a listed public CVE absent from
the Leap changelog queues — at a confirmed newer upstream
version when one exists, otherwise at the shipped version as
Leap-only work, whatever the collectors, registry, date, or
pin verdicts on a candidate say (those verdicts judge the
candidate, not the listed CVE). A changelog naming every
listed public CVE is the backport already landed and queues
nothing, however new upstream is. The entry carries the
unfixed public CVEs. A listed embargoed CVE absent from the
changelog queues a held entry carrying no CVE id and holds
the package's public CVEs with it; a changelog naming the
embargoed CVE is disclosure in the package record and does
not hold. A package with no listed CVE is not Leap work and
is not probed; an unread changelog fails the check closed. The rule is `changelog_names_cve` /
`unfixed_cves` in `src/cve.rs`. Leap entries skip the Factory
devel/open-SR dedup: their dedup is the changelog policy plus
geectl's open-incident check at filing time. CSAF discovery
builds on the same rule (above); the CSAF corroboration is
evidence beside it, not the discovery input. Discovery is
sweep-only: a single-package check spends no scan and
judges the operator list alone.

### Queue ordering: security first

Queue entries carry a kind — `Routine` (version bump) or `Security`
(CVE-driven). `Queue::pending()` returns security entries before
routine ones across every target, keeping insertion order within
a kind. The dispatcher drains security entries first, and the
daily SR cap is one global cap consumed by security entries
first; a reservation belongs to its (target, package, instance),
so releasing one target's slot never frees another's.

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
  - **Embargoed entries never reach the worker.** Dispatch
  excludes them, the worker and submitter refuse them with a
  redacted hold reason, and a package with an embargoed entry
  never forwards to Factory. Marking a queued public entry
  embargoed pulls it back (CVE set cleared, pending filing
  dropped, an in-progress run escalated held); removing the
  marking after disclosure refreshes it public. An embargoed
  SLE-base update therefore holds like any embargoed Leap
  update: it is not filed to the community route, and the SLE
  incident itself stays unproven and unfiled (#1168).
  - **SLE/SLFO routing.** Before either maintenance arm (and
  again in the submitter before any direct filing, submit or
  maintenance), the package's SLE/SLFO membership in the entry
  target is read through geectl's `sle_membership` leaf (the
  target's `OSRT:Config` routing, mirroring check_source's
  decline; live verdicts: Leap 15.6 `bash` is SLE-base in
  `SUSE:SLE-15-SP6:GA`, Leap 16.0 `bash` is SLFO, Factory
  `bash` is not SLE). Only a not-SLE verdict takes the
  community route. An SLE-base package refuses naming the SLE
  workflow and its maintenance-incident update project
  (`SUSE:SLE-15-SP6:GA` -> `SUSE:SLE-15-SP6:Update`; an SLE
  project shape with no proven update sibling names the SLE
  project itself, never a guessed project); an SLFO package
  refuses naming the Leap feature-request route
  (https://code.opensuse.org/leap/features/issues) with its
  packagelist coordinates. A membership read that fails
  escalates/defers fail-closed — unjudgeable is never not-SLE
  and never defaults to Factory or community Leap filing.
  The refusal judges the SLE incident target by its live
  proof: geectl's `project_update_project` leaf reads the
  server-recorded `OBS:UpdateProject` of the SLE project,
  and only a recorded value exactly matching the derived
  sibling (`SUSE:SLE-15-SP6:GA` ->
  `SUSE:SLE-15-SP6:Update`) proves the target the refusal
  may name. A missing recorded value (the live SLE GA
  shape), a mismatch, or an unproven project shape refuses
  naming the SLE project and the failed proof, never the
  derived name as a target; a failed proof read
  escalates/defers fail-closed; Community and SLFO
  routings spend no proof read. A proven target alone
  still files nothing. Freshcrab does not file the SLE
  incident itself
  (tracked in https://github.com/geckonia/freshcrab/issues/1168): the
  existing payload targets `openSUSE:Maintenance` with the
  Leap release project derived from the entry target, and
  neither maintained-instance discovery for an SLE update
  project nor an SLE maintenance target is proven live (see
  the caveat below), so the refusal with the redirect named
  is the routing, not a claimed SLE filing, and a proven
  target files no incident until discovery and the incident
  shape are proven live. The forward hop
  to Factory carries geectl's own live SLE/SLFO filing
  refusal.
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
  (backport-aware: an unfixed listed public CVE set, plus the
  embargoed-unfixed verdict, which carries no CVE id).
- `src/cve.rs` — `CveId` (re-exported from geectl), the
  `changelog_names_cve` check, and `unfixed_cves`. No validator
  trait seam: the Leap integration builds on the rule directly.
- `src/watcher.rs` — the watcher carries its `targets` list,
  the listed `leap_cves`, the Leap scope bound
  (`LeapScopeBound`: sweep list, explicit narrowing list, or
  maintained), the Gitea client the maintained-set read
  needs, and a replaceable `policy` (`with_policy`, tests),
  and checks each package once per target. An unmaintained
  Leap release fails loudly before any network I/O. In
  testing mode (`with_testing_mode`), or on the maintained
  bound, each sweep first reads the maintained set per Leap
  target through geectl's `maintained_packages` leaf,
  reported on the coverage (`LeapMaintainedScope`) with
  embargoed packages counted, never named. The set scopes
  CSAF discovery admission on every bound and bounds the
  Leap sweep on the maintained bound (augmenting it with
  listed and discovered packages, Leap targets only); an
  unread or empty set, a missing Gitea client, and a
  release with no proven set (15.6) record the derivation
  unjudgeable — discovery admits nothing for the release,
  public Leap work skips fail-closed on the maintained
  bound, and the operator list stands on the explicit
  bound.
- `src/collectors/suse_cve.rs` — per-listed-public-CVE CSAF
  corroboration (exact Leap 15.6/16.0/16.1
  product/package, fail-closed, evidence on the
  coverage; no embargoed fetch) and bounded CSAF discovery
  (`changes.csv` watermark/cache/budget, exact
  `known_affected` hits admitted only inside the maintained
  set and the scope bound, incomplete scans reported on
  the coverage).
- `src/factory.rs` — the project-parameterized OBS reads
  (`get_spec_from`, `get_changes_from`, `get_service_from`,
  `list_packages_from`) the Leap watcher reads the Leap project
  through; the Factory forms wrap them.
- `src/queue.rs` — entries carry `target`, `kind`
  (`UpdateKind::Routine` / `UpdateKind::Security`), `cves`, and
  `embargoed` (held entries carry no CVE id and are excluded
  from `pending_prioritized`, the dispatch view),
  keyed by (target, package, instance); the `*_for_target`
  mutators name the target, and the package-only forms act
  only when the pair is unambiguous. `pending()` orders
  security first across targets. A same-version security
  re-check whose CVE set moved refreshes the queued entry's
  set in place (grow or shrink), preserving queue position,
  status, attempts, lock, and pending filing; an unchanged
  set is the ordinary in-flight skip. Queue files without
  target/kind fields load with Factory/Routine defaults.
- `src/config.rs` / `config.yaml` — the `targets:` list (default
  `[factory]`) and `leap_cves:`; `Config::validate_targets` is
  the startup gate, and a config reload cannot switch targets
  or change the Leap scope (the mode boundary holds the startup
  target list, the listed CVEs, and — when a Leap target runs
  — the package list, explicit or empty for the maintained
  bound, and refuses an exclusion naming a listed Leap
  package; changing them takes a restart).

## Remaining work

- CVE discovery history and Leap 15.6 discovery: CSAF
  discovery covers changes since its bootstrap window for
  Leap 16.0/16.1 inside the maintained set and the scope
  bound (see "CVE sources"); a CVE changed before the
  window, a Leap 15.6 CVE (maintained set unproven, so
  discovery admission does not run for it; corroboration
  of a listed 15.6 CVE does), and a CVE for a package
  outside the bound still enter only through the operator
  `leap_cves:` list, which stays required. A CVE fixed only in an unreleased commit or a
  same-version patch queues as Leap-only work from the
  operator list or a discovered hit today. Embargoed
  discovery is not integrated and must not be: embargoed
  CVEs are operator input, and a private filing surface
  for them is unproven, so they hold until disclosure.
- Live verification of the maintenance path end to end, and the
  maintenance-discovery question above (listing vs explicit
  `:Update` branch). Leap runs in testing mode until it lands:
  filings hold for human approval.
- A maintained-only Leap scope for 15.6: the maintained
  set is proven and consumed for git-maintained
  16.0/16.1 (the explicit `packages:` list is a narrowing
  override there, not a requirement), and the watcher
  reads the spec and changelog from the component
  project each maintained row records. Leap 15.6 has no
  proven maintained set: no scmsync composition, the
  update projects carry no `OBS:Maintained` attribute,
  the public Gitea codestream repos carry no leap-15.6
  branch, and the public download metadata records
  shipped and updated binaries, not a maintained source
  set — so its sweep stays on the explicit list and
  discovery does not run for it. No maintained set is
  invented from the shipped binary pool or the
  updated-package subset.
- The worker pool-branch resolution for a
  Backports-only package: geectl's `pool_resolve` maps a
  Leap release to its SLFO codestream branch, so a
  package maintained only on the Backports component
  (pool branch `leap-16.0`) resolves no branch and the
  maintenance filing escalates fail-closed instead of
  filing to a guessed branch. The component-aware pool
  resolution is tracked in
  https://github.com/geckonia/geectl/issues/1584; until
  it lands, the
  Gitea filing arm is proven only for packages carrying
  the SLFO codestream branch.
