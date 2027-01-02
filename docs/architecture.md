# Architecture

freshcrab is the central queue planner for openSUSE packaging work —
a long-running daemon over one coherent queue across forges. It
plans and runs the work: the updater queue (watch upstream releases,
bump, build, validate), the reviewer queue (triage submissions through a ruleset), the submitter queue (file
submissions), a hotfix queue, and cleanups (hygiene sweeps). A
central observer controls token budget and cost, and item locking. Sources span OBS, Gitea, GitHub, GitLab, bugwarden bugs,
Jira, and Redmine; targets span Factory updates and Leap maintenance.
Forge access goes through geectl's library for the forges it covers;
GitHub, GitLab, Bugzilla, Jira, and Redmine plug in directly
as `ForgeSource`
implementations over the shared HTTP client, and freshcrab
implements no forge logic of its own for a geectl-covered forge.

This document describes the target state — the system as designed,
not the current implementation.

## Architecture

```mermaid
flowchart TD
    subgraph Forges["Forges — via geectl or direct"]
        OBS[OBS]
        Gitea[Gitea]
        GHGL[GitHub / GitLab]
        BW[bugwarden — bugs from Bugzilla]
        Jira[Jira]
        Redmine[Redmine — progress tasks]
    end

    Queue["One coherent queue<br/>single store — one item per forge"]
    Observer["Central observer<br/>token budget and cost<br/>item locking with timestamps"]
    Planner["Central queue planner<br/>long-running daemon"]
    Updater[Updater queue — watch, bump, build, validate]
    Reviewer[Reviewer queue — triage submissions]
    Submitter[Submitter queue — file submissions]
    Hotfix["Hotfix queue — priority<br/>quick commit and forward"]
    Cleanups[Cleanups — hygiene sweeps]
    Devel[Devel project — SR filed]

    Forges --> Queue
    Observer -- "budget · locking" --> Queue
    Queue --> Planner
    Planner --> Updater
    Planner --> Reviewer
    Planner --> Submitter
    Planner --> Hotfix
    Planner --> Cleanups
    Updater --> Submitter
    Submitter --> Devel
    Devel -. "re-discovery — cooldown on self-owned" .-> Reviewer
    Hotfix -. "bypasses the cooldown" .-> Reviewer
```

### Central queue planner

- Owns running the queues and the cleanups. It spawns the
  individual queues: updater, reviewer, submitter. The planner
  spawns the workers; the workers self-organise once running.
- The planner keeps no spawn or cleanup state of its own; that
  state lives in the queue store.
- The kill switch pauses the planner: all queues stop together.
- The planner schedule and the observer budgets live in
  config.yaml, in their own section.
- The planner is a long-running daemon, not a one-shot invocation:
  you start its container, set its budget and data, and it processes
  things until they go quiet. It wakes on a poll interval: it polls
  the forges via geectl's pull-request surface and fills the queue
  and the notification events itself from what the poll observes —
  the forges push nothing.
- The planner is the entry point: one freshcrab run is one planner
  run. Each queue runs under the planner's run; the queues share the
  one queue store.
- The planner runs items in parallel, as defined in configuration.
  Default concurrency: 1 worker per 4 cores or 1 worker per 4 GB of
  RAM — whichever is the binding constraint.
- One package per worker; parallel workers stay below the configured
  concurrency limit, and a worker plus its reviewer counts as two
  against it. An interrupted worker resumes its item instead of
  starting over. Decisions and landed ids are durable records in the
  queue store, never a per-task file.
- A planner crash is handled by the lock reclaim: locks expire and
  in-flight items go back to the queue on restart. On restart, the
  already-attempted items are prioritised in the processing schedule
  — there is already something to base off (partial work/state from
  the earlier attempt). A mutating item is never auto-reclaimed on
  lock expiry alone: the queue records a durable action intent
  before acting, and a reclaimed item is reconciled against the
  server — fencing token, forge idempotency key, or deterministic
  comment marker — before any repeat. Where reconciliation ends
  inconclusive, the item parks for manual handling and is never
  auto-retried. Comment markers deduplicate comments only — they do
  not make accepts or commits idempotent.

### Updater queue

- Watches upstream releases, confirms a newer version, queues an
  update, and — via the worker — branches the package from its
  devel project, bumps the version, cleans the spec, builds it in
  OBS, validates it, and files the update. Detail: the updater
  pipeline sections below.
- State: one entry per work item (package, review instance) behind in the queue store (pending /
  in_progress / done / blocked / escalated). Security-first
  ordering: CVE-driven entries before routine ones.
- Factory and Leap are targets. Leap and CVE validation use
  per-target policy and the changelog-carries-the-CVE rule; the Leap watcher
  logic, the CVE data-source integration, and Leap SR filing are
  part of it. Detail: `docs/leap-and-cve.md`.

### Reviewer queue

- Triages submissions: OBS submit requests and Gitea pull requests,
  read and acted on through geectl's unified pull-request surface,
  plus GitHub pull requests and GitLab merge requests, read through
  the direct sources. A ruleset auto-comments or rejects the clear
  cases, mid-confidence items sit in a maintained queue, and the
  rest go to a human for review or decision. GitHub and GitLab
  records carry their head as the act binding and the acting
  stages drive comment/request-changes on them through the same
  shared core (classification, caps, dedup, canary, authority,
  OCR-state gating, escalation, audit) as OBS and Gitea; accept,
  decline, and merge stay human-only on every forge. Their legs
  still count toward discovery completeness:
  an unknown or truncated GitHub or GitLab leg makes the run
  incomplete. Detail: `docs/review-queue.md`.
- State: one record per ref in the queue store, with the same shape
  and conventions as the updater entries.
- An updater-filed SR enters the reviewer queue by re-discovery,
  not direct handoff: the reviewer finds it on its next sweep by
  matching the SR id. A self-filed submission gets a cooldown
  before the reviewer acts on it — a self-owned submission getting
  self-approved is a last-instance effort — unless a human
  overrides it directly with geectl. The cooldown is a timer, not
  authorization: a self-authored submission always requires an
  independent human approval bound to the exact reviewed revision,
  cooldown or no cooldown. The cooldown is 24 hours.
- Two reviewer roles: the own-change review (binary PASS/BLOCK) and
  the contributor-submission review (ternary PASS/FIXABLE/BLOCK,
  text-only — the submission is never parsed or executed). The
  verdicts are not collapsed. The own-change review is re-timed to
  post-cooldown re-discovery: it does not run inline before filing.
- A FIXABLE verdict holds the Factory forward while the target still
  equals the reviewed source. The hold is the hotfix queue's record:
  an agent-found small fix (the skill's 'concentrated nit'),
  quick-fixed and forwarded as priority.
- A hotfix queue carries agent-found small fixes:
  quick commit and forward, processed and reviewed as priority,
  ordered first — ahead of the normal queue, behind security work.
  A small fix is an OCR/review-graded low or nit: the grade comes
  from the independent OCR or review, never self-graded by the
  fixing agent; the fix is confined to the item under review, with
  no behaviour change beyond the finding itself; anything touching
  secrets, auth, or the secrecy rule is never a hotfix. It
  bypasses the cooldown on self-owned submissions — the priority
  exception to the re-discovery/cooldown rule. A hotfix sighting
  sticks: once an item is a hotfix, later sightings with the same binding that do not say
  so never un-hotfix it, so the bypass holds as long as the item stays a hotfix. Priority is
  scheduling only: a hotfix never changes authorization, accept,
  or direct-commit rules — a self-authored submission still
  requires an independent human approval bound to the exact reviewed
  revision.
- The verdict reaches the record through the daemon reviewer stage:
  the stage records each staged grade through `record_graded_verdict`
  with the stamp key the grader derived from fresh forge reads.
  `freshcrab record-verdict` stages a grade from the command line;
  it is dry-run by default and writes only with `--live`.
- The verdict records its grader. A FIXABLE graded by the
  submission's author is refused: the refusal records no verdict,
  no hold, and no hotfix membership, and leaves any earlier verdict
  in place. A borderline FIXABLE grade escalates to a human for the
  grade instead of recording. A FIXABLE grade that touches secrets,
  auth, or the secrecy rule is refused.
- A FIXABLE record's fix work is queued as an `UpdateKind::Hotfix`
  entry and dispatched through the LLM handoff, ahead of routine
  work and behind security work. The handoff names the submission
  and the stamp key that pins the reviewed content; the graded
  finding text is not carried, so the worker re-derives which
  finding was graded by re-reviewing the pinned content.
- The dispatch gate decides whether a package takes a new worker:
  in-flight STOP beats INCOMING beats landed-STOP beats FORWARD
  beats PROCEED. A gate that cannot read its inputs fails closed
  instead of reporting proceed.
- If one queue dies, the planner marks it and continues with the
  others; a dead queue never blocks the run.

### Submitter queue

- Files submissions: the SR to the devel project (Factory updates),
  and maintenance-request filing for Leap.
- The worker never files: on a completed executor it records the
  gate run — the exact-tree gate (a GREEN build and a PASS review
  for HEAD's exact tree, with the real geectl changelog validation
  over the branch snapshot against the filing target) — and returns
  the filing; the dispatcher records it as the entry's pending
  filing. The submitter files a pending filing only while the
  entry's gate stamp still proves the filing's tree: the stamp
  names the tree, carries a GREEN build and a PASS review, and a
  fresh branch listing re-hashes to the same tree. The filing
  also carries the checked revision captured with the listing
  that stamped the tree — the expanded source md5 per source
  package on the OBS arms, the fork head commit on the Gitea
  arm — and the submitter pins the filing to it, so the POST
  files exactly the checked tree or refuses. The plain
  listing's own srcmd5 is the unexpanded revision, so the pin
  is read from the expanded listing bound to it; the tree key
  drops `_link` and `_service:*`, the expanded md5 does not,
  so a link retarget or service rerun moves the pin and drops
  the filing like any moved tree. The capture itself is
  bracketed — the reported plain listing sits between two
  expanded reads naming the same identity, the plain listing
  itself names that identity (a link or service naming none
  pins nothing), every link/service identity either listing
  names agrees with the captured pin, and an expanded
  listing whose binding contradicts the plain revision
  carries no pin rather than deferring. When no pin can be
  captured there is no filing: on collect the daemon's
  captured pin must equal the identity the agent carried
  from its freeze, or the run escalates for a re-check
  instead of filing the moved expansion. The gate stamp
  carries the same expanded identity captured when the gate
  evidence was stamped — `source_revs` per source package
  on the OBS arms, `gitea_head_sha` on the Gitea arm —
  captured by the typed `gate-stamp-identity` capture the
  worker runs when the gate stamps — through the daemon
  broker (`worker-obs gate-stamp-identity --tree <tree>`)
  for the container worker, which holds no credential and
  names no coordinate, and through the `gate-stamp-identity`
  leaf for the trusted-host and watcher variants (plain,
  expanded, plain, expanded listing reads on the OBS arms,
  the expanded files but `_link` and `_service:*` hashing
  to the stamped tree; the fork branch head read on the
  Gitea arm; else `{}` plus the reason) and
  carried through the heartbeat and the
  completion file into the stored stamp. The skill's gate.sh
  stamps the tree only; the identity logic is freshcrab's. Collect
  requires the stamp identity, the freeze pin, and the
  daemon's capture to all agree, and the submitter requires
  the stored stamp identity to name the filing's pin, so a
  retarget between the gate stamp and the freeze escalates
  or drops instead of filing an expansion nobody gated. A
  legacy stamp or completion without the identity is
  unknown provenance: it escalates or drops once and is
  rebuilt stamped, never silently trusted. A run the daemon
  executes itself stamps the identity from the same listing
  it judges the gate evidence against, so that path has no
  stamp-to-freeze window. A forward likewise compares
  the devel tree's current expanded identity against the
  reviewed revision's and pins the expanded identity; its
  binding must prove that identity — a digest binding naming
  it, or a numeric binding on a devel package that is
  neither linked nor serviced, whose plain revision freezes
  the tree. A numeric or unexpanded binding on a linked or
  serviced devel package proves nothing, because the
  expansion is recomputed whenever it is read, so the
  forward escalates instead of filing today's expansion
  under the reviewed approval. A filing with no pin
  (recorded before pins existed) drops the same way and is
  rebuilt pinned; it never files unpinned. A moved
  tree drops the filing; the worker rebuilds it next cycle.
  For the SLE incident arm the tree listing and the
  changelog snapshot both address the branch package by its
  dotted name (`foo.SUSE_SLE-15-SP6_Update`); the files
  inside keep the base package's names (`foo.spec`,
  `foo.changes`).
- The daily SR cap bounds the submitter run; Gitea pull requests
  are not SRs and do not count against it. A filed forward counts
  toward the cap like a direct filing (it is recorded as a `filed`
  decision, since a forward has no queue entry to mark). An
  authentication failure stops the run; a duplicate drops the
  filing and escalates (the open request may be another
  maintainer's); a transient failure keeps the filing and retries
  after an hour. A filed SR is marked and saved immediately, so a
  crash after filing cannot file the same change twice; the other
  direct outcomes (a dropped filing, an escalation, a retry
  backoff) are saved at the end of the phase.
- The Gitea arm reads the fork's fix branch through the gateway:
  the branch tree is the recursive tree listing (blob SHAs as the
  content identity — the tree key hashes them like the OBS md5s,
  and the two never mix), the changelog snapshot is the branch's
  spec + changes read per file. A truncated tree listing fails: a
  cut listing would stamp a tree that omits files.
- Forwarding follows the forward taxonomy: a forward files only on
  DUE (no blocking forward state, gate ELIGIBLE, no older
  foreign-declined forward), and only on proof of an accepted own
  request bound to the exact reviewed revision (approver, snapshot
  fingerprint, head) — except when Factory already holds the
  package with older files, where DUE files on gate ELIGIBLE
  alone. WRONG-DEVEL (the project is not Factory's devel project
  for the package, or no devel is recorded and the project is no
  known Factory devel project by strict membership — whitelist or
  devel-packages mapping value, never plausible shape alone)
  files nothing. FOREIGN-DECLINED means ask, never
  supersede. The MINE-DECLINED second case stays human-triggered:
  the decision folds a fixed decline into DUE only when the package
  is otherwise DUE, and what proves the decline is fixed is the
  declined source_rev no longer carrying the current tree. New-to-
  Factory reads UNKNOWN unless the first devel revision came from
  an accepted request of yours: the devel package log's oldest entry
  names the request that filed it.
- The forward verdict is evaluated by `forward::evaluate_forward`
  (verdict + filing disposition, with the DUE proof rule) and
  recorded on the review record (`ReviewRecord::forward_verdict`);
  the submitter queue files on a recorded DUE with its proof
  (except the Factory-older case, which files on gate ELIGIBLE
  alone). A
  FIXABLE verdict holds the forward (HOLD, fed from the record's
  `hold`). A binding change clears the recorded forward verdict
  alongside the classification reset: a DUE decided for content
  nobody reviewed never survives onto the new binding for the
  submitter to read. Filing a forward clears it too: the verdict
  is spent, and a DUE left standing would keep the pipeline gate's
  stranded-forward signal set for the 24h self-filed cooldown. A
  failed forward read defers the candidate
  for an hour and leaves the recorded verdict untouched — a
  transient failure never stamps UNKNOWN over a decided verdict;
  an authentication failure stops the whole run. A forward payload
  that cannot be built from its binding (no revision, a git SHA, an
  unparsable revision, no changes entry) escalates: the binding
  revision is immutable, so retrying fails the same way.
- Testing mode holds filings instead of filing them: the dispatcher
  runs past the daily SR cap, the worker hands its filing over, and
  the submitter holds the direct filing (the entry carries a
  `testing` mark, so a later live run holds it again) and
  holds the forward evaluations (the records stay DUE, no verdict
  is stamped, no retry is set). A held filing is released by a
  human testing-review approval bound to the exact held tree:
  `freshcrab decide` (or the dashboard decision form) with
  fingerprint `testing-review:<tree>` and decision `approve`
  releases the submitter to file it on the next cycle, after the
  usual gate-stamp, pin, dedup, and cap re-checks; a fingerprint
  for another tree approves nothing, and any non-`approve`
  decision is feedback that declines that tree and resumes the
  worker from it. A held forward releases the same way on its
  record's testing-review fingerprint, and a forward held in a
  testing run is also evaluated again from the forge in the next
  live run — the record's DUE verdict stands, the live
  evaluation decides fresh, and a DUE with proof files then.
  Graduation is the standing exemption: after the configured
  consecutive clean-GO streak (`testing_graduate_after`, default
  one) a human confirms with fingerprint
  `testing-graduation:<package>`, and the graduated package then
  files live in testing runs — unless its current tree was
  declined, which holds even a graduated package. Eligibility
  alone never graduates a package. A dropped filing is
  rebuilt by the worker when the entry runs again, and a live
  run files the fresh filing.
- The autoforward gate's first leg reads maintainership from both
  sides: the OBS package-scoped owners and the git
  `_maintainership.json` package entry for the package — a package
  entry in that file is package maintainership of this package; a
  package with no entry contributes nothing, and OBS decides alone.
  OBS groups and git `@`-groups expand to persons before any
  identity match; a group id itself never grants. Empty means
  proven-absent: a failed read fails the gate, never substitutes
  empty.
- Leap maintenance-request filing goes through geectl only.

### Cleanups

- The planner runs cleanups. The daemon cleans itself up; the
  guard is solid validation of what is stale: a candidate is
  identified by the sweep criteria below, validated against them,
  and reported — the sweep itself deletes nothing. The sweeps
  feed enforcement: a qualified entry is notified once and
  first-seen, and removed once it has stayed qualifying through
  a 7-day grace period; with no notification channel configured,
  entries are never enforced. The daemon's other acting cleanup is
  lock reclaim: locks expire, a long-running item returns to
  the queue after 1 hour, and staleness is judged by progress,
  not wall-clock time since dispatch.
  The hygiene sweep covers obsolete repositories and
  long-broken never-integrated packages (90-day threshold; broken
  means not building anywhere, Tumbleweed counting only for Factory
  packages; never-integrated means no accepted submit request ever;
  scope is both devel and home projects). The daemon enforces the findings
  after a 7-day grace period and notification, on a weekly timer
  by default; the CLI sweep is report-only unless
  `hygiene --enforce` starts the enforcement run on demand.
- The hygiene sweep is a CLI sweep (`freshcrab hygiene`), report-only. The planner invokes
  the sweeps on a timer and on a threshold. Past a usage threshold
  the daemon explores what is using
  it, and the user can ask about that.

### Central observer

- Controls the token budget and gates the coherent queue on it. One
  shared pool: one global priority order, one global concurrency, one
  global budget. The dispatcher composes the batch; the observer gates
  it on budget — the observer assigns nothing.
- No per-client caps: spend is recorded per client in the ledger, but
  the only caps are those of the shared pool. A per-client cap would
  attach at the cap lookup in `Observer::check` (`src/observer.rs`).
- Token budget: LLM/agent token spend — real money. A lab has a token
  budget for the month; the observer paces spending so the month's
  budget lasts the month. The daemon must not spend it in a day or a
  week. The daemon is built for labs that pay per token, so pacing is
  a first-class concern. Cost is token spend, not API call count or
  wall time. The budget carries two caps: a raw-token cap and a
  monetary cap, with per-model pricing — prices differ per model
  and token type. The budget values are per-lab config, default
  unlimited, with no numbers in the docs. The prices are
  hand-written by the lab in the `prices:` list of the `observer:`
  section, copied from the provider's published pricing page
  (`model=input:output` USD per 1M tokens). There is no price
  table in the repo, no provider fetch, and no default price. A
  model with no price is refused: at load, when a nonzero
  action-unit estimate needs a priced model, and at cost time,
  when a nonzero spend has no price; zero-token records cost
  nothing and need no price. The pacing mechanism is
  a daily allowance: today's allowance is the remaining month
  budget over the days remaining in the month, today included,
  with the division remainder dealt to today — so unspent
  allowance stays usable later in the month, and on the last
  day the allowance is exactly what remains. The initial setup
  is 'unlimited' by default.
- Spend records in two steps. The dispatcher commits the
  configured action-unit estimate for the dispatched unit. At
  collect, a completion that reports metered usage (the opencode container
  and an external watcher that meters itself) records only the
  overshoot over that estimate in the ledger, priced at the
  estimate's model, never the agent-reported model, with the full
  metered split in the per-package/per-step attribution rows; a
  run under its estimate records no extra ledger spend. A Muse
  completion reports no metered usage (null `tokens_*`/`model`,
  refused fail-closed otherwise) and a crash has no validated
  completion, so in both cases the estimate stands. An external
  session with no dispatch estimate records its full metered
  split through `freshcrab record-tokens` instead.
- The observer's pacing counts the worker's brief and tool output
  as spend: the brief is bounded and a worker hands back a short
  report, not a transcript. The brief is `worker/brief.md`,
  under the 48 KB playbook cap; the report is the structured
  execution return and the heartbeat refs, never free text, and
  the step names are fixed.
  'Unlimited' is never the live acting
  default: a queue goes live only with a finite budget configured —
  unlimited is valid only for report-only and dry-run — and a live
  run that acts on submissions carries a finite budget. The observer reserves budget to finish or roll back an
  action unit: one flat configured estimate
  (`action_unit_estimate_input_tokens` /
  `action_unit_estimate_output_tokens`) for every unit kind, with
  no separate rollback provision, held on a 1-hour lease. When
  the lease runs out while a unit works, `commit` finds no
  reservation — it prunes expired holds first, silently — and
  fails with "no such reservation", recording no spend; the
  dispatcher stops the batch on the failure. A reservation that
  never existed fails `commit` the same way. If the observer dies
  or cannot read budget state,
  the queues stop new mutations (fail-closed), never run
  unbounded.
- Clients that exist: the forge clients — OBS and Gitea through
  geectl's library, GitHub and GitLab as separate forges, each with
  its own token and budget — and the collectors (Repology, Anitya,
  PyPI, npm, crates.io, Distrowatch) that the updater polls. Credentials for all of
  them live outside the repo (environment variables / mounted
  secrets). The observer budgets the forge clients and the
  collectors.
- Budgets already enforced, per component (not observer-enforced):
  the dispatcher concurrency limit, the daily SR cap
  (`daily_sr_cap`, config), Repology rate limiting (1
  request/second, 500/day cap, 429 block for the rest of the
  day, daily dump fallback — see the Collectors table), the
  queue lock (one writer at a time). The observer's budget
  values are per-lab config, default unlimited.
- Exhaustion: when the token budget is out, the daemon finishes: it
  stops processing and exits. An in-flight unit is never
  interrupted: `commit` records its spend even past the cap, and
  the next check stops the daemon with the overage named in the
  exhaustion reason (`month token budget spent: <spent> of <cap>
  tokens accounted for`).
- Budget surface: the money control has no `freshcrab status`
  section: the observer enforces the caps, and the only spend the
  operator sees is the daemon's exhaustion note (`budget exhausted
  (<reason>): daemon finishing`) when the month budget runs out.
- Coherent queue: one queue across forges, in one store for the whole
  queue — not the union of the per-queue state files. An item is
  identified by its handle, not by who filed it; one record per ref,
  keyed by instance (`obs:<instance>:<id>` /
  `gitea:<instance>:<owner>/<repo>#<number>` /
  `github:<instance>:<owner>/<repo>#<number>` /
  `gitlab:<instance>:<project-id>!<iid>`). The record persists
  the instance identity with its binding, credential reference,
  authority, and history. The credential reference is
  `<forge>:<instance>:<source>` — the forge, the instance identity
  (geectl alias for OBS/Gitea, normalized host for GitHub/GitLab),
  and the credential source name (environment variable or mounted
  secret) — and never carries secret material; secrets live outside
  the repo and the store. A record whose credentials cannot be
  resolved carries an empty credential reference — `credential_ref_for`
  returns the empty string when no source resolves — never a guess. An item never migrates between instances
  — work on another instance is a new item. Re-discovery updates the record
  in place, never duplicates it. No cross-forge
  dedup: the same logical change on two forges is two items, one per
  forge — there might be a reason it exists in two places (an OBS
  submission copied to an internal SUSE instance for security
  patching). Discovery runs across ALL configured instances — every
  OBS and every Gitea instance in the config, not just the default —
  and every configured GitHub and GitLab host, one source per host.
  GitHub and GitLab poll any number of hosts, one token per host;
  discovery reads every host of each, classifying each host's rows
  against that host's repos and identity on one shared detail
  budget, with per-host legs and buckets on the record. A host with
  no token registers inert, never Down, and never silently skipped.
  Bugs are a source of queue items too: the daemon polls bugwarden
  (Bugzilla) for bugs into the queue, like a forge; bugwarden pushes
  nothing. A bug becomes a review record like any other submission:
  backend `bugwarden`, reference `bugzilla:<id>`, instance
  `bugzilla.opensuse.org`, binding-less and triage-only — the acting
  stages refuse binding-less records, so a bug record is visible for
  overview and triage and never acted on. It carries the same states
  (pending / in_progress / done / blocked / escalated) and the same
  locking. The bugwarden poll selects bugs assigned to the configured
  assignee emails (Bugzilla `assigned_to`); unassigned bugs never
  enter. The quicksearch is the bug scope: the OBS package list
  never filters bugs, and the only scope filter is the exclusions
  predicate on the component name. The poll asks the server for the
  pinned open statuses (`UNCONFIRMED`, `CONFIRMED`, `IN_PROGRESS`,
  `REOPENED`) and drops out-of-scope or unassigned bugs before
  counting; the open-status check itself runs at ingest, after the
  poll counted the item. The record carries the Bugzilla status,
  refreshed on re-poll, and a bug absent from a complete poll is
  swept terminal.
  The GitHub poll lists every open
  pull request in the configured repos and the GitLab poll every open
  merge request on the instance; selection happens in the reviewer
  discovery legs, which bucket an item asked of the acting user by
  review request, or assigned to the acting user — review request or
  assignee, never assignee alone. Unassigned and unasked items enter
  the queue as records and stay out of the buckets.
  Jira is a queue source: the daemon polls Jira Cloud for issues
  into the queue, like a forge. Jira Cloud is not geectl-covered,
  so the source reads it directly over the shared HTTP client: a
  GET on the live search endpoint (`GET /rest/api/3/search/jql`),
  Basic auth with the service-account email plus API token
  (`JIRA_USER` + `JIRA_TOKEN`). The legacy search endpoint
  returns 410 Gone on Cloud, so the poll never calls it.
  Selection mirrors Bugzilla: an issue becomes a queue item when
  it matches the operator's base JQL fragment (`jira_search`) and
  the three invariant clauses the source appends — `project IN`
  the configured projects, `statusCategory != Done`, `assignee IN`
  the configured accountIds — and falls within the scope the
  daemon core passes. Assignee-only: unassigned issues never
  enter, and every matching issue enters for overview and triage.
  No severity, priority, or keyword selection. The poll requests
  exactly the fields a queue item carries
  (`key,summary,status,assignee,reporter,project,issuetype`) and
  pages by token (`nextPageToken`, `isLast`). A Jira issue becomes
  a review record like any other bug: backend `jira`, reference
  `jira:<instance>:<key>`, binding-less and triage-only — the
  acting stages refuse binding-less records, so a Jira record is
  visible for overview and triage and never acted on. The record
  carries the Jira status, refreshed on re-poll, and an issue
  absent from a complete poll is swept terminal. `freshcrab
  status` shows the Jira source health and the configured
  projects.
  Redmine is a queue source the same way: the daemon polls
  Redmine (progress.opensuse.org, the instance ruprogress-mcp
  serves) for open issues assigned to the configured user ids,
  like a forge. Redmine is not geectl-covered, so the source
  reads it directly over the shared HTTP client
  (`GET /issues.json`, one leg per assignee id, API key in the
  `X-Redmine-API-Key` header from `REDMINE_API_KEY`; no key, no
  poll — there is no anonymous read). Assignee-only: unassigned
  issues never enter, and every matching issue enters for
  overview and triage. A task becomes a review record like any
  other bug: backend `redmine`, reference
  `redmine:<id>`, binding-less and triage-only. The
  open backstop reads `closed_on`, never the workflow-defined
  status name, and a task absent from a complete poll is swept
  terminal. `freshcrab status` shows the Redmine source health
  and the configured assignee ids. Priorities are
  adjustable at runtime: a human can tell the daemon to prioritise
  CVEs, or cleanups, as they see fit, by config file or command,
  stored as an override in app config — the daemon picks it up
  without a full restart. `freshcrab prioritize` requires an
  existing config.yaml; it never creates one. The daemon runs until
  the token
  budget is exhausted, so the order items are processed in — what
  goes first within the budget — is a human decision. An override may
  demote as well as promote: Security or Hotfix overridden to Routine
  dispatches as Routine — that demotion is intended. Items are
  locked on assignment to one executor. Locks carry timestamps and
  the daemon tracks them — if an item runs long, the daemon returns
  it to the queue. Each worker is limited to 30 minutes; the daemon
  reclaims a long-running item after 1 hour. Staleness is judged by
  progress, not wall-clock time since dispatch — a long build is
  working, not stuck.
- Forge assignment: an item's forge is where it was discovered — an
  OBS SR is OBS, a bug is bugwarden, and so on. All forges feed the
  same one queue: OBS, Gitea, bugwarden, Jira, Redmine, GitHub,
  GitLab, any
  forge. One shared pool: the dispatcher composes the batch across
  all forges in one global priority order; the observer gates it on
  budget and assigns nothing. An item does not move forges; work
  that moves to another forge is a new item. A down forge is
  skipped, never reassigned: the poll's down set — (forge, instance)
  pairs plus the wrong-response set — is threaded into dispatch, so
  an entry from a down forge skips without a gate read or a save,
  recorded as `skipped (forge down)`, and the daemon keeps working
  on the other forges. A skipped entry dispatches again on a later
  cycle once the forge returns. Each cycle prints the dispatch
  totals only — `pipeline: dispatched <n> filed <n> planned <n>
  skipped <n> cap-stopped <n> escalated <n> stuck <n> held <n>` —
  with no per-forge breakdown, and `freshcrab status` carries no
  dispatch section. Capability differences are per forge:
  OBS decline is human-only; Gitea labels are Gitea-only library
  operations, not part of the queue surface. A newly configured
  forge is picked up on the next cycle, no restart; existing items
  are re-evaluated by the re-poll.
  A removed instance orphans its records: a record whose instance
  left the config stays stored with its last-known state, is never
  re-checked, and never terminalizes by absence — absence from the
  scan is not server state. The gate never sees an orphaned record:
  it reads only this run's fresh discovery, and a removed instance
  has no leg in it, so the orphan can neither pass nor fail a
  filing. `freshcrab status` lists no orphans and no credential
  source per instance. Re-adding the instance re-binds by URL and
  the record resumes its re-check cycle.
- One scope module defines which repo and arch counts, shared by the
  observer and the queues: Factory and Leap 16 repos on x86_64 and
  aarch64; `disabled` is the only off state — an `excluded` repo or
  arch still counts, because exclusion follows the spec the change
  may edit. A further target is added in that one module, never
  per-consumer.
- Fail-closed throughout: a failed signal read is never read as
  green; a malformed forge response bails out with a wrong-response
  error carrying the trace; a missing credential fails the OBS client
  construction, so the run exits before any package is queued on an unchecked dedup.
- Discovery never reports "nothing pending" from a partial read: a
  failed forge leg reads UNKNOWN, a lost updater source degrades to
  the remaining sources with a WARNING and a coverage verdict, and a
  dispatch gate that cannot read its inputs fails closed. A cap on
  listed rows is disclosed, never silent. Reviewer discovery runs
  four legs — OBS, Gitea, GitHub, GitLab — through one shared
  driver, into buckets A/B (OBS), C (Gitea), `bucket_github`, and
  `bucket_gitlab`; "nothing pending" requires every leg known and no
  item unreadable. Each leg keeps its own row cap (ten rows per queued
  package name, at least fifty), and the legs share one detail budget
  (eight reads per kept row in total); the GitHub and GitLab classifiers spend it only on
  team-membership re-verification, since the polled list already
  carries the review asks.

### Piece map

| Piece | Queue |
|---|---|
| Version watching (watcher, collectors, confirmation) | Updater |
| One queue store, dispatcher, worker (branch, bump, clean, build, validate) | Updater |
| SR filing to devel | Submitter |
| Leap maintenance-request filing | Submitter |
| review queue — design in the repo docs | Reviewer |
| hygiene sweeps | Cleanup (planner-run) |
| crates.io publish | — |
| multi-forge (GitHub/GitLab) | Dispatcher (batch composition), Observer (budget gate) |

### Misfits

- crates.io publish is release tooling, not a queue item. It is
  not owned by any queue, and the planner does not run it:
  publishing happens as release tooling outside the daemon.

## Forge access rule

Forge interaction for the forges geectl covers goes through geectl's
library. For a geectl-covered forge freshcrab implements no forge
logic of its own: no forge client, no request/response handling, no
endpoint construction, no forge URL building. The Factory reads
(`src/factory.rs`: the spec via `cat`, the package list via
`list_packages`), the devel lookup, the open-SR check, and SR filing
all run through geectl. The reviewer queue's OBS and Gitea reads and
acts run through geectl's unified pull-request surface.

Any new forge need for a geectl-covered forge goes to geectl first
and freshcrab picks it up from a geectl release; local implementation
stays out. GitHub, GitLab, and Bugzilla are separate forges: they
plug in directly, not through geectl, as `ForgeSource`
implementations (`src/sources/github.rs`, `src/sources/gitlab.rs`,
`src/sources/bugwarden.rs`) over the shared HTTP client
(`src/http.rs`, sync direct REST, no client crate), with one bearer
token per host read from the environment (`GITHUB_TOKEN` /
`GITLAB_TOKEN` for the default host, `GITHUB_TOKEN_<HOST>` /
`GITLAB_TOKEN_<HOST>` per host).
The direct sources read only: they poll open submissions into the
queue and carry the identity and team-membership reads the
discovery legs need. They add no geectl leaf and no OBS behaviour.
Reviewers enforce this: a freshcrab PR adding forge logic for a
geectl-covered forge is refused.

## Pluggability

Forges and queues are pluggable: a lab adds a forge — via geectl or
as a separate forge — or a queue, without changing the planner or the
observer. GitHub and GitLab are separate, not reached through geectl:
each is one `ForgeSource` on the trait (`src/sources/mod.rs`), built
fresh each poll cycle by the registry (`src/sources/registry.rs`),
so a newly configured forge is picked up on the next cycle with no
restart. A forge listed with no client for its instance registers
inert, so the poll report names the gap instead of silently
skipping it; two entries resolving to the same host register one
source.

## Transport rule

The daemon is a single process: the watcher and the workers run in
it, with the durable queue store between them, and there is no
transport between processes. ZeroMQ is a transport between watcher
and worker processes, not the queue itself: it provides no
persistence and no ack/retry, so it never replaces the queue store.
It is introduced only when work is actually distributed across
processes or machines.

## Agent backends and the Muse backend

The `agent.backend` config key selects which agent runs a
dispatched update item (`opencode | muse | external | auto`;
`src/config.rs`, `AgentBackend`):

- `opencode` (the default) — the daemon spawns the worker
  container itself and owns its lifecycle. A declared LLM
  outage never reroutes it.
- `muse` — the Muse backend. The daemon spawns nothing: it
  hands the item over through a handover file and a watcher
  the operator runs claims it (pull model, below). When the
  backend is declared down — a live handover still
  `requested` past the claim window with no fresh watcher
  liveness signal — dispatch falls back to opencode when
  that path is configured and not itself down, and otherwise
  refuses live execution (the dry-run executor) so the entry
  escalates instead of piling another handover onto a dead
  backend.
- `external` — a generic external watcher (an
  `opencode serve` container, or any watcher written
  against `docs/handover-watcher.md`), handed over the same
  way, with the same backend-down fallback. The daemon never
  spawns the watcher, so `external` is explicit-only.
- `auto` — opencode is the primary; Muse is the fallback
  when a declared LLM outage marks the opencode backend
  down. `auto` never selects `external`. When Muse is down
  too, dispatch refuses like the unconfigured case.

No `agent:` section at all keeps the dry-run executor: live
mode refuses and dry-run logs the would-do plan.

### The pull model

The Muse and external backends invert the container model:
the daemon writes `<data-dir>/handover/<run_id>.json`
carrying the rendered brief, the per-run workdir, and the
exact completion and verdict paths; the watcher claims the
file by renaming it to `<run_id>.claimed.json` — the rename
is the claim, there is no lock file and no second writer —
runs the worker, and attests the result by transitioning
the claimed file to `completed` (completion + verdict pair
on disk) or `failed` (terminal stop, no completion). The
daemon collects only an attested pair, transitions it to
`collected`, and archives it under `handover/done/`; it
transitions to `revoked` when it revokes the run. The worker never files: it reports
`--step file --pending-filing` and carries the filing refs
in its completion file, and a separate submitter run files
after the gate-stamp re-check. The full contract — file
fields, who owns each transition, watcher liveness,
heartbeat, revoke handling, metering, and the fail-closed
rules — is `docs/handover-watcher.md`; this section does
not restate it.

The Muse worker runs on the configured worker host over
SSH, in a fresh clone there, with no daemon-spawned worker
container and no `freshcrab` binary on the host (it reports
through the worktree's cargo run). Spec-cleaner is a daemon
step on every backend: the daemon cleans the branch specs in
an isolated container from the configured image (typed spec
files in, cleaned/diff/verdict out, no checkout mount, no
network) and no worker variant runs it. The external watcher runs
container-local with tools on PATH. A Muse worker cannot
meter its own usage — its completion carries `tokens_*`
and `model` as `null`, the daemon commits the observer's
estimate, and any reported tokens on a Muse completion
are refused fail-closed; an external watcher meters its
own usage when it reports it (null `tokens_*`/`model` are
accepted when it does not), and the daemon commits the
metered spend only when reported.

### Trust boundaries

- The worker never files and never writes its own verdict:
  its completion carries `verdict: null`. Terminal
  handover states route before the completion is read
  (`failed` crashes, `collected` and `revoked` park
  without a heartbeat, `revoked` triage-escalating past
  the attestation window); the routes below are for a
  non-terminal claimed run, and a completion
  carrying a verdict never files: valid in shape with no
  sidecar and not yet attested (or an attested pair)
  collect escalates at merge outright — attested
  `completed` with the sidecar missing crashes stuck
  before the merge instead — a present readable but
  unattested sidecar parks first (a malformed one
  crashes on the read) and escalates only after
  attestation, past the backstop, or on an invalid
  `started_at` (a cancelling entry that reached collect
  — phase resolved completed or failed — or a cancelled
  entry parks past it without a heartbeat; other
  cancelling phases divert to cancellation handling or,
  with no cancellation collection to make, continue with
  no handling),
  and an invalid completion
  crashes stuck before the merge. An independent
  review agent (the OCR delegate) grades the final diff and
  writes the verdict sidecar, bound to the run by the
  expected grader string (`muse-ocr-delegate:<run_id>` for
  Muse; `{agent.grader_prefix}:{run_id}` for external) and
  to the completion by the gate-stamp tree. Once attested,
  collect refuses a sidecar whose grader or tree does not
  match, so a verdict copied from another run, or grading
  another tree, escalates instead of filing; unattested,
  a present sidecar never files — collect parks it,
  routes it as stuck, or escalates by cause (the routing
  table in `docs/handover-watcher.md`).
- The daemon does not file on the worker's claims: it
  recomputes the gate over the branch content and
  recaptures the stamp identity at collect, and filing
  requires stamp identity, freeze pin, and its own
  capture to agree. A missing or contradictory half of
  the completion/verdict pair never files: depending on
  which half and on attestation, collect parks the run,
  routes it as stuck (respawn or park within the handoff
  cap and budget), or escalates — the exact routing is
  the contract in `docs/handover-watcher.md`, not
  restated here.
- The credential boundary differs by backend. The opencode
  container holds no OBS credential: OBS operations go
  through the daemon broker, scoped to the run's stamped
  assignment. The Muse worker instead runs on a trusted
  host and runs `geectl` natively there for branch, build,
  and commit, with that host's credentials — the boundary
  there is the brief's never-file rule plus the daemon-side
  collect checks above, not credential absence. The
  verdict binding likewise is role separation between two
  separate agent sessions plus the grader string and tree
  check, not filesystem containment: a worker that
  deliberately forges the verdict file defeats it, and the
  protocol assumes cooperative agents in separate roles
  (stated in full in `docs/handover-watcher.md`).

### Handover state machine, in short

`requested` (daemon wrote it, unclaimed) → claimed by
rename → `completed` or `failed` (watcher-attested) →
`collected` (daemon collected the pair); `revoked` is the
daemon's terminal override, and a claimed handover may sit
queued inside the watcher before any worker starts — the
worker's first progress heartbeat is what proves it
started. Watcher liveness is a separate per-backend signal
(`<data-dir>/handover/muse.alive`, external:
`external.alive`; mtime only): a live
watcher with no free slot leaves handovers `requested`
past the claim window and the backend stays up; only a
stale signal plus an aged `requested` handover declares
the backend down. Operator recovery for each parked state
is in `docs/runbook.md` (Muse backend operations).

The Muse backend collector is covered chained in
testing mode by
muse_handover_collector_integration_simulated_watcher_collect:
a collector integration test whose fixture simulates
the watcher output (claim rename, completion with null
tokens, verdict sidecar, completed attestation), then
the daemon collector parks unattested, collects to
pending, and recollects as a no-op, with wrong-tree
and no-verdict negatives. No watcher logic runs in
that test and there are no live OBS writes; a live
daemon run with a real watcher is not covered.

## Updater queue

### Components

```
                    ┌─────────────────────┐
                    │      config.yaml     │
                    │  packages / excludes │
                    │  caps / kill switch  │
                    └────────┬────────────┘
                             │
   ┌─────────────┐  ┌────────▼────────┐  ┌──────────────────┐
   │  Repology   │  │     Watcher     │  │     Factory      │
   │  (primary)  │  │  collectors +   │  │  (OBS API)       │
   ├─────────────┤  │  confirmation + │  │  Factory version │
   │  Anitya     │──▶│  RPM version    │◀─│  per package     │
   ├─────────────┤  │  comparison     │  └──────────────────┘
   │  PyPI       │  └────────┬────────┘
   ├─────────────┤           │ queue entry per package behind
   │  npm        │           ▼
   ├─────────────┤  ┌──────────────────┐
   │  crates.io  │  │      Queue       │
   ├─────────────┤  │  single store +  │
   │ Distrowatch │  │  deduplication   │  ┌──────────────────┐
   │  (signal)   │  └────────┬────────┘  │    Dispatcher    │
   └─────────────┘           │           │  picks entries,   │
   ┌─────────────┐           ▼           │  drives a worker  │
   │  Upstream   │  ┌──────────────────┐ └────────┬─────────┘
   │  (confirm)  │  │  one queue store │          │
   └─────────────┘  │  (pending / in   │          ▼
                    │   progress / done)│  ┌──────────────────┐
                    └──────────────────┘  │      Worker      │
                                            │  plan + payload  │
                                            │  branch, bump,   │
                                            │  clean, build,   │
                                            │  validate, file  │
                                            └────────┬─────────┘
                                                     │ SR
                                                     ▼
                                            ┌──────────────────┐
                                            │  devel project   │
                                            └──────────────────┘
```

### Data flow

1. **Watcher** (`src/watcher.rs`). For each package in scope (all of
   Factory except the exclusions, or the configured list), it queries
   the collectors in priority order, confirms the candidate version,
   compares it against the Factory version with proper RPM version
   comparison, and emits a queue entry when the upstream version is
   newer. Per-package overrides (`package_overrides:`) narrow what
   counts as a candidate for a package — a skipped package never
   yields an entry, a pinned candidate notes instead of queueing —
   and the notes ride the report-only feed. Report-only by default:
   it queues and reports, and files nothing.
2. **Queue** (`src/queue.rs`). The one queue store holds one entry
   per package behind, with a status (pending / in_progress / done /
   blocked / escalated). Before an entry is added, the deduplication
   checks run: skip when the devel project already has the new
   version, when an open submit request already targets the package,
   or when a task for the package is already in progress. A worker
   that stops mid-item hands a handoff record back on the entry
   (target kind, step reached, progress refs, tried actions, the
   unknown with its fingerprint, and the remaining time and token
   allocation): a mechanical unknown for the LLM re-spawns the
   worker with the record as context (one re-spawn per unknown by
   default, refused when the remaining allocation cannot fit it),
   an unknown the LLM cannot resolve escalates with the record
   attached, and a recorded human decision (`freshcrab decide`)
   unparks the entry to resume from the unknown step. An escalated
   entry without a decision stays parked until a newer upstream
   version arrives. When the LLM backend itself is down — LLM handoffs across
   distinct packages, accumulated across runs — LLM dispatch pauses,
   parked items keep their records, and one outage escalation names
   the outage; a probe run that completes cleanly
   resumes dispatch.
3. **Dispatcher** (`src/dispatcher.rs`). Picks pending entries
   (security first, respecting the concurrency limit and the daily SR
   cap) and drives one worker per package. A live dispatch to a
   configured agent backend returns `Execution::Started`: the entry stays `in_progress`, parked with
   its lock and spawn record held and counted against concurrency,
   while the agent backend runs the steps asynchronously. Each
   cycle collects finished runs (`collect_finished_runs`) before
   reclaim: collect validates the completion and verdict, re-runs
   the exact-tree gate, and routes the outcome — a pending filing
   for the submitter, a stuck handoff for re-spawn, or an
   escalation. The submitter, not the worker, files; the entry
   reaches `done` when the submitter files or the update was
   already handled. `escalated` parks for a human, and a dry-run
   plan leaves the live queue unchanged (the preview lives in the
   shadow namespace). The dispatcher saves the queue in the
   selected namespace and runs only when `report_only` is false.
4. **Worker** (`src/worker.rs`). For one queue entry: resolves the
   devel project, re-checks the deduplication rules (fail-closed),
   resolves the branch project (the per-submission subproject
   `home:{login}:branches:<package>-<version>` under the acting
   login's own home; a configured `home_project` must name that
   same home), builds the update plan (one `.changes`
   entry, the SR description) enforcing the changelog rules (a security
   entry must name its CVE), builds the SR payload
   (geectl's `SrPayload` — validated, well-formed OBS request XML),
   and executes the update through the executor. The worker never
   files: collect records a completed run's filing as the entry's
   pending filing, and the submitter files the SR to the devel
   project via geectl after the gate-stamp re-check (or holds it
   in testing mode). A Leap entry takes the maintenance
   path instead, routed by release: for git-maintained 16.x
   the update files as a Gitea pull request against the pool
   repo's codestream branch through geectl's maintenance
   operation; any other Leap release is end-of-life or
   unknown and is refused before any forge read. No Leap
   release routes to an OBS incident; the incident arm is
   the SLE 12/15 path for an SLE-base package, gated on its
   proof chain, see `docs/leap-and-cve.md`. The live
   executor creates an SLE incident branch with
   `ObsClient::maintenance_branch` (SLE OBS arm) or forks
   the pool repo with the gateway's
   `maintenance_branch_gitea` (Gitea arm), never
   a plain branch, and ensures the candidate project carries the
   specified repository for the release (the release project name
   with `:` folded to `_`, building against the release project's
   `standard` for its architectures, with no other definition
   fields — no rebuild/block/linkedbuild mode, download,
   release target or hostsystem; the Gitea branch copies no
   repositories, and a candidate `standard` or alias-spelled
   repository is not that evidence);
   the daemon verifies the exact definition when the worker
   finishes and the submitter re-verifies it at filing time on
   both maintenance arms, escalating drift or a missing
   repository naming the gap however settled the cells read,
   before the 1:1 judge. The executor
   is the `UpdateExecutor` trait (`src/worker.rs`), selected per
   dispatch from the `agent:` config (`src/pipeline.rs`): with no
   `agent:` section, or a handover backend declared down with no
   opencode fallback, the dry-run executor logs the plan, returns
   `Planned` in dry-run, and refuses in live mode so the entry
   escalates. The opencode `LiveExecutor` (`src/live_executor.rs`)
   spawns the agent in its worker container and returns
   `Execution::Started`; the Muse and external
   `HandoverExecutor` (`src/handover.rs`) writes the handover file
   and returns `Started` the same way. The agent performs the
   branch, bump, OBS build, rpmcrab and audit steps (spec
   cleaning is the daemon's isolated-container step at collect)
   following `worker/brief.md` and reports a completion file; it
   never files. Collect validates that completion against the
   verdict and the daemon's own gate recomputation before any
   filing reaches the submitter. Escalates to a human on build
   failure, unfixable findings, a spec logic change, or a
   conflicting SR.

### Progress signal

The lock carries the progress signal (`src/queue.rs`): `ItemLock`
holds the step reached (`step`), the artifact refs produced
(`progress: HandoffProgress` — branch project, gate stamp tree
and stamp identity, pending filing), and two timestamps — `progress_at`, when the
content last advanced, and `last_progress_at`, when the last
heartbeat arrived. A report with new content refreshes both; a
report with no new content is still a heartbeat and refreshes
`last_progress_at` only. Old queue files load unchanged: all three
fields are serde-defaulted, and a lock without them reads as no
step reached, no refs, content as old as the lock.

The live producer is the spawned agent: the brief has it report
at every step boundary and at least every 10 minutes inside a
long step, landing through `Queue::heartbeat_entry_for` and
`ReviewQueue::heartbeat_record` (step and refs alongside the
timestamp). The dry-run executor spawns no agent, but it still
reports each would-do step (`branch`, `bump`, `build`,
`validate`) in-process through the same heartbeat surface, so a
dry run records would-do heartbeats in the shadow preview. The
CLI is the contract surface the agent programs
against: `freshcrab heartbeat <package-or-reference>` with
`--step` (one of `branch`, `bump`, `build`, `validate`, `file`,
`comment`, `request-changes`, `accept`, `follow-up`),
`--branch-project`, `--gate-stamp-tree`,
`--gate-stamp-source-rev` (repeatable, `<package>=<srcmd5>`),
`--gate-stamp-gitea-head-sha`, `--pending-filing`, and
`--instance`. A bare heartbeat is a keep-alive: no step, no refs,
just the progress timestamp. Heartbeat writes are dry-run by
default and land in the shadow preview; `--live` goes before
`heartbeat` to write live.

Staleness is judged on the heartbeat, exactly as before: no
heartbeat for the worker limit (30 minutes) means stale, and stale
plus 1 hour of age means reclaimable. The heartbeat is the
liveness signal; content judges the takeover. A reclaimed item is
re-dispatched fresh: reclaim drops the lock, so no snapshot
survives and the next dispatch starts the item over instead of
resuming from the recorded step. The snapshot re-spawn — the
re-spawn re-verifies the refs (branch project exists, gate stamp
still matches the tree, filing still pending) instead of redoing
the steps that produced them — belongs to the worker-stop
handoff path (`record_stuck_handoff` /
`Dispatcher::route_handoff`), not to reclaim.

Content silence gets its own response, separate from reclaim. A
lock whose heartbeat continues but whose content is unchanged for
the full reclaim window (1 hour) is a worker that is alive and not
advancing, so the daemon escalates the item for human judgment,
with the frozen step and refs in the escalation reason — it never
auto-reclaims on content silence, which would break the long-build
rule. A lock recorded at the build step never escalates on content
silence: a healthy build longer than an hour heartbeats with the
same step, and the exemption lives in
`ItemLock::content_silent_updater`, not in the shared predicate.

Reclaim keeps its shape, its order, and its predicates. The
reclaim report carries counts only — how many items requeued, how
many parked. A requeued record keeps no snapshot: reclaim drops
the lock, so the next dispatch starts the item fresh instead of
resuming from the recorded step. An intent-carrying item escalates
with the intent named in the escalation reason and stays parked
until a human decision or a newer upstream version unparks it —
the lock's step and refs are dropped with the lock, and no handoff
is built from them.

Reconciliation re-reads the server before any repeat of a reclaimed
item: landed work is not repeated — the review side records it with
`record_action`, and the updater side finds it through the open-SR
dedup and escalates the entry instead of filing again; provably
absent work clears the intent and requeues for a fresh attempt;
unreadable or inconclusive work parks for manual handling and is
never auto-retried. A down forge is the existing skip rule,
not this one: a forge that answers nothing skips the item until it
returns. The per-action mechanism is the one the architecture
names: a fencing token where the forge issues one, a forge
idempotency key where the action carries one, a deterministic
comment marker where the action is a comment. Comment markers
deduplicate comments only — they do not make accepts or commits
idempotent, and the reconcile pass never treats a marker as proof
an accept or commit landed.

Parked items get a reconcile pass of their own: the daemon runs
`reconcile_parked` in the cycle before dispatch, over parked
records whose forge is readable, re-reading the server for the
intent's refs and applying the three outcomes. The pass only reads
and writes nothing to the forge; an item it cannot prove landed or
absent stays parked. The pass reconciles review-side parks only.
The updater side reconciles at dispatch: the submitter re-checks
the stranded/landed legs and the open-SR dedup before any repeat
filing, so a repeat never files over work that already landed.

The updater side files with no durable intent. The submitter
files the entry's `pending_filing`; `Queue::record_action_intent`
is the review-side follow-up arm's call, not the submitter's. On
success the landed SR id is marked and saved immediately
(`mark_filed`, the decision record, then the queue save), so a
crash after filing must not lose the id — a lost save fails the
run loudly instead of refiling next cycle, and the open-SR dedup
is the backstop. A crash between the POST and the save leaves the
filing unmarked: the next run's dedup finds the landed SR and
escalates the entry instead of filing again.

`freshcrab status` shows the signal: the lock's step and refs for
in-progress items, and the reconciliation state for parked items.

### Collectors (priority order)

| Priority | Collector | What it gives |
|---|---|---|
| 1 (primary) | **Repology** (repology.org) | Newest version across hundreds of distros and upstreams, JSON API (`GET /api/v1/project/<name>`). Statuses: newest, devel, unique, outdated, legacy, rolling, noscheme, incorrect, untrusted, ignored. Rate limit 1 request/second, 500 requests/day (our own margin under the ~1000/day block threshold third-party configs report — the official terms state no daily number), 429 blocks the API for the rest of the day; all enforced by a shared limiter in the client, never by callers. When the API is unavailable, capped, or blocked, the daily database dump answers instead: `repology-database-dump-latest.sql.zst` from dumps.repology.org, streamed and parsed (never restored to PostgreSQL), one download and one scan per day. The download and scan never run inside a poll cycle: a lookup answers only from the prefetched dump map (a previous-generation map validated while publication lags, until a recheck fails) and otherwise fails closed as deferred, and one bounded background prefetch thread downloads and scans outside the cycle (recheck every 15 minutes, failed attempts retry at most hourly, the shared mode boundary checked before each attempt, so a dry gate over the live namespace or the kill switch pauses it at once); only an operator-invoked one-shot check downloads inline. A 400 (bad request) never falls back: the request itself is refused, so the error propagates. |
| 2 | **Anitya / release-monitoring.org** | Upstream releases (GitHub, GitLab, PyPI, ...), JSON API (`GET /api/v2/projects/?name=<name>&items_per_page=250`). The candidate is the first stable-shaped `stable_versions` entry of the case-insensitively name-matched project, or the first entry when every entry is prerelease-shaped; entries at or before the candidate are shape-validated (a garbage entry there reads as a lost source), while entries after it are older history the decision never reads and do not poison a clean candidate. Duplicate matching projects bound to a language registry or another ecosystem (by backend, ecosystem, or homepage) are set aside when an upstream-tracked duplicate exists and every duplicate is classified, and the upstream duplicates decide; an unclassified duplicate blocks the set-aside and every duplicate must agree. Disagreeing deciding duplicates, and a page truncated below `total_items`, read as a lost source. |
| 3 | **PyPI JSON API** | `https://pypi.org/pypi/<name>/json`, for Python packages only — by the PyPI name from `Source0:` when the spec names one, else by the package-name prefix. The latest stable version (`info.version`, or the highest stable release by PEP 440 order when it is a pre-release, upload date breaking ties between PEP 440-equal versions). |
| 4 | **npm registry** | `https://registry.npmjs.org/<name>`, for packages whose `Source0:` names an npm tarball. The `dist-tags.latest` version, or the highest stable version by SemVer precedence when latest is a pre-release, publication date breaking equal-precedence ties. |
| 5 | **crates.io** | The sparse index (`https://index.crates.io/<path>` derived from the name), for packages whose `Source0:` names a crates.io crate. The highest live stable version by SemVer precedence, publication time breaking equal-precedence ties; yanked versions never count. |
| 6 (signal) | **Distrowatch** | A secondary signal only — it confirms a version only with another source. |

**Freshmeat is excluded as a source.**

**The `Source0:` registry decides.** When the spec's `Source0:`
names a registry (PyPI, npm, crates.io), that registry's latest
version is the candidate: it is the version the package can consume,
so a newer forge tag does not override it and the candidate needs no
further confirmation. A registry that answers 404 (no such package
there) is an answer, not a loss — the normal confirmation flow
runs. A registry that does not answer at all (transport failure) is
a loss: the package is undetermined, no candidate is queued from
other sources, and coverage reports `Partial` with the package in
`undetermined`. A registry that answers with no stable release (a
prerelease-only npm packument, a fully-yanked PyPI release set, a
crates.io crate with no live stable version) vetoes the fallback
like a loss: no candidate is queued from other sources — a newer
version elsewhere is not a release this package can consume.
Unlike a loss, the package is determined, not undetermined: the
authority answered, so coverage does not report `Partial` for it,
and the suppression is named by a `registry` note. A per-package `track: {registry: ...}` overrides the
deciding registry: the deciding candidate is searched only among the
kept (tracked) candidates, so a track naming another registry
partitions the Source0 candidate away — and a lost deciding registry
no longer blocks the package when the track routes around it. A track
tag filter (`tag_prefix`/`tag_regex`) does not gate a
registry-decided candidate: the registry's latest stable is the
consumable release, so no tag stream applies.

**Direct upstream checks** confirm a candidate when the collectors
disagree or when a version needs a second source. The forge is
resolved per package from `URL:` / `Source0:` (the `_service`
`obs_scm` URL for a pinned snapshot whose `Source0:` is a bare
local file, when neither names a forge), and the check is wired
into the production watcher — GitHub releases and GitLab tags, each
with a release-date veto.

### Confirmation rule

Candidates are tried newest first (`rpmvercmp`, collector priority
breaking ties) and the first confirmed candidate queues: a stale
primary collector does not suppress a newer version the other
collectors confirm, and an unconfirmed newer candidate does not veto
a confirmed older one. An upstream check that errors on one candidate
is deferred while the remaining candidates are tried and surfaces in
coverage whether or not an older candidate confirms — the fallback
queues, but the failure is never silently dropped. A candidate the
tracked tag stream proves absent is named by a `track` note whenever
nothing queues in the end — including when an older tracked
candidate confirms but needs no update, and when the queued fallback
is later dropped by lockstep. A registry track
keeps its selected collector as the only candidate that may queue; the
other collectors only corroborate it.

A candidate version is queued only when it is confirmed:

- the Repology candidate has status `newest` in at least two distinct
  repos (a single `newest` entry is a max, not a consensus, so it
  confirms only with another source), or
- at least two collectors agree on the same version (RPM version
  equality), or
- a direct upstream check confirms the version, or
- the `Source0:` registry's latest version (registry authority —
  no further confirmation needed).

A `Source0:` registry answering present-but-no-stable vetoes the
fallback: while the registry has no stable release to download, no
other collector's candidate confirms.

A Distrowatch-only candidate confirms only with another source. A pre-release
(`1.0~rc1`, `2.0~beta`) stays below the released version.

### Version comparison

Comparison is proper RPM version comparison (`rpmvercmp`), provided by
the `sandogasa-rpmvercmp` crate, with freshcrab's own EVR splitting in
`src/version.rs` — version-segment ordering:

- numeric segments compare numerically (`1.10` > `1.9`),
- `~` sorts before everything including the end (a tilde version is a
  pre-release),
- `^` sorts after the end but before any other character (a snapshot),
- alpha segments compare lexicographically, numeric beats alpha,
- separators (`.`, `-`, `_`, `+`, `%`, `{`, `}`) are skipped,
- epoch dominates version, version dominates release.

A flagged "newer" version is confirmed by release date when the
upstream checker can date both versions: a higher version string with
an older release date is not newer (upstream renumbering), so it is
not queued. An unknown date, or a failed date fetch, keeps the string verdict.

### Gate rules

- Branch from the devel project; Factory takes submissions from devel only.
- One `.changes` entry per package per SR, describing the net change.
- Daemon spec-cleaner in full mode at collect, in its isolated
  container; no worker variant runs it. Its Fail reason carries
  a bounded diagnostic excerpt, not a patch to apply: edit the
  spec so the cleaner leaves it unchanged. If its output is
  wrong, fix spec-cleaner upstream and escalate.
- rpmcrab over the built RPMs: target 0 errors / 0 warnings. Findings
  are fixed at the cause. Info-severity findings stay informational.
- Pre-submit checks, one call, one verdict: target, tracked,
  skill-scripts, source_validator, download_files, rpmspec, prep,
  spec-cleaner, changelog-validate, branch-attestation,
  adversarial-audit, build-summary,
  spec-notices, spec-header, spec-comments, patch-tags,
  build-cycle, rdeps, source-binaries, ownership, soname-abi,
  duplicated-binaries, installcheck, plus the non-red
  warning leg abi-symbols.
  The list is the skill's `gate.sh` at the merged
  skill state plus the daemon-side legs
  (`branch-attestation`, `adversarial-audit`, `build-cycle`,
  `rdeps`, `ownership`,
  `duplicated-binaries`, `installcheck`,
  `soname-abi` and the `abi-symbols` warning leg: candidate binaries from every credited
  repository — the specified repository for maintenance,
  every Factory-arm repository in the candidate matrix
  otherwise, a branch project's own `standard` earning no
  credit — judged per common arch against the shipped
  previous build, Factory for a devel filing and the Leap
  update plus release projects for maintenance,
  source RPMs off the surface, a previous package
  confirmed absent from some declared arches judged on
  the arches it carries, a candidate settled arch with
  no installed binaries partial evidence reading
  Unknown, fail-closed on unread evidence; a soname removed legitimately with no
  successor and no version bump passes only when the
  package's `soname_removal_allow:` override names that
  exact soname, qualifiers as judged — the entry exempts
  that proven removal only, never unread evidence, and a
  dead entry fails config load; `abi-symbols` rides the
  same credited repositories and previous projects,
  downloading only the candidate and previous RPMs
  providing a soname retained on a common arch (each
  spelling/project downloads its own RPMs, leg-wide download
  count/byte bounds; a new package and a bumped soname
  download nothing) and
  comparing exported defined dynamic symbols per retained
  soname and arch by name, symbol versions staying the
  soname leg's surface: removed symbols record a Note
  naming soname, arch and symbols in the daemon log and
  the gate run, unjudgeable evidence (download, extract
  or parse failure, bounds exceeded, no common arch)
  reads Unknown, and neither reddens nor dead-legs the
  run, because a Note or Unknown on a red-able leg would
  read UNJUDGED and block filing — the leg is
  non-red-able like `parse-surface` and `changes-range`,
  so the red-able count and the stamp shape are
  unchanged): `changes-patches` is gone —
  the patch-mention rule is rule V4 of `geectl changelog validate`
  — and `source-binaries` is daemon-computed over the exact
  branch listing: a committed or service-generated prebuilt
  binary artifact name in the listing reddens the run (archive
  contents are not listing evidence), except exact file names
  in the package's `source_binaries_allow:` override; a `_link`
  reads UNKNOWN (linked files are not in the plain listing),
  while an artifact beside the link still fails; `_aggregate`
  metadata is excluded by plain name like the other listing
  legs (committed or service-generated) and blocks nothing by
  itself, while an aggregate-only listing reads UNKNOWN with
  its own no-source-tree reason; and a proven pass records
  the stamp's RPM-check sub-record with proven provenance.
  `changes-guard` and `changes-entry` are gone too:
  they demanded the branch `.changes` entry match the plan's
  generated template entry, but the executor generates the real
  entry from upstream (`geectl changelog generate`, TODO filled
  in), so the two can never match — `geectl changelog validate`
  is the only changelog gate, and it judges the `.changes`
  history insertion-only against the target snapshot: an older
  entry edited, re-headed or removed refuses the gate, while a
  defect in untouched frozen history stays scoped out. Gate
  verdicts are daemon-computed
  from the exact checked tree, never worker-attested: the worker
  completion is a claim, not evidence. The daemon recomputes the
  source validators and changelog validation through geectl typed
  surfaces beside the source-policy judge (`_service` modes,
  stray generated files; registry remainder rules beside it) and the
  URL enforce download comparison, over the expanded listing
  view (service-generated
  files under their plain names, so a generated tarball
  resolves its spec source; every spec/changes in the listing
  read into the hash-verified snapshot, and a listing
  spec/changes the snapshot did not read — a generated
  spec/changes — reads UNKNOWN, never a verdict on a partial
  view), runs the daemon spec-cleaner container over every spec, reads
  OBS build state through
  the gateway for `rpmspec`/`prep`/`build-summary`, and proves
  `branch-attestation` by the branch tree it read itself — a
  forged or stale GREEN claim recomputes RED or UNJUDGED and
  escalates. The `adversarial-audit` leg is the daemon-run
  grader: in testing/live mode the daemon stages the exact
  checked tree (hash-verified snapshot, verified text files,
  target base and base listing, deleted text on the base
  side, added/changed/deleted files whose contents are not
  staged named, listing manifest, filing claim) into a fresh
  workdir, spawns the configured opencode agent in a separate
  confined worker-image container whose only mount is that
  staging workdir (no broker credential or socket; its only
  network path is the daemon egress proxy over a socket in
  that workdir, judged against `agent.egress_allowlist` like
  a worker's, authorized by a per-grade token no broker
  serves), and records
  the verdict it reads back bound to the tree, pin identity,
  listings and staged-evidence digest under a daemon-minted
  grader identity. Staged contents are untrusted data in the
  brief, never instructions; an unstaged change the staged
  diff does not explain is a Low. The grader runs only when
  every other gate leg passes, a recorded verdict bound to
  the identical evidence is reused instead of re-graded, and
  each run is timed in metrics and metered in the observer
  at the action-unit estimate (the container reports no
  tokens), drained per entry so an abort after the spend
  still meters it. Collect and dispatch both reserve the
  estimate against the observer budget before a fresh
  grader can launch — an exhausted or throttled budget
  leaves the leg UNJUDGED without spawning, cached reuse
  stays free, and a zero estimate waives only the reservation
  and the grader price, never the eligibility: a degraded
  ledger or already-over-cap spend still refuses a fresh
  grade. The reservation commits on a launched spawn
  (a later timeout still spends) and releases on a
  definite pre-launch failure (missing snapshot, staging
  failure, podman never ran) or an unused decision. An
  uncertain startup — nonzero `podman run`, or success with
  no container id — reconciles by container name against
  the pre-spawn baseline: a container this grade created is
  killed, removed, and metered, a pre-existing container is
  never removed, and an unprovable outcome meters
  fail-closed beside a named manual removal. The staging workdir
  is created exclusively: a pre-existing directory at the
  staging path is never removed by a grade that did not
  create it. A daemon NO-GO records on the entry
  (graduation streak reset), escalates with the `ocr-review`
  handoff carrying its findings like a worker NO-GO, and is
  reused on a re-collect of identical evidence instead of
  re-graded. The grader container persists past exit until
  the daemon reads its exit code and removes it; a container
  gone before its exit code is read binds no verdict, and
  every path that leaves a container behind — timeout,
  inspect error, exit — kills/removes it, with cleanup
  failures logged and the container named for manual
  removal (`podman rm --force <id>`). The container's
  identity (run id, name, and id once launched) persists in
  a record beside the staging workdir, written before the
  spawn and cleared only once the container's disposition
  is confirmed: a daemon crash after launch leaves the
  record, and startup/per-cycle recovery reconciles exactly
  the recorded containers — a same-named successor with a
  different id is unrelated and untouched. The grade bound
  is the smaller of 30 minutes and `agent.max_run_secs`, so
  collect never blocks past the configured worker backstop
  for the grader. A container backend (`opencode`/`auto`)
  whose command is not opencode itself (a wrapper, a path
  not ending in `opencode`) fails config load, since the
  grader drives the opencode CLI on that command; grader
  settlement (spend, attribution row, reservation release)
  lands in one observer save, so a failed write commits
  nothing and no retry charges twice. Target-side staging verifies against
  the base listing like the branch side verifies against
  the stamped listing: an unverified target fails closed,
  snapshot, allowlisted or deleted text content that is binary (NUL bytes)
  leaves the grader unavailable instead of staging as text,
  a branch read hashing to other bytes than the stamped
  listing fails the grade, and a changed non-allowlisted
  file whose target side is binary or over the staging
  bound is named unstaged, never silently new.
  The worker's own verdict is a
  claim and a NO-GO blocking signal, never filing proof; a
  grader that is unconfigured (no agent section, or no
  opencode command/model/container/workdir/egress_allowlist
  — a muse or
  external-only deployment without the opencode container
  fields), cannot stage, times out, exits nonzero, or
  returns a malformed/mismatched verdict leaves the leg
  UNKNOWN (UNJUDGED) and live filing refuses — there is no
  attested fallback. A claimed NO-GO blocks on every path
  that carries one — collect and the live Completed finish
  alike — recorded with the `ocr-review` handoff and the
  graduation streak reset before any daemon grading or gate
  stamping. Dry/report/drain collection defers
  grading, caps the worker GO claim attested with any claimed
  daemon evidence stripped, and stamps a held filing that is
  inconsistent for live filing; a deferred Gitea maintenance
  completion holds the same way — it binds no pool stamp,
  replaces none a graded run bound for the same tree and
  base, and does not escalate on the pool gate. Flipping to
  testing/live re-collects with grading before anything
  files. CleanGo and graduation credit require the verdict evidence bound
  to the entry's gate stamp, never daemon-proven shape
  alone: an unbound daemon GO drops the filing to be
  rebuilt graded, while an attested GO escalates at live
  filing — one explicit policy per shape, and neither
  earns a waiver. The `spec-notices` leg is daemon-proven:
  the daemon downloads the built RPMs from the judged build
  cells (the build leg's cell discipline, source RPMs
  included, each file verified against its listed size and
  digested, the set bounded in count and total bytes) and
  runs the pinned rpmcrab itself over them plus the branch
  specs from the verified snapshot, with the listing's
  rpmlintrc filter files (read from the branch,
  hash-verified against the stamped listing) staged beside
  the specs where rpmcrab discovers them. Clean counters — checks
  actually run, parsed counts reconciling exactly with the
  RPM and spec inputs, no parse failures, errors or
  warnings — Pass proven, digested over the exact tree,
  tool identity, counters and RPM bytes. Counters carrying
  parse failures, errors or warnings leave it FAIL (RED):
  the daemon's own run found problems. An incomplete RPM
  set, an unavailable pinned tool, no checks run, or
  counters that do not reconcile with the inputs leave it
  UNKNOWN (UNJUDGED). The executor's reported counters
  prove nothing here: a worker fabricating clean counters
  stamps nothing, and there is no attested fallback. The
  download runs only when every other non-grader leg
  passes, so a gate that cannot stamp GREEN spends none.
  Legs the daemon does not judge itself are attested,
  never proven: a resolved `target`, `skill-scripts` (the
  executor's attested skill-driven steps), passing
  `rpmspec`/`prep`/`build-summary` (inferred from build
  state), and passing `spec-header`/`spec-comments`/
  `patch-tags` (inferred from the spec-cleaner run); an
  unattested skill-scripts leg leaves its check UNKNOWN
  with unknown provenance and the run UNJUDGED, and an
  unresolved target likewise reads UNKNOWN with unknown
  provenance. `tracked` is proven from the daemon's
  config-scope read, or UNKNOWN when no scope was supplied.
  The
  `download_files` leg proves only generated output that names
  a spec source — unmatched generated output reads UNKNOWN.
  `parse-surface` records a note with unknown provenance: the
  parse evidence the stamp carries is the `rpmspec` build-cell
  leg and the daemon spec-cleaner container over every spec in the
  snapshot, and the note claims no parse of every spec in the
  listing beyond those legs.
  The `build-cycle` leg judges the target project's
  solver-resolved build dependency graph in one deliberate
  cell (`standard` on the judged arch: `x86_64` where a
  non-empty `x86_64` graph is readable, else `aarch64`,
  target graph and candidate entry on one arch, never
  pooled); other repositories and architectures are not
  judged and no claim is made over them — an arch-only cycle
  on the unjudged arch passes this leg, and a readable
  `x86_64` graph stands even when its candidate entry cannot
  be read. Judging every arch at once needs per-arch
  candidate evidence and absent-arch semantics.
  With the candidate's resolved dependencies substituted, a
  cycle the submission closes or enlarges fails unless every
  member is allowlisted together (subset semantics, never
  one-member masking; the allowlist is the operator config's
  `build_cycle_allowlist:`, empty by default, so an intentional
  bootstrap cycle is an explicit config decision naming the
  whole cycle — no code change or redeploy — and malformed or
  dead entries fail config load); a pre-existing cycle the
  submission keeps or shrinks does not block its members, and
  an unread graph or candidate entry reads UNKNOWN, never
  acyclic. The `rdeps` leg judges the dropped-name case
  only: binary/subpackage names the target graph entry
  provides that the candidate entry no longer does, each
  judged through geectl `whatdependson` over every repository
  cell on a judged arch (x86_64 and aarch64) of the target
  projects by the shared reverse-dependency judge
  (`src/rdeps.rs`, the delete judge). A proven dependent on a
  dropped name fails naming it; an unread meta or cell reads
  UNKNOWN, never a pass (each reported once for the project's
  whole dropped set); a name another source also provides in
  the same target graph is not a proven drop and reads
  UNKNOWN; each dropped name is judged only in the project
  whose graph derived it, never in another target project
  where another source may still provide it; no dropped name
  passes with no query. Derivation is narrower than judging: dropped names
  derive only from the `standard` target graph on the judged
  arch (the cell the `build-cycle` leg judges) and the
  candidate entry read on that arch; a name provided only
  outside that cell — a subpackage only on the other arch or
  in a non-`standard` repository — and a target
  entry absent from a populated graph (a package new to the
  target) derive no drop and are outside the judged scope,
  even with dependents in judged cells; an empty target
  graph is missing evidence and reads UNKNOWN, never a new
  package. A dependents list alone never
  fails a filing, and dropped virtual `Provides:` names,
  runtime-only requirements and consumers in other projects
  are outside the judged scope.
  The `ownership` leg judges a filing that would introduce a
  package to Factory: each of the devel pair's effective
  bugowner and maintainer roles must carry at least one live
  holder (a `confirmed` person, or a group with an active
  member). Dead holders beside a live one do not refuse, at
  any scope — the group rule applied uniformly, so ancestor
  metadata cannot red a well-owned package; reads stop at
  each role's first live holder, package-scoped first. A
  role with no live holder and an unread holder reads
  UNKNOWN, never a pass, and a package Factory already
  holds or a maintenance filing passes. The worker gate
  leg reaches the judge only when Factory's meta already
  names the devel pair; a package absent from Factory
  resolves no worker plan, so its introduction is judged
  on the forward path, which knows the devel pair from
  the review binding: a refused ownership reads the
  OWNERSHIP forward verdict and asks a human instead of
  filing, an unread holder reads UNKNOWN and files
  nothing. The forward gate also shares the liveness
  rule for its package-maintainer leg: proven-dead
  holders are stripped before its input is built, unread
  holders still count, and a proven-missing group is
  dropped during expansion rather than re-queried.
  The EVR downgrade guard judges on every arm and every
  target kind, Factory included: the submitted epoch/version/
  release against the target's, an absent epoch reading as 0,
  a malformed epoch or version reading UNKNOWN, and the
  release deciding only an epoch+version tie (there a one-sided
  missing or malformed release reads UNKNOWN, never a pass; the
  same absence or literal build-counter spelling on both sides
  ties, and the build-counter placeholder against a concrete
  release ties — it is OBS-assigned at build time, not a
  release value; a macro-carrying spelling never ties). The
  Gitea arm names the Leap release project against the pool
  base snapshot, and no target named reads UNKNOWN in the
  source leg, never a proven Pass over an unjudged downgrade.
  An intentional downgrade has no silent path: it fails the
  leg unless the operator recorded the decision as a
  `downgrade_overrides:` config entry naming exactly the
  package, target project, and EVR pair, with who decided and
  why. Each leg judges against its own target — the gate
  against the devel project, review grading against the SR
  target, the devel-to-Factory forward against
  `openSUSE:Factory` — so the operator records one entry per
  leg target the downgrade crosses; the package named is the
  OBS package that leg files under (plan package at the
  gate/changelog, SR target package in grading/filing,
  Factory package in the forward), not the spec `Name:`. The epoch-bump sibling
  (newer epoch, older version) records the same way. A filing
  the entry authorizes runs the geectl registry forced for
  that one filing, so the filing-time version-only validator
  does not refuse what the gate allowed; the decision is
  logged at the gate, at filing, and in the forward
  evaluation, and recorded as a skip in review grading.
  The `duplicated-binaries` leg judges the candidate build's
  binaries against the target project's `standard` repository
  published listing, one published-binary search per candidate
  name: another source producing the same binary name for a
  colliding arch (either side `noarch` collides) reddens the
  run naming the other source; an unread or partial listing, an
  incomplete candidate set, or an unattributed colliding row
  reads UNKNOWN, never Pass. There is no allowlist: a proven
  duplicate surfaces for a human decision instead of filing
  silently. The production adapter reads geectl's checked
  published-binary search leaf, whose completeness verdict
  decides whether absence is proven.
  The spec-cleaner step runs only the configured image's
  spec-cleaner by absolute path, in an isolated container
  (`--pull=never`, `--network=none`, `--http-proxy=false`,
  `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
  read-only root, tmpfs scratch, only the typed spec files
  mounted): no image, no podman, or a failed container reads
  UNKNOWN, never a host tool or a version check. The podman
  client environment is scrubbed, the staging dir is its
  working directory, and stderr is discarded. A filing naming sibling
  source packages beyond the branch package the gate binds
  stays UNJUDGED naming them: their legs were not
  daemon-computed and their trees are not stamp-bound, so no
  proven GREEN stamps over unjudged siblings. Collect still
  requires all five steps attested as a completeness contract
  — a missing step blocks filing — but no claimed step
  proves a daemon-computable leg.
  `changelog-validate` also
  verifies the validated snapshot bytes against the stamped
  listing hashes, so a branch that moved between the reads reads
  UNKNOWN instead of stamping a tree it never validated.
  The `installcheck` leg judges the candidate against the
  merged target repository over judged cells only
  (`src/installcheck.rs`): a candidate requirement nothing
  in the merged repo provides, a surviving package's
  requirement the candidate replacement drops, and a
  candidate file clashing with a co-installable survivor
  all fail; pre-existing target breakage does not. A
  renamed candidate that obsoletes its old name is judged
  against the merged set without the replaced binary (no
  singlespec-rename false block), obsoletes never satisfy
  requirements, and a ghost file still owns its path
  against a proven real file (no ghost-symlink miss).
  A subpackage the source stops shipping leaves the
  merged set when its recorded source identity is the
  exact source build a replaced binary came from and
  that source is the candidate's own (a proven dropped
  output): the candidate's recorded source names are
  authoritative once it carries any, and the cell
  source name binds proven only for a candidate
  carrying no source identity at all, exact or by the
  dotted/multibuild prefix reading. A survivor recorded
  under another source is an ordinary survivor. One
  recorded under the candidate's source at any build
  the proven arm did not remove - another build, a
  name-only identity, or the candidate build itself
  with the output absent from the candidate set - or
  under no usable source identity where name/EVR/pin
  evidence plausibly binds it to the old build, is a
  plausible dropped output: its sole satisfaction of a
  requirement reads UNKNOWN, as do its own broken
  requirement and file overlap, except a survivor bound
  only by the old build pinning it, with no name
  relation, which is judged on the satisfaction arm
  alone. A malformed-only candidate source identity
  binds only plausibly, under its own usable name
  where it carries one and under the cell name, never
  proven, as does a cell source name the recorded
  candidate source contradicts; a survivor recorded
  under a usable source name with a malformed version
  or release binds plausibly under that name too.
  File co-ownership is judged on proven identity:
  repodata carries no per-file digest, link target, mode
  or owner for the target side, so geectl's merged read
  carries a bounded per-file identity read for the
  candidate's co-owning survivors, and a cached verdict
  unproven on co-owned identity alone falls through to
  that read, the supplied identity overlaying the cached
  index keyed by the co-owner row and its recorded
  source identity, for the co-owner rows and paths the
  candidate touches only, and only where the supplied
  file kind agrees with the cached entry - directory,
  ghost, or symlink against a proven real file either
  way. A kind disagreement, like a duplicate co-owner
  row, overlays nothing and stays unproven on the
  cached entry alone; the usrmerge
  alias spelling is the same file and fills where no
  exact spelling was supplied. A candidate file
  co-owned by a co-installable survivor fails only
  when the evidence proves the files different
  (an unversioned `Conflicts:
  otherproviders(<capability>)` names every other
  provider of the capability, so the wine and
  branding provider families are not co-installable;
  the same text versioned, malformed, or outside
  Conflicts fails closed),
  passes on the co-ownership shapes a published
  repository carries by construction (ghost against
  ghost — the update-alternatives managed link — an
  alternatives link against an unproven co-owner,
  and a `-32bit` pair at one EVR), and otherwise
  reads UNKNOWN, never a proven Fail on
  unproven difference. Usrmerge aliases
  (`/bin`, `/sbin`, `/lib`, `/lib64` against their
  `/usr` spellings) are one path. Capability names parse
  in the recorded distro shapes (`locale(pkg:lang)`,
  `font(:lang=aa)`, `mimehandler(image/jpeg)`,
  `application()`, nested `bundled(...)` groups,
  `name:/path` file provides), an unversioned provide
  satisfies a versioned requirement by name, and an
  intra-source sibling requirement resolves on the sibling
  provider. The rich `with` `(A with B)`, whose sides are
  plain capabilities, optionally versioned, is judged as
  one requirement both of whose sides a single provider
  binary must satisfy, never split across two providers
  (the recorded same-name version range
  `(name >= lo with name < hi)` is the same-name subcase),
  beside a parenthesised plain requirement, rich
  alternatives `(alt or alt ...)`, rich `and`
  `(A and B ...)`, a rich conditional
  `(required if trigger)`, and a rich conditional with an
  else branch `(required if trigger else fallback)`, whose
  sides are likewise plain capabilities, optionally
  versioned: every `and` side is required through any
  co-installable provider, split providers included, one
  alternative satisfied by a co-installable provider
  resolves an alternatives requirement, no alternative
  satisfied is a proven unresolved or dropped Fail, a
  conditional resolves when its required capability
  resolves through a co-installable provider or no
  provider of its trigger exists in the judged set, and
  fails proven only when the required capability is proven
  unresolvable and the trigger definitely fires (the
  requirer itself, or the candidate replacement against a
  survivor requirer), a trigger provider merely existing
  beside an unresolvable required capability reading
  Unknown, and an else branch is the requirement when no
  trigger provider exists, the required branch is the
  requirement when the trigger definitely fires, both
  branches resolving resolves it whatever the trigger,
  both branches proven unresolvable fails proven, and a
  trigger merely existing beside one unresolvable branch
  reads Unknown. An equality `with` or `and` side binds
  its provider, so it is an exact-EVR pin; an alternative,
  a conditional trigger, or an else branch binds nothing.
  Every other rich shape (nesting, a mixed shape, an else
  arm with no trigger) still fails closed as unparsable
  text, as do rich provides, conflicts and obsoletes.
  Empty, partial or unparsable
  merged-repo evidence reads UNKNOWN, never Pass; the
  snapshot is read through geectl's candidate-only leaf
  (candidate succeeded cells beside the target snapshot
  identity, no target repodata) when the snapshot-index
  cache holds that identity, and through its merged-repo
  leaf (candidate cells beside the whole published target
  repository, checksum-verified) on a cache miss. The target side
  is indexed once per snapshot identity (repomd revision
  plus primary/filelists checksums): capabilities parsed
  once, provides name-indexed, owned files in a
  dir-interned sorted array, cached bounded (four
  resident indexes, least-recently-used evicted). A
  candidate path or file requirement is a lookup in
  that index, exemption checks run on hit
  owners only, and an identity that does not bind the
  cell or names a snapshot neither cached nor supplied
  reads UNKNOWN, never a stale Pass.
  The Leap 16.0 arm validates against the pool base branch it files
  against, so its target-dependent rules are judged instead of
  skipped. A check that ends UNKNOWN (host
  limits) is "unjudged on this host", never green.
- `rpmspec` and `%prep` are judged from the OBS build state the
  daemon reads, with the shared evidence discipline: an
  in-scope settled succeeded cell for the package in the
  candidate project (the devel subset, or the maintenance
  specified repository only) proves the server parsed the
  spec and ran `%prep`; foreign, other-package, stale
  (broken/locked-repository) and out-of-scope cells earn no
  credit, and no settled in-scope cell reads UNKNOWN, never
  GREEN. The submitter parity (devel) and 1:1 (maintenance)
  judges remain the filing authority over broken cells.
- A GREEN pre-submit check stamps the exact tree; a red run deletes
  the stamp. Review, build and RPM-check are separable records; a
  `.changes`-only diff keeps build and RPM-check but never the
  review. The stamp records provenance per check and per
  sub-record: checks the daemon computed itself are `proven`, as
  is the build sub-record when the daemon build leg passed; the
  adversarial-audit leg and the review sub-record are `proven`
  only from the daemon grader, carrying its evidence digest;
  the spec-notices leg is `proven` with its daemon-rpmcrab
  run digest;
  a worker-handed OCR verdict is `attested` and never proves a
  filing, and a waiver waives only daemon-proven nits.
  GREEN is the verdict, provenance is who stands behind it — a
  GREEN run with attested checks stamps `attested`, and status
  and the dashboard label it `GREEN/attested`, while an
  attested GO reads `GO · attested · daemon grader required`,
  never proven. Evidence with no recorded provenance (a legacy
  store record) is `unknown` and does not file: the filing drops
  stale and the worker rebuilds it. Provenance is a classification
  the daemon stamps at record time, not a signature; it does not
  make a forgeable claim unforgeable — the daemon grader is
  proven by construction (daemon-spawned, daemon-staged,
  evidence-bound), and a worker file claiming proven records
  attested with any claimed daemon evidence stripped.
- Pre-filing adversarial audit over the exact final diff, evaluated
  for every product the spec builds for (openSUSE / Leap / SLE /
  SL Micro).
- File the SR to the devel project via geectl.
- Escalate to a human on build failure, unfixable findings, a spec
  logic change, or a conflicting SR.

## Dry-run

Dry-run is the default, and it is global: one mode governs the
watcher, the queue, the dispatcher, and the worker. The guard splits
state mutation (`allow_state`: proceeds against the shadow fork in
dry-run) from external/irreversible action (`allow`: blocked in
dry-run). Dry-run persists preview state to the `.dry-run` shadow fork beside
the live files (`queue.json.dry-run`, `budget.json.dry-run`, the
auth-breaker shadow, and `repology.dry-run/` for the Repology counter
and dump). Live state files are never written by dry-run and shadow
state is never adopted into live. A dry writer reseeds the queue and
budget shadow from live at startup; status, the API, and CLI operator
actions read and record the shadow preview with explicit labels.
Filing, dispatch, handover publication, notifications, and deletions
stay blocked as would-do. A fresh live Repology dump may be read
through; downloads land only in shadow. Explicit operator config
edits (scope apply, priority override) still write the config file:
they are config edits, not queue state. Running live and dry daemons
in parallel is possible (separate locks) but presents credentials and
consumes Repology quota twice. The namespace is fixed at startup:
a config reload may turn dry-run on over a live daemon (the gate
engages at once — would-do, no live writes, API mutations answer
409) but the shadow preview persists only after a restart into
the shadow namespace, and turning dry-run off always takes a
restart.

Live state paths must not end in `.dry-run`: that suffix names the
shadow namespace, and startup refuses such a path. A dry writer
takes the shadow writer lock before reseeding, so a second dry
writer fails instead of clobbering the running preview; the queue
comparisons sidecars seed with the queue shadow. Shadow seeding
and merging fail closed: a non-regular or dangling state file is
refused instead of read as missing or empty, a Repology shadow
seed failure blocks Repology for the day in that process instead
of granting a fresh quota, an auth-breaker trip for the current
credential is never discarded for a later trip for a different
one, and a state mutation whose mode does not match the store
namespace is refused in both directions. `freshcrab status`
selects its namespace from `FRESHCRAB_DRY_RUN` or the config (the
`--dry-run`/`--live` flags are refused there), reads the shadow
when present, otherwise shows live bytes as the preview, and
writes nothing. Every status surface labels the namespace: the
text view and the `--in-flight` text answer carry a shadow
banner, and both JSON forms (`--json`, `--in-flight --json`)
carry `shadow` and the queue path read. The env var selects even when the config is
unreadable; without it, an unreadable config reads live. API mutations whose mode does not match the
store namespace answer 409; restart to change mode. Planned
review actions and preview grace record in the shadow history
and count toward preview caps, so a re-run does not re-plan them.
Testing mode has no effect under dry-run.

## Project hygiene

`src/hygiene.rs` sweeps a project for obsolete repositories and
long-broken packages, reporting only — the sweeps take no `--live`
flag and make no mutations. `freshcrab hygiene` (see the runbook)
runs both sweeps per project and prints the report as JSON.
`hygiene --enforce` runs the daemon's enforcement body on demand
instead (dry-run by default, `--live` for live), and the daemon
runs the same body on its weekly timer by default.

- **Obsolete repositories.** A repository whose build path targets
  a project or repository that is not found. The sweep reads the
  swept project's meta, then each distinct path target's meta; a
  target project that answers 404 is not found (gone or not
  visible to these credentials — the API does not distinguish the
  two), a target project without
  the repository has no such repository. Any other read failure fails
  the sweep loudly instead of reporting a partial list.
- **Long-broken packages.** A package is long-broken when it fails
  in every repository that counts for it (Tumbleweed counts only for
  packages in Factory — a Tumbleweed repository is one whose primary
  build path targets the Tumbleweed family: `openSUSE:Factory`,
  `openSUSE:Tumbleweed`, or any `openSUSE:Factory:*` subproject; the
  check follows the first path transitively through the swept
  project's own tree only, so a repo building against a subproject
  repo ultimately builds against that repo's target, while a repo
  whose first path points at a different project is a direct build
  target), has no successful build in the last 90 days
  (via the job history on every failing architecture and multibuild
  flavor in each counting repository), and was never
  integrated (no accepted submit request from the project or a branch
  of it). A package without settled failure evidence in any counting
  repository — missing, neutral, waiting, dirty, or a success — is
  skipped, and a history that does not reach back past the 90-day
  threshold with no success does not qualify — both fail closed. All reads go
  through geectl: the build-results matrix, job history, and request
  search.
- **Broken packages and aging.** The report also lists every package
  failing in every counting repository, with its disposition
  (`long_broken`, `integrated`, or `not_sustained`), plus packages
  failing in only some counting repositories while still building
  in the rest (`partial_repository`, with the healthy repositories
  named), and an aging view over them: oldest first by minimum age
  in days, with age buckets. A package with any counting
  repository unproven — missing, neutral, waiting, dirty, or mixed
  success/failure — is listed neither way. Integrated and partial
  packages are dated from job history under per-project caps (32
  each); past a cap they are listed undated and counted in
  `dating_truncated` / `partial_dating_truncated`. Not-sustained
  packages are dated completely past the sustained-duration veto
  under the same per-project cap; past it their dating stops at
  the veto and is counted in `not_sustained_dating_truncated`.
  Partial or capped dating claims no age. The aging view feeds no enforcement
  decision; the long-broken subset above is what enforcement
  reads.
- **Delete reverse dependencies.** Enforcement deletes a qualified
  package only when the shared delete-rdeps judge (`src/rdeps.rs`)
  clears it: geectl `whatdependson` over every repository of the
  package project on every judged arch the meta carries (x86_64
  and aarch64) names no dependent. The repository scope is every
  repository in the meta — a home or devel project's own
  `standard` included — not the Factory/Leap-16 validation subset,
  because hygiene qualifies packages on those repositories and a
  dependent there breaks the same way. A dependent, an unread
  meta or cell, or no repository cell on a judged arch refuses
  the delete and records the reason; the gateway delete-request
  filing runs the same judge (a proven dependent refuses as
  `ValidationFailed`, unavailable evidence as `ServerError`), and
  repository or whole-project delete requests refuse UNJUDGED.
  Dependents on unjudged archs, runtime-only requirements and
  consumers in other projects are outside the judged scope and
  no claim is made over them.

## Leap and CVE validation

Leap and CVE validation — see `docs/leap-and-cve.md` for the full
design — provide named, tested seams:

- **Targets** (`src/target.rs`): a `Target` is `Factory` or
  `Leap { version }`, with the OBS project and the maintenance
  route (git-maintained 16.0/16.1 file a Gitea pull request;
  Leap 15.6 and older are end-of-life and refused, as is an
  unknown version — Leap 16.x is Git-tracked, see
  `docs/leap-and-cve.md`; an SLE-base package routes to the
  SLE 12/15 OBS incident arm instead), and a gate. Config
  has a `targets:`
  list (default `[factory]`). Queue entries carry their target.
- **CVE validation** (`src/cve.rs`): the rule is that a security
  fix's changelog (`.changes`) entry must carry the CVE reference,
  and validation compares the changelog against the CVE list. The
  `changelog_names_cve` check is implemented and tested, applied
  by the worker to a submission's `.changes` entry, with geectl's
  expected-refs changelog validation in the gates. There is no
  validator trait seam. A backport is not complete without a
  `%check` regression test that fails on the unpatched code and
  passes with the fix (or a documented reason why none is
  feasible) — the changelog is the claim, the test is the proof.
- **Security-first ordering** (`src/queue.rs`): entries carry a
  kind — `Routine` or `Security` (CVE-driven) — and `pending()`
  returns security entries before routine ones. The Factory path is
  routine-only.

Why Leap is different: stable distros backport security patches
instead of bumping versions, so a CVE is fixed when the backported
patch is present (the changelog names it), not when the version
number rises. Security is the highest-priority work the system does
(see `docs/leap-and-cve.md` for the security-first rationale: the
queue ordering, the changelog verification, and the system itself
staying secure — credentials outside the repo/image/fixtures, every
SR through the review gate, the dedup/review checks in the path for
every submission).

## Secrets

Credentials live outside the repo. The OBS and Gitea credentials,
the GitHub and GitLab tokens, the Bugzilla/Redmine/Jira source
keys, the webhook URLs and the agent provider key are injected
via environment variables
(GitHub Actions secrets in CI, podman secrets in the container). Every run,
report-only included, needs OBS credentials: since geectl 0.4.0 no anonymous
OBS client is built, so the Factory and devel-project reads are authenticated
reads. OBS authentication is SSH-only: the credentials for the default
instance resolve through geectl's per-URL resolver over the config
file's `[instances]` table and the environment — the alias variables
work the same for the watcher, the pipeline, and the review queue —
and only a username with an SSH key (`GEECTL_OBS_USERNAME` /
`GEECTL_OBS_SSH_KEY`, or the alias forms) is accepted, authenticating
with HTTP Signature. A password pair, an API key, a bare SSH key, or a
blank username resolving on its own is refused at resolution and
never presented or forwarded to a worker; an API-key variable
left beside a winning Signature credential is shadowed —
ignored, never presented or forwarded, unsetting it is
migration hygiene. The Signature username is the acting login
filings, branch projects and adoption bind to, and a configured
`home_project` must name that login. Without credentials the
OBS client cannot be constructed at all, so the run fails at startup
before any package is processed — there is no per-package anonymous
dedup search, and no package is queued on an unchecked dedup. The
open-submit-request dedup check uses the OBS search API, which has no
public equivalent, and filing a submit request requires credentials too.
Geectl never reads an oscrc file. The GitHub and
GitLab tokens come from `GITHUB_TOKEN` and `GITLAB_TOKEN` for the
default host, and `GITHUB_TOKEN_<HOST>` / `GITLAB_TOKEN_<HOST>` per
host; empty or unset reads that host unconfigured, and the tokens are never stored
in the queue and never appear in an error. The values are
never logged.

## Deployment

- The daemon ships as a rootless podman unit: read-only rootfs, no
  new privileges, all capabilities dropped, secrets via podman
  secrets, separate volumes for state, memory, toolstate and scratch,
  restart on failure, and a nightly update timer the operator enables
  deliberately.
- Credentials enter the daemon process as its environment and
  stay there. The opencode worker container holds no OBS
  credential, no geectl config, and no agent socket: OBS
  operations go through the daemon broker (`freshcrab
  worker-obs` over a Unix socket in the per-run workdir),
  authorized by a per-run token scoped to the assignment
  stamped at spawn (plan arm, instance URL, package, devel
  project, branch project, release project). No new operation
  starts after the run deadline or after the broker stops; an
  operation already executing runs to completion. A broker
  request names no project or package; the daemon resolves
  every coordinate from the stamp and executes the typed
  operation with its own credential. Branch vs
  maintenance-branch is authorized from the stamped arm
  (Factory / SLE-OBS / Leap-Gitea), never from which project
  fields are present. The operation set is the brief's OBS
  surface only — branch, maintenance-branch, prjconf,
  checkout, commit, build display/log, rebuild, RPM download,
  repository and source-file reads — with no filing, delete,
  or credential-read operation. The checkout path is geectl's
  percent-encoded `checkout_target`, derived once for the
  checkout result and commit. Daemon-side writes stay inside
  the per-run workdir: the checkout, encoded project and RPM
  directories are daemon-created at spawn and containment
  (no symlinked components, the intermediate project segment
  included) is re-verified before every daemon-side write;
  the shared writable filesystem leaves a check-then-write
  race a path-based library call cannot close. A commit
  re-derives the branch package's scmsync from the server and
  binds the checkout record, backend, origin, push URLs and
  upstream to the clone URL and tracked branch geectl's
  typed scmsync derivation names (fragment or
  `trackingbranch` query), refusing any other git config
  key, a pinned scmsync, and a scmsync naming no branch, so
  the daemon credential only pushes where the stamped
  assignment names. The Gitea transport credential (token
  and/or SSH key) resolves for the stamped instance, with
  the plain credential scope as fallback only for the
  default instance; only OBS
  authentication failures latch the broker. The secrets that
  pass to the worker are the agent provider key and the
  scoped broker token: a process-environment value by
  `-e NAME`, a `.env`-supplied value and the token
  materialized into the podman child's environment and passed
  by the same `-e NAME`, never in argv. The GitHub/GitLab
  tokens (plain and per-host names), the Gitea token, the
  Bugzilla/Redmine/Jira source keys and the webhook URLs stay
  daemon-only. The worker container runs with
  `--network=none`: it has no route to the model provider,
  to upstream hosts, or to host and private addresses. Its
  only egress is the daemon egress proxy over a Unix socket
  in the per-run workdir, reached through the in-container
  `freshcrab worker-egress-proxy` forwarder on loopback,
  which injects the broker token as `Proxy-Authorization`
  and sets the child's proxy environment. The agent image
  must carry a `freshcrab` binary with that subcommand; an
  older image fails every run closed. The proxy judges
  each target against `agent.egress_allowlist` (exact hosts,
  `*.suffix` wildcards matching exactly one label — TLS
  semantics, so `*.example.com` allows `www.example.com`,
  never the apex and never `a.b.example.com` — and public
  IP literals, each pinned to one port, 443 unless an entry
  names another), resolves
  the name daemon-side, refuses the whole DNS answer when
  any resolved address is non-public, and connects to a
  resolved public address itself; localhost, special-use
  names, and private, link-local, multicast, documentation,
  and reserved addresses are denied even if listed. The
  allowlist is required non-empty for the container-bearing
  backends (`opencode`, `auto`) at config load and at spawn,
  and for a handover backend whose model, image, and workdir
  configure the opencode fallback (load refuses without one
  rather than silently losing the fallback; a handover-only
  section needs none), so the operator lists the model
  provider and every upstream host the worker may fetch
  from — redirect targets included, since the proxy judges
  each connection on its own host: a `github.com` tarball
  redirects to `codeload.github.com` and a release asset to
  `objects.githubusercontent.com` or
  `release-assets.githubusercontent.com`, so a working
  GitHub allowlist names those beside `github.com` itself
  (the shipped `config.yaml` example does: its
  `*.githubusercontent.com` wildcard covers both asset
  hosts, while an exact-host list needs both named) — and
  nothing else is reachable. Resolution is bounded in
  total and an abandon releases a resolver wait promptly,
  so a hung resolver cannot hold a connection slot past
  its bound, the run deadline, or an abandon; resolver
  threads are capped process-wide (covering every
  connection slot at default concurrency plus headroom),
  and past the cap resolution fails closed for every run
  until threads return. Connect attempts share one total
  budget capped by the run deadline; an attempt already in
  flight when an abandon or the deadline lands is bounded
  by the budget remaining when it started, so its slot
  frees at that attempt's end, and no CONNECT 200,
  forwarded head, or leftover bytes are delivered after
  the abandon or deadline. A tool that ignores the proxy
  environment has no route out and fails; it never
  bypasses the proxy. Egress carries no OBS credential,
  and authenticated OBS operations exist only through
  the broker. The provider key and the scoped broker
  token are
  the remaining readable secrets in the container: they can
  be sent only to allowlisted hosts, so listing a host is a
  trust decision about that host — and, for CONNECT, about
  co-tenants sharing its resolved IP (shared hosting / CDN
  addresses), since the proxy connects to a resolved
  address and TLS SNI routing there is within the blast
  radius of a listing. Plain HTTP forwards exactly one
  framed request (Content-Length bytes or a chunked body
  to its terminator), then half-closes upstream and drops
  anything pipelined behind it.

## Web UI

The dashboard is a separate process, `freshcrab-ui`
(`crates/freshcrab-ui`), rendering the daemon's queue store over
HTTP: the same view `freshcrab status` renders, plus the priority
and decision mutations. It is a view, not a second system — every
value comes from the daemon's published state, never from a fresh
forge read, and every value is labelled store-read. Forge
secrets and the queue store live in the daemon alone; the UI
holds only its browser-auth password hash and, on a bridge
deployment, the daemon bearer token server-side (see Auth).

- Hosting: two processes, one image. The daemon serves JSON only
  on `api_bind:api_port` (defaults `127.0.0.1:8081`; `api_port: 0`
  is a headless daemon with no API listener). A bind failure is
  fatal to the daemon when the API is enabled. The daemon seeds a
  snapshot at startup, publishes stage boundaries during a
  cycle (entries with the poll attempt after the poll, with
  discovery coverage after discovery, and after review
  discovery and classification, each in one swap so a read
  never mixes stages), and re-publishes one at the end of
  every cycle (snapshot + budget take + cycle status + poll
  summary),
  so `GET /api/state` answers the daemon's state as-is — an empty
  queue is a state to display, not a 503 — with the snapshot time
  shown on the page; before any snapshot was ever published it
  still answers 503. Reads load the latest publication lock-free,
  so a seeded state never 503s mid-publish. `freshcrab-ui`
  (`--daemon-url`, default `http://127.0.0.1:8081`; `--bind` /
  `--port`, defaults `127.0.0.1` / `8080`) fetches `/api/state`
  per page (plus `/api/entry-view` and `/api/worker-log` on the
  item page) and proxies
  `/api/*` to the daemon. Daemon down, it serves the last fetched
  snapshot under a stale banner, or a 503 unreachable page naming
  the daemon URL when nothing was ever fetched; proxied `/api/*`
  answers 503 JSON. An `api_version` mismatch always renders
  the 503 page naming the mismatch (with the last snapshot
  time when one was ever fetched), never the stale snapshot
  — the wire contract is `crates/freshcrab-api`, versioned,
  with no compatibility shim.
  One request per connection, no keep-alive, at both hops. The
  image exposes no port and chooses no network: the shipped
  Quadlet units run on the host network, so the dashboard binds
  the host loopback and reaches the daemon API at its loopback
  address. A published port cannot reach a loopback-bound server;
  on a bridge network instead, bind the daemon API and the UI to
  the container interface (`api_bind: 0.0.0.0`, `--bind 0.0.0.0`)
  and publish the dashboard port — the non-loopback UI bind
  requires the browser password, and neither mutation hop
  sees a loopback peer there, so mutations also need the
  server-side daemon bearer token (see Auth below).
  `ui_bind`/`ui_port` in the
  daemon config are deprecated and ignored for one release (one
  startup warning naming them); the dashboard bind is the
  UI process's own flags now.
- Routes: the UI serves `GET /` (the dashboard page), `GET
  /item?...`, `GET /budget`, `GET /activity`, and `GET
  /scope` as HTML, `GET`/`POST /login` plus `GET
  /login/basic` and `POST /logout` for browser auth, and
  proxies `/api/*` (see Auth for the update-check header).
  There is no unauthenticated health route; the login page (remote) or dashboard bounce (loopback) is the liveness surface when a password is configured.
  The daemon serves `GET /api/state`,
  `GET /api/entry-view`, `GET /api/worker-log`, `GET /api/queue`
  (the list as JSON),
  `GET /api/item?...`, `GET /api/budget` (the budget panel as
  JSON), `GET /api/activity`, `POST /api/priority` (the priority
  mutation), `POST /api/decide` / `POST /api/review-decide`
  (the human decisions), and `POST /api/update-check` (request
  Factory discovery for one package without advancing dispatch
  or submission). Unknown paths 404, wrong method 405,
  malformed JSON 400, oversized body 413 (64 KiB cap). Item URLs
  are query params:
  `?kind=updater&package=<package>&instance=<instance>`,
  `?kind=review&ref=<reference>&instance=<instance>`, or
  `?kind=incoming&key=<dedupe key>&instance=<instance>`.
- The list: updater entries and review records together, with
  filters for queue, state, forge/instance, kind, text search, a
  needs-a-human preset, and a day/activity filter. Default sort
  mirrors dispatch order (effective priority, then oldest first);
  100 rows per page, the cut disclosed (`N of M shown`). Below the
  list, the store-read sections from `freshcrab status` in the
  same order: budget panel, held filings, escalated, in-progress,
  parked, orphaned. The live forge search (open SRs/PRs across
  instances) stays in `freshcrab status` only — the dashboard is
  store-only.
- The budget panel: month spent vs caps (tokens and money), today
  spent vs daily allowances, live reservations, the review-action
  caps with cap-reached marking, the daily SR cap, the last-cycle
  dispatch line, and the pacing line (the allowance math, so the
  operator sees why today's allowance is what it is). The
  review-action caps and the daily SR count share the snapshot's
  day as the one budget date, so the panel never mixes two days
  across midnight. A missing or
  unreadable ledger warns, never a silent zero.
- The activity view: an aggregation over the snapshot's review
  records and updater entries — % rejected by us, % rejected to
  us, the supporting counts, and a per-day table with a per-day %
  graph — over a 7 / 30 / 90-day preset or a custom range,
  default 30 days, capped at 90 days back. Every stat traces to
  a recorded field; nothing is invented.
- The priority mutation: `POST /api/priority {handle, priority}`
  stores a priority override through the same
  `config::set_priority_override` the `prioritize` CLI uses
  (validate + atomic write, read-back confirmed), and answers
  `{handle, priority, effective}` plus the next-cycle bound. A
  handle matching no current item warns, never refuses. The
  item page's priority form posts here for updater entries
  (package handle) and review records (reference handle)
  through the shared mutation script and its session CSRF
  header. It is not
  gated by dry-run or `report_only`: it edits config, not queue
  state. Each adjustment is logged to stderr (handle, old → new
  effective priority, remote address).
- The decisions: `POST /api/decide {package, instance?,
  fingerprint | decision_revision, decision, decided_by,
  review_event_id?, snapshot_hash?}` (exactly one binding;
  the revision form is the interactive-review binding and must
  name the viewed instance, the empty string for the default
  instance) and
  `POST /api/review-decide {instance, reference, decision,
  decision_revision?}` (the revision binds the viewed escalation
  the same way; a presented `fingerprint_hash` on either
  endpoint is a 400, never dropped into an unbound decide, and
  an empty revision renders and submits no form)
  record a human decision through the exact CLI sequence — the
  same queue recorders `freshcrab decide [--instance …]` and
  `--review-decide`
  use, the same save afterwards — no new decision kinds, no
  second path. An omitted instance selects the package's one
  entry; several entries on different instances refuse as
  ambiguous until the instance is named, unless a held
  forward answers the fingerprint (its key binds the
  instance). The explicit empty instance also selects the
  default held forward, whose review record spells the
  instance `default`. After a successful save the handler refreshes
  the published queue snapshot — an RCU swap that always lands —
  so the next GET reads the decision back instead of the
  pre-decision publication.
  The response names the outcome (`unparked`,
  `testing-review-approved`, `forward-approved`, `recorded`,
  `graduated`, `graduation-recorded`, or the `-shadow` forms when
  recorded into the dry-run preview) plus whether it was recorded
  and the next-cycle bound.
  A direct fingerprint decide for a package with no entry and
  no answering forward record is 404; a revision-bound decide
  whose viewed entry no longer resolves (gone, no longer
  escalated, or the handoff replaced — the revision is the
  opaque per-question token minted with the handoff, so a
  replacement question carries a new one) is 409
  `stale decision` (with `kind: "stale_decision"` in the error
  body, which the form branches on), so the form can say the
  question changed
  instead of implying the decision was rejected; a decision
  the recorders refuse is a plain 400. A mutation that
  arrives while a cycle holds the queue lock (decide,
  review-decide, update-check, worker cancel/retry, scope
  preview/apply) records through the coordinated disk path
  the CLI operator actions use — guarded save, binding
  re-validated against the published snapshot and on every
  disk attempt, daemon merge on its next save — instead of
  refusing for the cycle's whole length. A binding the
  cycle moved past (a replaced question, run, held filing, or
  escalation) refuses stale at the handler when the snapshot
  already shows it, and the overlay and the daemon merge
  suppress a disk act validated against the older binding
  instead of adopting it onto the newer one;
  the fields the mutation changed overlay the published
  snapshot so the next GET reads it back without losing the
  cycle's progress on the same row; the overlay is retained
  in the publication and reapplied on every snapshot rebuild
  (stage-boundary progress, cycle-end publish) until the
  daemon save merges it, so a publish never un-records it,
  and it takes effect from the next cycle or collect. Every dashboard
  page carries one operator-health banner: kill switch,
  config error with its detail, partial or failed discovery
  coverage with its sweep age (lost sources,
  undetermined/failed packages, warnings), failed review
  classification with its age and ruleset path,
  latest poll failure or skip, budget degradation,
  instance-scan failure, and cycle-in-progress or stale
  snapshot age — each its own line, none hiding another; the
  dashboard cycle tab omits the banner cycle/poll lines
  because its own section states them. A decision whose mode
  matches the store namespace records there (the shadow preview
  in dry-run, labelled `-shadow`, on the disk fork while a
  cycle holds the lock); a mode/namespace mismatch is
  409 and records nothing — restart to change mode. Each decision
  is logged to stderr
  (package, decision, outcome, remote address). The item page
  shows the recorded decision afterwards.
- Auth: browser password auth is opt-in on loopback and
  required off it. With an operator password configured in
  the UI environment (`FRESHCRAB_UI_PASSWORD_HASH` or
  `FRESHCRAB_UI_PASSWORD_HASH_FILE`, an argon2id PHC hash
  generated by `freshcrab-ui --hash-password`;
  `FRESHCRAB_UI_USER` overrides the default username
  `freshcrab`), every UI route requires a session cookie
  — login form, or HTTP Basic exchanged by POST at
  `/login/basic` — or a per-request Basic header, except a
  loopback caller, who is passwordless: a loopback peer or
  an operator-listed loopback-publish source peer
  (`FRESHCRAB_UI_LOOPBACK_PEERS`, the bridge hairpin a
  host-loopback published port arrives from; the compose
  UI discovers the default-route peers with
  `--discover-loopback-peers`), with a local `Host` and no
  forwarded headers. Forwarded headers void the
  attestation and never create it, so a same-host TLS
  reverse proxy that sets them (or a public `Host`) cannot
  bypass the password; a headerless proxy connecting from
  literal loopback is indistinguishable from a local
  client and attests, so it must set forwarded headers or
  not connect via 127.0.0.1/::1. Loopback
  mutations still require the signed double-submit CSRF
  token the page carries; ambient `Authorization` beside a
  loopback caller is ignored, never verified or counted. The exceptions are the sign-in
  routes themselves (`/login`, `/login/basic`; GET never
  mints a session, so cached Basic credentials cannot be
  ridden cross-site) and `POST /logout`, which answers
  unauthenticated as a no-op that clears nothing: only a
  CSRF-valid session or a valid Basic header logs out.
  Cross-site and same-site POSTs to the sign-in and logout
  routes from a non-attested peer refuse at the request
  parser's origin gate: those routes take no local-alias
  exception there. Any cross-site
  request carrying an `Authorization` header on any route,
  and any same-site one whose `Origin` is not a local alias
  of a local `Host` on the same port, refuses there too,
  so cached Basic cannot be ridden into an argon2 verify
  or a lockout failure; headerless, same-origin,
  navigation, and same-site local-alias `Authorization`
  requests pass the gate, and the credential check still
  decides.
  Sessions are
  server-side, 12-hour absolute expiry, cookie HttpOnly +
  SameSite=Strict + `Secure` when `X-Forwarded-Proto:
  https`; logout invalidates server-side. Session caps
  evict only the minting peer's own oldest session and
  refuse at the global cap rather than evicting another
  peer's. Session mutations require the per-session CSRF
  token header (login itself is a signed double-submit
  token consumed on successful sign-in, so a replayed
  form cannot mint a second session); Basic needs no CSRF token
  because the parser origin gate refuses cross-site
  mutation POSTs.
  On guarded routes a live session takes precedence over
  any `Authorization` header riding along (cached Basic
  is ambient and may be stale): the header is neither
  verified nor counted toward lockout while the session
  lives, and the session CSRF rules still decide
  mutations; without a live session Basic is verified
  and an unparsable credential records a failure. The
  sign-in POSTs are the exception: they verify the
  credential they present (form password or Basic
  exchange) even beside a live session, rotating it. The
  login form token lives 30 minutes; a stale or forged
  form answers that the form has expired or is invalid,
  with a fresh form, distinct from the generic invalid-
  credentials error, and the password goes unchecked.
  Login failures are rate-limited per peer IP (5 in
  15 minutes, locking 1 minute, doubling to an hour) and
  globally (100 in 15 minutes, locking 5 minutes,
  doubling to an hour) with exponential lockout, checked
  before the argon2 verify, with one generic error.
  While a bucket is locked even a correct sign-in
  refuses unchecked with 429 and `Retry-After`, so the
  global bucket can lock correct sign-ins out from every
  peer under a distributed guessing burst; live sessions
  keep working, and a success clears only the peer's
  bucket, never the global one. A non-loopback UI bind
  without a password refuses to start; with one it warns
  that plain HTTP exposes password and session. Without a
  password the loopback dashboard is unchanged and a
  presented `Authorization` header fails closed.
  The daemon bearer token (`FRESHCRAB_API_TOKEN` or
  `FRESHCRAB_API_TOKEN_FILE` in the daemon environment at
  startup, 32–512 ASCII printable characters, no
  whitespace; malformed refuses startup) is also configured
  in the UI environment on bridge deployments and held
  server-side: the UI forwards it only on authorized
  priority/decide/review-decide mutations and loopback-only attestation, only to a daemon
  advertising token validation
  (`mutation_token_configured`), and never sends it to the
  browser; a browser-presented bearer token is refused
  on guarded routes (ignored only beside a live session or the loopback caller
  there, which already authorizes the request), and
  never forwarded. The
  daemon validates it in constant time; a presented
  token must validate even over the loopback hop.
  `POST /api/update-check`, worker-control cancel/retry,
  scope, and the releaser role switch
  (`POST /api/roles/releaser-mode`) are loopback-only:
  a loopback peer with no credential, or the UI attesting a loopback caller it
  already validated (CSRF on mutations) with the
  server-side token plus the route protocol header, so
  the bridge deployment works without host networking.
  The daemon token is therefore also the loopback-
  attestation credential: any holder presenting it with a
  route protocol header is indistinguishable from the UI
  attesting a validated loopback caller. It is held only
  by the daemon and the UI server-side, never reaches a
  browser, and already authorizes decide/priority
  mutations — treat disclosure as full dashboard control
  including scope and the releaser role switch. A
  signed-in remote peer never reaches them; the scope
  page names the topology rule instead of rendering a
  shell whose data fetch would refuse.
  No forwarded-for header is trusted anywhere.
  `X-Forwarded-Proto` is the one forwarded header read: its
  first value pins the scheme a browser `Origin` may name
  (absent pins plain `http`, the direct listener's scheme; a
  malformed value refuses every non-null `Origin`), and `https` sets
  the cookie `Secure` flag — the proxy must overwrite it, so
  a plain-HTTP page on the dashboard host cannot ride the
  TLS shape, nor an unattested `https` claim the plain one.
  Anything else is refused with 401/403 and logged; auth
  audit lines name the canonical peer (an IPv4-mapped peer
  counts and logs as its IPv4 address) and the outcome —
  credential failure, lockout, login success, logout —
  never a username or credential. The state
  DTO carries only whether a token is configured.
  For every mutation, both hops reject a supplied
  `Sec-Fetch-Site` other than `same-origin` and a browser
  `Origin` that is not the UI's own: without password auth a
  loopback peer must name this loopback UI (so a DNS-rebound
  site cannot ride the no-password loopback path); with
  password auth a same-origin request under any Host passes
  (the TLS reverse-proxy shape, scheme pinned as above),
  because the session/Basic
  credential is bound to the dashboard host and a rebound
  site carries none. The one exception is
  `Sec-Fetch-Site: same-site` with an `http` `Origin`
  naming a local alias of a local `Host` (localhost versus
  a loopback address) on the same port: browsers treat
  those names as different origins for the same machine,
  so that shape passes the origin gate, attesting no peer
  by itself; the handler peer, token, and CSRF rules
  still decide. Scope, update-check, worker control
  and the role switch keep the local-Host rules either
  way, so through a public-Host reverse proxy (loopback
  peer, public `Host`)
  the browser same-origin shape cannot use them, signed in
  or not; they are loopback-dashboard controls. A deep
  link followed from another site through that proxy is
  refused at the parser, because its `Origin` /
  `Sec-Fetch-Site` names the other site; typed or
  bookmarked navigation (`Sec-Fetch-Site: none`) and
  same-origin links pass to the sign-in guard. Without a
  password every UI route requires a local `Host`, so a
  headerless public client forwarded by a same-host proxy
  refuses at the UI edge rather than arriving as a loopback
  peer; with a password, and at the daemon boundary (the UI
  proxy hop under the daemon's own `Host`, bearer token
  included), a client with no `Origin` passes that gate and
  still faces the auth rule.
  After validating the caller, the UI adds
  `Freshcrab-Update-Check: v1` for update checks and the
  worker-control protocol header for cancel/retry and the
  role switch. The daemon
  requires exactly one such header on loopback-only mutations,
  including from direct clients, so older proxies cannot skip
  the UI checks; wrong-method and scope-read shapes answer first.
- The notification link: with `ui_base_url` configured,
  notifications carry a second link line to the item's dashboard
  page after the forge link; unset means no UI line. The UI link
  is not part of the notification dedup key.
- What the UI never does: no verdict recording, no heartbeat, no
  kill-switch toggle (the kill switch is shown read-only as a
  banner when on), no config editing beyond the priority
  override, updater scope, and the loopback-only releaser
  mode switch, no forge writes of any kind. Reads never
  write. The UI never shows secrets: `credential_ref`
  names the source,
  never the value; tokens never appear in responses or logs.

## Layout

```
config.yaml            broad defaults; exclusions; package overrides; concurrency; SR cap; kill switch; planner schedule; observer budgets
Dockerfile             multi-stage: build the static binary and the pinned
                       worker tools, then a minimal image with them
.github/workflows/
  test.yml             cargo test on every PR
src/
  lib.rs               library root
  main.rs              CLI entry point
  config.rs            load + validate config.yaml (yaml_serde + strict subset validation)
  version.rs           rpmvercmp core (sandogasa-rpmvercmp) + EVR comparison
  http.rs              HTTP client trait (ureq) + fake for tests
  api.rs               daemon JSON/mutation API server
                       (api_bind:api_port), published-state reads
  api_dto.rs           wire DTOs, re-exported by crates/freshcrab-api
crates/
  freshcrab-api/       the daemon/UI wire contract (DTO re-exports)
  freshcrab-ui/        standalone dashboard binary: HTML rendering
                       fed by /api/state, /api/* proxy to the daemon
  sources/             ForgeSource trait + registry (one boxed source per
                       configured forge, rebuilt each poll cycle):
                       github.rs + gitlab.rs (direct REST over the
                       shared HTTP client), bugwarden.rs, jira.rs (live
                       Jira Cloud source, direct REST over the shared
                       HTTP client)
  dry_run.rs           global dry-run mode + shadow namespace
                       guards (CLI > env > config)
  collectors/          Repology, Anitya, PyPI, npm, crates.io, Distrowatch, upstream check
  factory.rs           Factory version via geectl's authenticated reads
                       (`cat` for the spec, `list_packages` for the list)
  hygiene.rs           project-hygiene sweeps (report-only): obsolete
                       repositories + long-broken packages
  rebuild_plan.rs      leaf rebuild planner + persistence-gated trigger
                       (dirty succeeded leaves, capped, fail-closed;
                       triggers only leaves observed stale >=7 days)
  rdeps.rs             delete + dropped-name reverse-dependency
                       judge over every repository cell on a judged
                       arch (shared by hygiene delete, gateway and
                       the rdeps gate leg)
  target.rs            distribution targets (Factory / Leap) + the
                       per-target update-policy hook
  cve.rs               CVE validation: the changelog-carries-the-CVE rule
  watcher.rs           collectors + confirmation + Factory compare
  queue.rs             one queue store, deduplication, security-first
                       ordering (kind: routine / security); filed SR ids
                       and the daily-cap count
  geectl (dependency)  OBS client for the Factory reads, the dedup
                       checks + filing a submit request
                       (POST /request?cmd=create)
  dispatcher.rs        picks pending entries (security first, concurrency
                       limit, daily SR cap), drives the worker, applies
                       outcomes to the queue, prints the dispatch report
  worker.rs            one queue entry through the pipeline: devel
                       resolution, dedup re-check, branch project, update
                       plan (.changes entry + SR description, CVE rules),
                       the executor trait + DryRunExecutor
  live_executor.rs     the opencode executor: spawns the agent worker
                       container, returns Execution::Started
  handover.rs          the Muse/external executor: writes the handover
                       file, returns Execution::Started
  pipeline.rs          the pipeline pass: collect finished runs, reclaim,
                       dispatch, submitter
  submitter.rs         files pending filings after the gate-stamp
                       re-check; holds them in testing mode
worker/
  brief.md             agent brief for the update worker (the live
                       executor)
tests/
  test_version.rs      version comparison contract
  test_watcher.rs      watcher with canned fixtures (no live network)
  test_queue.rs        deduplication + persistence
  test_config.rs       config loading, validation, exclusions
  test_cve.rs          CVE id parsing + the changelog rule
  test_sr.rs           SR filing: dry-run logs the exact payload and
                       files nothing; live POSTs the XML and returns the
                       request id; no credentials fails closed
  test_hygiene.rs      hygiene sweeps over canned OBS responses
                       (no live network)
  fixtures/            canned Repology / Anitya / PyPI / Distrowatch / spec
docs/
  architecture.md      this file
  handover-watcher.md  the Muse/external watcher contract
  leap-and-cve.md      Leap + CVE validation design
  review-queue.md      reviewer queue design
  runbook.md           run the container, configure the package set, pause, read the queue
  assets/logo.svg      project icon
```

(The opensuse-packaging-skill docs live outside this repo: they are
fetched at image build time from a tagged release, see the Dockerfile.)
