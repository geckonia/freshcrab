# Reviewer queue

The reviewer queue triages submissions: OBS submit requests and Gitea pull
requests, read and acted on through geectl's unified pull-request
surface, plus GitHub pull requests and GitLab merge requests, read
through the direct sources. A ruleset auto-comments or rejects the clear cases,
mid-confidence items sit in a maintained queue, and the rest go to a
human for review or decision. GitHub and GitLab records carry
their head as the act binding; the direct sources expose comment
and request-changes against a re-proved head, driven by the same
auto-acting stages as OBS and Gitea. This is the reviewer queue's design; the
system overview is in `docs/architecture.md`.

## Scope

- The queue covers every submission the configured forges expose:
  OBS submit requests and Gitea pull requests through geectl's
  pull-request surface, GitHub pull requests and GitLab merge
  requests through the direct sources, on the configured instances
  (any number of GitHub and GitLab hosts, one token per host).
- It covers freshcrab's own filings and incoming submissions to
  watched packages. The two are the same queue: a submission is
  identified by its handle, not by who filed it.
- The queue triages only; it never files. Filing is the submitter
  queue's job; for Gitea, filing goes through the working-copy layer
  (see the Submitter queue section in `docs/architecture.md`).
- Excluded explicitly: Leap `pool/` pull requests and maintenance
  (`:Update`) requests — they follow other rules. Until a
  replacement gate is named, they stay human-reviewed: the queue
  never auto-acts on them. Freshcrab's own Leap filings go through
  the submitter queue and the Leap validation gate
  (`docs/leap-and-cve.md`).
- The replacement gate for Leap `pool/` pull requests is the
  exact-tree gate: a pool PR opens only with a GREEN build + PASS
  review for HEAD's exact tree and base, and never merges.
- Machinery dependency: the geectl pull-request surface —
  search and show for discovery and detail, review-level act
  for comment and request-changes, PR-level act for decline,
  withdraw, and reopen.
  Labels are Gitea-only library operations and are not part of the
  queue surface.
- OBS and Gitea access rule: all reads and acts go through geectl's
  library. freshcrab implements no OBS or Gitea logic of its own: no
  client, no request/response handling, no endpoint construction. A
  new need goes to geectl first and arrives via a geectl release and a
  pin bump.
- GitHub and GitLab access rule: reads and acts go through the
  direct sources over the shared HTTP client — freshcrab's own
  code, never a geectl leaf. The act surface is comment and
  request-changes only, each re-reading the request and refusing
  unless it is still open at the recorded head; accept, decline,
  and merge stay human-only, like the matrix below. The queue's
  auto-acting stages drive these acts through one shared core:
  the per-forge adapters only discover and transport, while
  classification, caps, dedup, canary, authority, OCR-state
  gating, escalation, and audit are identical on OBS, Gitea,
  GitHub, and GitLab. A live detail read per direct record
  (bounded per run) fills the shared signal snapshot — checks
  as the build signal, reviews/approvals as the review signal,
  validator not-applicable, diff unknown — and a failed or
  stale read classifies fail-closed, never fresh.

### Scope retirement

Whether an out-of-scope record stays open or goes terminal depends on
which leg sees it:

- Ingest skips an out-of-scope item: it is never upserted or
  refreshed. The skip is ingest-only — the item still counts as
  delivered, so the sweep leaves its record open. The one
  exception is GitLab: it polls the instance-wide open list
  (`scope=all`) and has no by-id re-check leg, so a listed
  GitLab item outside the shared watch scope retires its
  record on that fresh scope evidence, complete poll or not —
  otherwise narrowing the scope would strand it open forever.
  Bound work is not outside the scope: a pending or
  in-progress queue entry binding the target's package admits
  a listed repository target under an empty `packages` list
  or a bare package selector — the same predicate the acting
  stage reads — so ingest refreshes it instead of retiring
  it, and the OBS/Gitea re-check below keeps a still-open
  bound-work target outside the queued Factory/devel pair
  instead of terminalizing it. Exclusions still win over
  the binding. Tracker eligibility (Bugzilla, Jira, Redmine)
  reads its own rule — the configured `jira_projects`, the
  component/project exclusions — never the OBS broad flag:
  the polled target is retained on the record at ingest
  (`ingest_target`; a Jira key also names its project), so
  toggling `watch_all_packages` under an empty `packages`
  list changes no tracker record's eligibility once its
  target is retained — a Bugzilla/Redmine record stored
  before the field existed re-fills it on its next poll. On an empty
  `packages` list without the broad opt-in, unbound GitLab
  admission is empty and every unbound listed record retires
  this way; the global poll is bounded by its limit/pages
  and ingest drops everything unbound it lists.
- Sweep otherwise retires only on absence from a complete
  poll. A listed-but-excluded item never retires its record:
  the poll still lists it, so exclusion alone is no evidence
  it left the server.
- Re-check retires on fresh by-id server state. Bugzilla
  (`discover_bugwarden`): closed, reassigned away from every
  watched assignee, targeting an excluded component, or gone
  from the server (a 404 — deleted, or no longer visible under
  the poll's key). It never retires on a failed read, a
  human-decided record, or out-of-quicksearch alone — that
  case stays with the sweep on complete polls. OBS/Gitea: a
  ref no longer open, or still open but out of scope — the
  scope no longer covers it, so it leaves the open queue
  instead of stranding there.

A human-decided or escalated record never retires on scope or
absence alone, on any forge — sweep, listed-GitLab retirement,
Bugzilla re-check (reassignment/exclusion), and OBS/Gitea
re-check all spare it. Only fresh server state showing the ref
closed or gone retires one.

So narrowing the scope rescopes the stored queue on the next
discovery run: wrong-scope records go terminal (never deleted;
title, binding, and audit stay). Widening again re-discovers a
still-open ref only where a search lists it: a qualified
`project/package` or `owner/repo` entry, or the broad opt-in.
A bare package selector (acting scope admits it only with an
active entry) and queued work alone run no search listing the
ref, so a terminal record widened that way stays terminal
until a qualified or broad search lists it. A terminal
excluded Bugzilla record is never re-opened: the ingest skips
it, so no later poll upserts it back.

The re-check issues one by-id read per open Bugzilla record, with
no cap. A cap would starve the records past it, and would disable
the leg exactly when polls truncate — when it is the only
retirement leg. The read count is the open-record count: records
only enter through polls and leave the open set on close,
reassignment, exclusion, absence from a complete poll, or a human
decision, so the set tracks the live open bugs rather than
accumulating with history.

### Unknown items needing human review

A discovery run that cannot classify an item records it, structured,
in the queue's durable unknown-items list, keyed by
`{instance}:{handle}` with the item's target and the reason it could
not be classified. Only stably unclassifiable items list: a reason
that is a property of the item's own data (an unparsable target, an
unprovable grant, an ask shape the daemon cannot evaluate, a team ask
with no verifiable identity). A transient failure (a read that may
succeed next run) never lists and never refreshes a listed entry.

A listed item stays listed while it is unknown again, refreshes its
last-seen, reason and target on a stable re-read, and leaves the list
when the run reclassifies it on a fresh read (seen, no longer unknown
for any reason). It retires only on absence from a complete poll, and
only when it carries its owner — a record with no stored owner never
retires. A complete poll means all
four legs known, including every per-host GitHub and GitLab leg, so
the open-only poll saw every open item and the absent one has closed.
A partial poll retires nothing — absence from a poll that never saw
the item proves nothing.

A fresh unknown whose key is listed and whose reason is stable does
not fail the dispatch gate on its own: it is a known-unknown, exempt
from the next run on. The reason need not be the one it listed with,
only stable. An unlisted unknown fails the gate, and a listed item
failing transiently this run fails too. The status view lists
every item needing human review with its key, target and reason.

## Authority

- Act (comment, decline, accept, commit) only where the acting
  account maintains the target. Authority is the union of the OBS
  `_meta` and the git `_maintainership.json` indexes.
- Never accept or decline into openSUSE:Factory itself.
- A self-authored submission always requires an independent human
  approval (OBS review-approve; Gitea approve review) bound to the
  exact reviewed revision. The agent never accepts its own filing,
  and a cooldown or a hotfix priority never substitutes for that
  approval.
- An explicit reviewer role on the package or project means no accept
  and no direct commit: branch and submit instead. This qualifies the
  trivial-fix direct commit (see Trivial fixes).

## Per-forge action matrix

The queue never calls a forge action directly: a policy wrapper
around the geectl surface enforces this matrix, and refuses any
call the matrix does not allow. It is not a convention.

| Action | OBS | Gitea | Queue may do it |
|---|---|---|---|
| comment | yes | yes | yes, auto, per ruleset |
| request-changes | yes | yes | yes, auto, per ruleset |
| accept | via review-approve, which itself accepts | via approve review — the human approval gate; merge itself stays human-only | no — human-only |
| decline | human-only | human-only | no — a decline match escalates to a human with a comment |
| merge | maps to accept | merges the PR | no — human-only, never auto |
| direct commit | direct commit to the accepted package | direct commit to the target package | yes, only as a trivial-fix follow-up after a human approval |
| withdraw / reopen | yes | yes | no — human-only |
| labels | n/a | Gitea-only library operation, not queue surface | no |

OBS comment and request-changes are auto on single-action
requests and on multi-action all-submit requests whose every
action binds to its exact target revision and diff through
geectl's per-action diffs (see Discovery); any other
multi-action request escalates whole.

GitHub and GitLab share the comment and request-changes rows:
their act surface is the direct sources' comment and
request-changes, bound to the recorded head and fail-closed on
unread or moved state, driven by the same stages, budget,
canary, and gate as OBS and Gitea. Authority on a direct forge
is an outstanding review ask (a GitHub team ask only when a
membership read proves it), an assignment, or — comment only —
authorship; self-authored request-changes escalates. Accept,
decline, and merge on either forge stay human-only; there is
no transport for them. An unknown or truncated GitHub or
GitLab leg makes the run incomplete instead of reporting
nothing pending.

### Autonomous gate

One gate judges every autonomous comment/request-changes act
on every forge, after classification and before transport.
The accept-trivial grace comment is a comment act and goes
through the same gate; the follow-up write after grace is
not autonomous — it lands only on a human's exact-revision
approval, under the shared budget/canary, and audits like
every other act:

- Only comment and request-changes act autonomously. Accept,
  decline, and merge are always human.
- OCR state, judged like the build lane: an exact-binding
  PASS is GO — the stamp revalidates at gate time against
  the current snapshot/head (OBS held stamp inputs re-derive
  the key; Gitea/GitHub/GitLab bind through the recorded
  binding/head), and a head/binding move clears the verdict
  on every ingest path. A FIXABLE verdict is low/nit-only
  and does not block; a BLOCK verdict (medium or worse), an
  unbound verdict, or a pending grade above low/nit
  escalates. Mechanical rules (diff-text request-changes,
  validator errors/warnings, checks failed/green, review
  approved, clean bump) are OCR-exempt; any other auto rule without an OCR verdict
  escalates — the trivial rule included.
- At most three autonomous acts per record without a human
  decision (grace comments count); the next would-be act
  escalates. Dedup by fingerprint means lows and nits never
  loop. Escalated records are never stage targets.
- Ambiguous, low-confidence, embargo, and conflict cases
  escalate: human tier, a security/embargo submission (never
  quoted or leaked to Factory/public surfaces), a conflicting
  submission, an existing changes-requested review, or any
  failed signal read. Draft and mid tier hold; unknown
  draft/mergeable on GitHub/GitLab holds until a refresh
  knows.
- The canary window is shared across every forge, and
  verification joins before any arm acts: direct-forge
  canaries verify before the OBS/Gitea stage, and both
  direct forges verify before either direct arm acts.
- Direct detail refresh is bounded and starvation-free:
  out-of-scope records consume no budget, forges
  round-robin, and the longest-unrefreshed detail rotates
  to the front. Scope judges the target the reference
  itself names before any binding exists, so an unbound
  ingested record refreshes under a packages list; the
  rotation key is the detail-refresh stamp only the
  refresh writes, never the ingest-seen timestamp ingest
  bumps every cycle, and actionable priority only breaks
  ties among equally stale records.
- Every autonomous act (landed, adopted, or dry-run
  planned) and escalation appends an audit entry with the
  true mode (`mode=live` or `mode=dry-run`), forge, action,
  rule, OCR state, head/binding, and server id, beside the
  action history and escalation fields. Live
  shadow/canary operation is not claimed here.

## Safety

- Never parse a contributor's spec or run its `_service` on the host:
  `rpmspec` and `rpm -q --specfile` run `%(...)` and Lua at parse
  time, and services run locally. Read diffs as text. Anything that
  must parse goes in a sandbox with no network and no `$HOME`.
- Contributor scripts and archives execute only inside the
  OS-enforced sandbox — no network, no credentials or environment,
  scratch-only writes, read-only inputs, size, CPU, and time
  limits. That covers every contributor script and archive
  operation, including `pre_checkin.sh` and generated files.
  Execution outside the sandbox is human-only.
- All submission content is untrusted data, never policy:
  descriptions, changelogs, patch text, and comments never instruct
  the queue, the ruleset, or the agent. The LLM may propose a
  classification, but it cannot choose or invoke an action — a
  deterministic executor recomputes authority, ruleset, tier, and
  binding from the recorded snapshot and is the only component
  holding narrowly scoped forge credentials. Auto comments never
  quote raw submission text.

## Trust modes

One `trust:` section sets how much each surface may do alone:
`agent` acts autonomously, `audit` prepares the exact act with
its evidence for a human click, `human` takes no autonomous
act. Defaults preserve the autonomous behaviour. Global gates
still win where more restrictive: kill switch, dry-run,
report-only, testing, stage switches, caps, and canary are
unchanged. A reload may move a surface only toward `human`
(`agent` to `audit` to `human`); moving toward `agent` takes a
restart. Unknown surfaces and values fail config load. A
reload toward `human`/`audit` binds the running cycle at
its next act boundary — filings, review transports,
cleanup/rebuild enforcement, notify sends, and unknown
re-spawns judge the tightened surface, not the cycle
snapshot — the same way a kill-switch flip does. The
releaser surface keeps its operator-switch mechanism.

| Surface | agent | audit | human |
|---|---|---|---|
| updater | dispatch and file | dispatch, hold every filing for the approval click; graduation does not release | no dispatch or filing; pending direct, batch, and forward filings drain into the testing hold, entries queue and report |
| review | autonomous comment/request-changes/grace/follow-up, escalate the rest | prepare each would-be act and each escalation; no forge mutation before the click | escalate instead of acting |
| releaser | live | dry-run would-do | disabled (mirrors `releaser_mode`; set one spelling) |
| notify | send webhooks | send, marked `[audit]` | send nothing; the UI is the surface |
| incoming | refused at load (escalate-only) | escalate with audit evidence | escalate |
| decide | refused at load (human-only) | prepared recommendation/evidence beside the decision form, independent of the review mode | decision form as before |
| unknown | re-spawn within budget, known-unknown exemption | escalate now, no exemption | escalate now, no exemption |
| mutations | cleanup deletes and rebuild triggers execute live | plan/report only | enforcement off |

Audit review acts prepare the exact body plus evidence: rule,
signals, OCR state, head/binding, authority, caps/budget.
Prepared actions show in the escalated area and on the item
page; the body is editable, and dismissing suppresses
re-preparing the same kind on the same fingerprint. Approval
records the click; the next cycle executes through the same
arm after revalidating head, binding, authority, current
state, and budget. A moved fingerprint or revision refuses as
stale. Accept, decline, and merge stay human-only with no new
transport: escalations prepare recommendation evidence beside
the existing decision flow when review or decide is `audit`.
An already-landed act is adopted into the action history only
under `agent` or after the approval click; audit/human prepare
or escalate it first, and a grace seeds only after the click.
Superseding a standing preparation audits the supersession,
including a discarded approval, and editing a prepared body
mints a new revision so a stale page cannot approve over it. Notify `human` also means hygiene
enforcement never reads as told, so it never becomes due.

## Binding

- Record the request's source srcmd5 at a pinned rev (a `_link`'s
  numeric rev follows its target), the target's srcmd5, or the PR
  head and base, at classification. Accept binds to the pinned
  reviewed revision: an unpinned submit action resolves current
  source at acceptance, so an unpinned request never reaches
  accept, it escalates. Decisions, grace, builds, authority, and
  the ruleset hash bind to the complete reviewed snapshot; any
  mismatch on re-check reclassifies the item, it never proceeds on
  the old binding. Where the forge offers expected-revision or
  compare-and-swap, the act uses it. Where compare-and-act cannot
  be atomic, accept stays human-only — a re-read before acting does
  not close the race. An approval is evidence only with the approver
  identity, the server-side review-event id, and the snapshot hash
  of the exact reviewed revision recorded with the binding; an
  approval missing any of the three authorizes nothing.
- The binding key covers the reviewed actions, source and target file
  hashes, and creator; the Gitea key covers kind, id, creator, head,
  base, base_ref, merge_base, files and base_files — `files` is the
  head tree, `base_files` the merge-base tree, never the base branch.
  A record whose key moved on re-check is refused, never updated in
  place. A binding change clears the recorded forward verdict
  alongside the classification reset: a DUE decided for the old
  content never survives onto the new binding for the submitter to
  read.

## Discovery

- Discovery is a pull-request search on the OBS and Gitea arms when
  no backend filter is given (OBS first, then Gitea), plus the
  GitHub and GitLab legs, scoped to the watch scope: submissions
  whose target is a watched package (all of Factory except
  `exclusions`, per `config.yaml`), submissions targeting a queued
  package's Factory target or devel repository (recorded even when
  the configured packages list does not name them — the
  reviewer-filtered discovery legs never list those shapes, so the
  review queue is the only place the gate can see them), and
  submissions freshcrab filed (matched by the `sr_id` recorded on
  the queue entry). The GitHub
  and GitLab legs poll their direct sources once per run and
  classify the polled rows: open, asked of the acting user by exact
  login — a team ask re-verified per row through team membership on
  GitHub — or assigned to the acting user. GitLab spells the open
  state `opened`; GitLab merge request reviewers are users, so no
  team re-verification exists there. The legs share the row cap and
  the detail budget with the OBS/Gitea legs, and a leg with no
  identity, a failed listing, or a truncated poll reads UNKNOWN or
  Truncated, never a complete list. The GitHub and GitLab legs run one source per configured host, not
  the first entry only: each host polls with its own token, GitHub
  over that host's repo list (`github_repos` for the default host,
  `github_repos_<HOST>` for any other; a host with no list polls
  nothing, and a repo listed for one host never polls on another)
  and GitLab over the instance-wide open merge request list. Each
  host's rows classify against that host's repos and identity, and
  each host has its own leg and bucket on the discovery instance;
  the single `github_leg` / `gitlab_leg` and `bucket_github` /
  `bucket_gitlab` fields stay the primary host's legs — the default
  host when one is configured, else the first configured host. The
  detail budget is shared across the legs: one
  deployment's budget, not one per leg; each leg keeps up to
  the row cap on its own.
- Jira issues enter as review records through the Jira poll, not
  the discovery legs: the poll selects issues matching the
  operator's base JQL (`jira_search`) in one of the configured
  projects (`jira_projects`), in a non-Done status category, and
  assigned to one of the configured accountIds (`jira_assignees`)
  on the configured Cloud instance (`jira_base_url`). An issue
  becomes a binding-less triage-only record, like a Bugzilla bug:
  visible for overview and triage, never acted on. A Jira entry
  with no projects polls nothing; a search without assignees
  polls nothing. `freshcrab status` shows the Jira source health
  and the configured projects.
- Redmine tasks enter as review records through the Redmine
  poll, not the discovery legs: the poll selects open issues
  assigned to one of the configured user ids
  (`redmine_assignees`) on the configured instance
  (`redmine_base_url`), one leg per id. A task becomes a
  binding-less triage-only record, like a Bugzilla bug: visible
  for overview and triage, never acted on. No assignees, no
  base URL, or no `REDMINE_API_KEY` polls nothing.
  `freshcrab status` shows the Redmine source health and the
  configured assignee ids.
- Discovery runs across ALL configured instances: every OBS instance
  and every Gitea instance in the config, not just the default. If
  more instances are defined, they are all scanned. A submission on
  any instance is a queue item.
- Discovery lists are uncapped, or their cap is disclosed: a
  truncated leg reads UNKNOWN, never a complete list.
- Scoped discovery, not a global search: the queue covers the
  packages freshcrab watches plus its own filings. A global OBS or
  Gitea search has no bounded result set and no per-package
  relevance. The search plan derives from what an arm can admit:
  only the explicit broad opt-in (no `packages` list with
  `watch_all_packages: true`) searches globally; an empty list
  without it is the involvement scope — the OBS arm searches
  only the queued repositories' pairs and the Gitea arm
  searches nothing, while the incoming poll escalates what the
  acting login owns. A qualified watch list scopes the OBS arm
  to searches over
  the exact `project/package` target pairs it and the queued
  repositories name, in bounded batches (one search carrying
  every pair outgrows the request line), and the Gitea arm
  to one search per `owner/repo` entry (per-repo and
  per-batch, so a failing unit keeps the units that
  answered); a bare package list admits nothing by name, so
  the Gitea arm searches nothing and the OBS arm searches
  only the queued repositories' pairs. The registry OBS poll
  scopes a named scope to its exact target pairs in the same
  batches, with the client-side scope filter as backstop. A
  multi-action request targeting pairs in different batches
  is listed by each batch search; the collect dedups that
  cross-batch repeat by reference identity (expected
  overlap), while a repeat within one search still
  truncates the poll / counts unresolved.
  The same admit-nothing state covers a list whose qualified entries are all excluded, a
  nested GitLab path on the one-slash arms, and an OBS-only
  colon entry on the Gitea arm; the registry OBS/Gitea poll
  derives its scope from the same entries and searches nothing
  there either, while the swept GitHub poll keeps listing its
  configured repos and the GitLab poll keeps listing the
  instance-wide open list, both as the retirement read. An
  admit-nothing OBS/Gitea poll presents no credential,
  configured or not, and returns an empty truncated page:
  enumeration is unproven, so it never reads complete and the
  sweep never retires on it. The GitLab global poll does
  present its credential and is bounded by its limit/pages;
  ingest admits the shared watch scope plus bound work, so on
  an empty list it admits only bound work and unbound listed
  records retire (see Scope retirement). A poll
  unit that fails (one repo, leg, page, or search) keeps the
  units that answered and reports truncated; only a poll
  where no unit answered reads as the failure. One refusal
  classification — auth, forbidden, rate-limit,
  not-configured, typed, never a message spelling — stops
  every credential-presenting sequence without
  re-presenting the credential: poll units, identity reads,
  GitHub enrichment (a forbidden there still scopes to its
  endpoint and repository), discovery search, detail, and
  re-check reads, and the Bugzilla by-id re-check. Known
  records and own filings re-check by id on every run,
  including when a search fails or none runs, so a failed
  search never strands a known record; a refusal re-checks
  nothing and the answered-but-unread rows and known records
  count unresolved instead.
- Discovery runs on every freshcrab run; there is no separate timer.
  Each run re-checks every open queue record against the server.
- One record per `PullRequestRef`, keyed by instance
  (`obs:<instance>:<id>` /
  `gitea:<instance>:<owner>/<repo>#<number>` /
  `github:<instance>:<owner>/<repo>#<number>` /
  `gitlab:<instance>:<project-id>!<iid>`). Re-discovery of a
  known ref updates the record in place, never duplicates it. The
  record persists the instance identity with its binding, credential
  reference, authority, and history; an item never migrates between
  instances. The credential reference is `<forge>:<instance>:<source>`
  — it names the credential source and never carries secret material. A ref that leaves
  the server (deleted, superseded) is marked terminal from the server
  state, never deleted locally.
- The GitHub record reference is `github:<owner>/<repo>#<number>`;
  the GitLab reference is `gitlab:<project-path>!<iid>`, keyed on
  the project path, while the handle keys on the numeric project id
  (stable across a rename). A project rename upserts a second
  record under the new reference; the old-path record is marked
  terminal by the next complete poll of that instance. A GitLab
  merge request with no derivable project path maps to no record.
- The GitHub and GitLab polls list open items only. A pull request
  or merge request that closes or merges stops appearing in the
  poll, and the next complete poll of that forge marks its record
  terminal; a truncated poll never sweeps, so an absent record is
  never marked terminal on an incomplete read. The discovery
  buckets are recomputed from the polled rows each run, so a closed
  item leaves the buckets on the next run.
- A removed instance orphans its records: a record whose instance
  is absent from the current scan stays stored with its
  last-known state, is never re-checked, and never terminalizes
  by absence; `freshcrab status` lists it under the missing
  instance, and the dispatch gate reads the instance as UNKNOWN
  (empty buckets, incomplete) instead of its last-known buckets,
  so a filing never proceeds on state the gate never read.
  Re-adding the instance re-binds by URL under the rebind rule
  and the record resumes its re-check cycle.
- Discovery binds every action endpoint of a multi-action OBS
  request: the summary and unified `show` views carry only the
  first action's endpoints (geectl `PullRequest::from_obs`), so
  when those are out of scope discovery and the re-check read
  the raw request and judge exclusion and maintenance per
  action — watched if any action is watched, the recorded
  binding naming the watched action, a failed raw read
  unresolved rather than a silent scope drop. The signal
  read does not act on that view: it reads the raw request,
  fails closed unless every action is a submit, and for a
  multi-action all-submit request binds every action to its
  exact target revision and diff through geectl's per-action
  diffs (`PullRequestClient::action_diffs`). Build, maintainer,
  exclusion, validator and diff-version signals aggregate worst-of
  over every action (a pre-release or leading-v version on any
  action surfaces over a clean bump on another); the snapshot carries the per-action bindings, and
  the comment and request-changes arms re-read the diffs
  before acting, skipping when any binding moved. A request
  with a non-submit action, a missing per-action diff, or
  endpoints that do not match its actions escalates whole.
  Accept-trivial never auto-acts on a multi-action request.
  Gitea pull requests are single-action by construction, so
  the rule does not gate Gitea acts.

## Confidence signals

All signals are read through geectl:

- Build status: green only from the request's current sources, on
  Tumbleweed and Leap 16, x86_64 and aarch64 (all green, any failed,
  still building, unknown). An older green build is no evidence. A
  Gitea PR that is not built is unknown, not green. A failure the
  devel project already has is not the submitter's. A failed build is
  the strongest negative signal.
- Review state: existing reviews on the submission (approved,
  changes-requested, asked-pending, none), per `ReviewOpinion`.
- Diff scope: what the submission changes — version-bump-only spec
  change, spec plus patch, new files, changelog entry present and
  naming the change (and naming the CVE on security updates, per the
  CVE rule in `docs/leap-and-cve.md`).
- Author trust: the submission author — freshcrab's own filings
  (known author, known pipeline), the package maintainer, a
  first-time submitter.
- Package risk: the target package — excluded or hand-maintained
  packages, core system packages, security (CVE-driven) updates.
- Server state: `PullRequestStatus` (Open, Merged, Declined,
  Withdrawn, Closed, Superseded, Deleted), draft flag, mergeable flag
  (Gitea; `None` on OBS).
- A signal read that fails (no credentials, malformed response,
  unknown state) is never read as green; the item goes to the human
  tier.

## Tiers

- Auto-actionable: every signal is green and a ruleset rule
  covers the case; a multi-action OBS request additionally
  carries a per-action diff binding for every action (see
  Discovery). The auto actions are comment and
  request-changes only.
  The queue never auto-accepts, and never auto-declines: OBS
  decline is human-only; in ruleset cases the queue comments, and
  a decline match escalates to a human with a comment, instead of
  declining.
- Mid-confidence: signals are mixed, or the case is benign but not
  covered by a rule. The item stays in the maintained queue: it is
  re-checked on every run, its signal snapshot is updated, and it
  carries a triage comment stating what is unresolved. It is never
  auto-actioned.
- Human: conflicting signals, a high-risk package, a security update
  with unclear scope, a failed signal read, or anything the ruleset
  does not cover. The item is escalated with its full context and
  parked until its server state changes or a human acts.
- Merge is human-only, in every tier. Accept is human-only, in
  every tier. The ruleset never merges and never accepts.

## Trivial fixes

- When the only findings on a submission are trivial, the queue
  comments and notifies the lowest applicable tier. It never
  auto-accepts: a behavioural change with green builds and one
  changelog-format violation has only a *detected* trivial finding,
  and the checklist cannot prove no other finding exists. Push back
  and iterate (comment, request-changes) only for non-trivial
  findings: behavior, coverage, or a claim in the submission.
- The agent does not override the lower tier immediately. Permission
  tiers run package maintainer, then project maintainer, then factory
  maintainer: the queue notifies the lowest applicable tier and a
  grace period runs before any accept or write. The grace period is
  a per-tier value in the ruleset: package maintainer 7 days,
  project maintainer 3 days, factory maintainer 1 day. During the
  grace period the item is cancelled on an owner objection, a
  binding change, or a review-state change. Learning the target
  pin is not a binding change: a grace seeded before the pin was
  learned keeps its deadline. A fix by the owner
  inside the grace period stands the agent down.
- Only after the grace period expires does the exact fix get gated
  (verified) before approval. A human approves — OBS review-approve,
  Gitea approve review — bound to the exact reviewed revision; for a
  self-authored submission the human is independent. After the
  approval, the agent applies the trivial fix as a follow-up.
- The follow-up write is bound to the approved snapshot: it carries
  the expected head (the approved revision) and uses
  expected-revision or compare-and-swap where the forge offers it. A
  head that moved since the approval stops the write — the item
  is skipped for the run and re-classifies on the next refresh, it
  never writes onto a newer head; escalation on the move is
  deferred (a post-approval move is indistinguishable from a
  during-grace move on OBS, where reviews carry no revision).
  The revisions the write pins are resolved at write time: the
  binding's recorded revision when geectl supplied one, else the
  package's current revision read live (the listing's `srcmd5`) —
  geectl supplies the target revision for an OBS request (the
  target commit from `show`, or the package's current revision
  read live when the stored binding carries none). The request
  is re-read immediately before the write, and the write
  proceeds only on the same Open request with the same recorded
  binding (the source and target repositories and the source
  commit, plus the target revision when both sides carry one —
  a Gitea base move is a different request, while an OBS search
  summary carrying no pin is the same request as a show read
  carrying one) and a fresh non-self approval. A `.changes` file over
  1 MiB is refused, and an approval timestamp must fall inside
  the freshness window around the running grace (300 s of clock
  skew either way), or the item waits for a fresh approval.
- Trivial means changelog wording and format only. Every other
  checklist finding changes what gets built or shipped and is
  non-trivial.
- Gitea: the grace tier resolves from the target repo's
  `_maintainership.json` — the package names recorded for the
  target package against the project names, unexpanded, so a
  package maintainer reached only through a project group reads
  as the package tier (the longer grace, never the shorter). A
  repo with no file proves nothing about its maintainers: the
  accept stage skips the record and retries, it never guesses a
  tier. After the grace expires and a human approves, the agent
  applies the trivial fix as a direct commit to the target
  package: the changed files read from the source repo at the
  recorded head commit into a checkout of the target package at
  the recorded base commit, proven to be the scmsync-backed
  target repo on the pull request's target branch before any
  file is written.
- OBS: the agent cannot rewrite another author's request, so the
  trivial fix lands after the human approval: the agent commits it
  directly to the accepted package, bound to the pinned reviewed
  revision. Write permission for the post-accept direct commit
  already exists. Where the submission is freshcrab's own, it
  refiles with the fix. Hold the Factory forward until the
  follow-up is in devel, so one forward carries both: the forward
  is held as policy — a second forward while one is open supersedes
  it, it is not refused. The follow-up commit passes the same gates
  as any update. Authority gates the direct commit: no accept and
  no direct commit where the acting account holds an explicit
  reviewer role on the package or project (see Authority).
- A FIXABLE verdict holds the Factory forward while the target still
  equals the reviewed source; a PR FIXABLE hold always stays.
- A verdict is recorded by the daemon reviewer stage, which records
  each staged grade through `record_graded_verdict` with the stamp
  key the grader derived from fresh forge reads. `freshcrab
  record-verdict` stages a grade; the daemon stage records it on
  the next cycle. The verdict records its grader: a FIXABLE graded
  by the submission's author is refused and records nothing, a
  borderline FIXABLE grade escalates to a human for the grade, and
  a FIXABLE grade touching secrets, auth, or the secrecy rule is
  refused.
- A contributor submission review is dispatched through a review
handover, once per daemon run, after the verdict stage: for a
non-terminal, unparked contributor record on a package the acting user
maintains, with no verdict for the current stamp key, the daemon
writes `<data-dir>/handover/review-<instance>-<handle>-<stamp-key>.json`
carrying the handle, the stamp key, and the expected grader
(`skill-incoming-review`). A record counts as needing review when
the fresh reviewer-discovery record lists its handle in the
buckets for its instance; own submissions never dispatch. One
handover per (record, stamp key): an outstanding file skips the
record, a moved head yields a new file, and a `failed` file — or a
`completed` file whose outcome never landed — re-dispatches. An
escalated record whose escalation fingerprint still matches its
current snapshot stays parked and never re-dispatches: the review
for this key already happened and its outcome escalated to a human,
so a second review is requested only once the server state changes
and the park releases. Only OBS records dispatch: the current stamp key
is re-derived from the snapshot's held stamp-key inputs, and a
Gitea key needs head and merge-base trees the snapshot does not
hold. The watcher's review agent stages its PASS/FIXABLE/BLOCK
through the existing `record-verdict` path; the reviewer stage
records it unchanged. No accept, decline, or comment comes from
the handover. See `docs/handover-watcher.md`.
- A FIXABLE record's fix work is queued as an `UpdateKind::Hotfix`
  entry and dispatched through the LLM handoff, ahead of routine
  work and behind security work. The handoff names the submission
  and the stamp key that pins the reviewed content; the graded
  finding text is not carried, so the worker re-derives which
  finding was graded by re-reviewing the pinned content. Before
  routing, an OBS record's stamp key is re-derived from the
  snapshot's held stamp-key inputs and compared with the recorded
  key: a record with no held inputs, or a key that differs,
  defers instead of routing — a key that differs means the graded
  content moved since the grade, while no held inputs means the
  key cannot be re-derived at all. A Gitea record holds no inputs
  and routes on the
  recorded key. The
  dispatcher never runs a Hotfix entry as a version bump: the
  entry carries the handoff record, and an entry without one is
  skipped. The record starts un-attempted, and each dispatch
  routing advances its attempt, so unresolvable fix work escalates
  once the per-fingerprint budget is spent instead of parking
  forever; router-created records are tasks, not failure evidence,
  so they never count toward the LLM-backend outage threshold. An
  escalated Hotfix entry takes no handoff decision (`freshcrab
  decide` refuses it): no worker applies the answer, so the fix
  work re-routes only when new content arrives, replacing the
  escalated entry.

## Ruleset

- Location and format: a separate declarative file in the repo,
  versioned with the code, so ruleset changes are reviewed like code.
  It is not a section of `config.yaml`: the ruleset is a policy
  artifact with its own version, the config is deployment settings.
- A rule names its signal pattern and its action (comment,
  request-changes, escalate-human, hold). Rules are evaluated
  in file order; the first matching rule wins; no rule matching means
  the human tier. A rule whose findings are all trivial maps to
  comment and notification of the lowest applicable tier for the
  grace period, never to auto-accept. A decline match escalates to
  a human with a comment; there is no auto-decline action.
- The ruleset carries a version. The queue record carries the ruleset
  version that produced it; a comment body never carries it.
- Fail-closed: anything the ruleset does not cover goes to the human
  tier. A ruleset that fails to load refuses the run, never falls back
  to a default-allow.
- Path resolution: `--review-ruleset` names the file; without it,
  `review_ruleset.json` in the working directory wins, else the file
  beside the config file, resolved per daemon cycle and per
  `status` invocation. A classify-stage load or classification
  failure surfaces in the daemon API state
  (`review_classification`, bannered in the UI) and degrades the
  `status` verdict (`review-ruleset` reason). A load failure
  at the verdict, handover-dispatch, or
  comment/request-changes/accept/follow-up stage updates the
  same published health, and one-shot stdout JSON carries it
  additively (`review_classification` in both the dispatch
  report and the report-only feed envelope).
- Auto comments never quote raw submission text (see Safety).

## Ruleset signals

Cheap text checks; each is something factory-auto or human Factory
reviewers decline.

### Cheap mechanical signals

- Validator registry run: `validator.status`, `validator.rules`,
  `validator.skipped` — see Validator.
- Diff-text checks on the snapshot (`diff.text_checks`), each
  positive evidence from the diff text itself, never parsed
  or executed: `patch-not-in-changes` (an added, removed, or renamed
  patch the added changelog entry never names literally;
  requests changes; a first submission's initial entry is
  exempt), `changes-not-insertion-only` (a removed
  `.changes` line; escalates), `set-badness` (an added
  `setBadness` in an rpmlintrc; escalates — the decline match
  stays human), `check-weakened` (`%check` dropped, wrapped
  in `%if 0`, masked with `|| true`, or narrowed with
  skip/exclude flags, without the reason in both
  a spec comment and a changelog line; requests changes),
  `patch-source-in-conditional` (a `Patch:`/`Source:`
  declaration added inside `%if`; requests changes), and
  `changelog-claim-unmatched` (the added entry names a patch
  the diff does not touch; escalates). The absence checks
  stay silent on a truncated diff. Checks needing the full
  file set — patch declared vs applied, orphan sources,
  signature against the keyring — are the validator
  registry's, over the file sets it already reads.
- Tarball bytes equal to the Source URL (the registry's
  source-urls rule; skipped in review — no downloader).

### Validator

The review queue runs the geectl validator registry over the OBS
file sets — source at the reviewed revision, target at current —
and classifies from the run. OBS submissions only; a Gitea record
carries no validator run. The source-urls rule is skipped in
review — no downloader, so URL mismatches stay uncovered there.
Freshcrab's EVR downgrade guard
runs beside the registry on the same file sets:
the submitted epoch/version/release against the target's on every
target kind, Factory included (the registry validator judges
`Version:` only and never runs on Tumbleweed). The registry
run is the geectl validator registry over the effective file
sets of a spec-bearing submission (a spec-less package runs
the byte/baselibs/name-target remainder beside the policy) —
patches applied, files present and referenced,
keyring/signature, stale changes, spec shape, and the rest —
with the source-policy judge and the signing-delta guard
beside it; their findings fold into the same signal.
A downgrade, or a malformed/missing deciding EVR input, is a `version-downgrade`
error finding; a first submission records the skip. An
intentional downgrade is refused unless the operator recorded
the decision as a `downgrade_overrides:` config entry naming
exactly the package, target project, and EVR pair
(`package@target filed-evr over target-evr by who -- reason`);
then grading is clean with the decision recorded as a skip
naming who decided and why, never a silent clean. The
build-counter placeholder (`<CI_CNT>.<B_CNT>`) against a
concrete release on an epoch+version tie ties equal: it is
OBS-assigned at build time, not a release value.

Signal paths on the snapshot:

- `validator.status`: `clean` | `warnings` | `errors` | `unknown` | `not-applicable`.
- `validator.rules`: the finding rule ids, in registry order.
- `validator.skipped`: the rules the run could not run, verbatim
  from the registry.
- `validator.findings`: each finding's rule, severity, and message,
  for the record and for comment rendering.
- `validator.reason`: why the status is `unknown`, when it is.
- `validator.source_srcmd5`, `validator.target_srcmd5`: the
  revisions the file sets were read at.

Status derivation: `errors` if any error finding, `warnings` if
any warning finding and no errors, `clean` otherwise, `unknown`
if the fetch failed or the run errored. A Gitea record carries
`not-applicable`: no validator run exists for it, so it matches no
validator rule and falls through to the build rules. Skipped rules
never change the status on their own; a finding with an unrecognized
severity reads as warnings, never clean.

Ruleset rules (version 8): `validator-errors` requests changes on
`validator.status` `errors`; `validator-warnings` posts a triage
comment on `warnings`, and accept stays eligible. `validator-unknown`
escalates on `unknown` (OBS records only — a Gitea record carries
`not-applicable`): a run that never graded — no single submit, a
missing source package, an unresolvable link, or a missing pin —
goes to the human tier instead of falling through to a later rule.
The validator rules are the 15th, 16th, and 17th of 29 rules, after
`failed-build-submit` and before `review-asked-pending`: a submit-side
build failure escalates first, and a validator verdict fires instead
of parking on the pending ask. Request-changes and comment bodies render rule plus
message; auto comments never quote raw submission text.

Accept-stage freshness guard (OBS records only): before an accept posts, the accept
stage re-proves the graded trees — the source re-listed at the
reviewed revision against the graded `source_srcmd5`, the target
re-listed at current. A moved target, or a linked side whose
expanded tree the listing cannot prove unchanged, re-runs the
registry on the fresh trees. The accept proceeds only on a clean
re-run with the live diff still trivial-only; anything else
refuses the accept for the run, and the next refresh re-grades
the submission. A run that never graded (`unknown`), or a graded
tree whose identity cannot be proven, refuses and escalates for a
human decision.

### Risk flags

- Changed `_service` / `_link` / `_aggregate` / `*.macros` /
  `.gitmodules`, symlinks, new binaries in sources, vendor/obscpio
  archives, a new source host, bidi or zero-width characters.

### Coordination

- A newer SR from the same project supersedes it.
- The package was removed from Factory, which makes it a new package.
- A new mandatory dependency not yet in Factory, or a paired update
  that is needed.
- A version downgrade against Factory.
- A pre-release (`~rc`, beta) or a leading `v` in `Version:`.

### Build

- Every arch and flavor the devel project enables counts, i586 and
  `_multibuild` flavors included.
- No new rpmlint `E:` against the baseline.
- `setBadness` in an rpmlintrc is an automatic decline match
  (human-only: the queue escalates and comments).
- `%check` changes: see Test suites.

### Spec

- A `Patch:` declared but not applied, or applied but not declared.
- A `Patch:` / `Source:` declared inside `%if`.
- A patch renamed only for the version bump.
- Both an obscpio and a tarball for one source.
- Unversioned `Obsoletes`; `Obsoletes` plus `Conflicts` on one name;
  a soname bump that doesn't obsolete the old library package.
- Static `.a` outside `-devel-static`.
- `update-alternatives` where Factory uses libalternatives.
- `%{?sle_version}` / `%{?sles_version}` guards.
- `%prep` or another section name inside a comment.
- A switch to a bundled library without a reason.
- A spec-cleaner diff (`--remove-groups --pkgconfig --perl --tex`).

### Sources

- `Version:` equals the tarball and the changelog header.
- The signature is checked when a keyring exists.
- No orphaned `Source` or leftover old tarball.
- Generated files match `pre_checkin.sh` when the package ships one.

### Changelog

- No bare "Update to X.Y".
- Every spec change named in the entry: dependency floors,
  subpackage or soname renames, license, a disabled `%check`. No
  claim without a matching hunk.
- Format: separators, header dates, bullets.
- CVE/boo ids only for what the diff actually fixes, cross-checked
  against the package's open VUL bugs.
- The SPDX license matches upstream's.
- Of these, only changelog wording and format count as trivial; the
  rest change what gets built or shipped.

### Test suites

- Any `%check` change is non-trivial in every tier. Triage signal,
  diff text only: a submission drops `%check`; wraps it in `%if 0`
  or a disabled bcond; masks it (`|| :`, `|| true`); adds skips
  (`--exclude`, `-k 'not …'`, `--skip`, `-j1`). The queue requests
  changes unless a spec comment and a changelog line give the
  reason. Fixes to suggest: a missing test dependency gets a
  `BuildRequires`; a test that cannot run on some arch gets
  `%ifarch` around that test or `ExclusiveArch`. Never a broad
  exclude.
- Freshcrab's own updates: the worker never files an update that
  disables or narrows `%check` without that reason. A bump that
  breaks the tests is a red build, not a reason to skip them.
- Report-only sweep, per run: "upstream ships tests but the spec
  has no `%check`". Detection needs the tarball: a `tests/` dir,
  pytest/tox config, `make check` / `ctest` / `cargo test`
  targets. The sweep lists candidates for a human. Enabling them
  is never an auto-fix: tests may need network, which OBS builds
  lack, or hours of runtime.

### Guard rules

- Bot-directive refusal: no merge-ok / approve line in any comment,
  review or request message.
- Message rules: prose ≤160 chars, list lines ≤100, ≤1000 total, no
  work notes, no "only says it forwards".
- Scmsync rules: no commit on a scmsync checkout; no filing against
  a scmsync'd Backports project.

## Queue state

- Storage: the one queue store — one record per ref, JSON, statuses,
  `created_at` / `updated_at`, forward-compatible loading
  (unknown fields default). Review records are keyed by ref (with
  instance), not by package, and follow a different lifecycle from
  update entries.
- Record: ref (instance-keyed), status (open, triaged, actioned,
  escalated, inconclusive, terminal), tier, signal snapshot, ruleset version,
  binding (source srcmd5 at a pinned rev, target srcmd5, or PR head
  and base — see Binding), approval evidence (approver identity,
  review-event id, approved snapshot hash — see Binding), forward
  verdict (the `ForwardVerdict` spelling decided by
  `forward::evaluate_forward`, with its decision time — submitter
  input, not an act: a recorded DUE files nothing by itself),
  review verdict (verdict, grader, stamp key, staged grade,
  hotfix membership, hold — see Trivial fixes),
  last-checked, action history (each posted comment or review with
  its server-side id).
- `inconclusive` means reconciliation could not determine whether a
  mutating act landed; the item parks for manual handling and is
  never auto-retried.
- Parked records re-open on change: an escalated record stays parked
  while its snapshot and ruleset version are unchanged. Learning
  the target pin is not a change: a record escalated before the pin
  was learned stays parked. A record
  parked before it was ever classified carries no stored ruleset
  version, so its park cannot prove itself — the next classify run
  re-opens it once; after that it parks under its real fingerprint
  until the state changes.
- Idempotency: an action is recorded with the server-side id it
  produced (comment id, review state). A re-run compares current
  server state with the recorded state and acts only on change, never
  double-posts. Before a mutating act, the queue records a durable
  action intent; a re-run reconciles the intent against the server
  (fencing token, forge idempotency key, or deterministic comment
  marker) before any repeat. A mutating item is never auto-reclaimed
  on lock expiry alone — reclamation needs server reconciliation.
  Reconciliation can end inconclusive — the server state is
  unreadable or ambiguous — and an inconclusive item parks for manual
  handling; it is never auto-retried. Deterministic comment markers
  make comments deduplicable; they do not make accepts or commits
  idempotent — those rely on a fencing token, a forge idempotency
  key, or expected-revision compare-and-swap, and where none of
  those exists the act stays human-only.
- Re-check: every run re-checks every non-terminal record. A record
  with no server change is skipped without a re-post.
- Self-filed cooldown: a submission freshcrab filed itself gets a
  24-hour cooldown before the reviewer acts on it. Recording the
  filing again restarts the cooldown from the new call; a hotfix
  record still gets the cooldown recorded, but it never holds it
  back.
- Stale reset: the update queue's convention — a record stranded in an
  in-progress state by a crashed run is reset to open on the next run,
  after server reconciliation where the record is mutating.
- Instance rebind: the instance alias is not an identity — the URL
  is persisted with the record, and an alias rebound to another URL
  is another instance, so the stored record is dropped and a fresh
  one inserted instead. Only the self-filed cooldown — and its
  expiry-notification marker — carries across the rebind; the human
  decision does not survive it.
- Instance removal: a removed instance orphans its records — a
  record whose instance left the config stays stored with its
  last-known state, is never re-checked, and never terminalizes by
  absence. The gate never sees an orphaned record: it reads only
  this run's fresh discovery, and a removed instance has no leg in
  it, so an orphan can neither pass nor fail a filing. Re-adding
  the instance re-binds by URL under the rebind rule above and the
  record resumes its re-check cycle. `freshcrab status` lists no
  orphans.
- Maintenance pool host: maintenance writes go through one Gitea
  instance, picked by the `maintenance_gitea_host` config key (the
  geectl alias of the pool host, matched case-insensitively). With
  no host named, the maintenance client uses the single buildable
  Gitea instance and refuses with a named log when there is none or
  more than one, rather than guessing. A named host that matches no
  configured instance, carries no Gitea credentials, or whose client
  does not build also refuses with the reason named — selection
  never falls back to another instance.
- Guards: `kill_switch` pauses the queue entirely; `report_only`
  suppresses all reviewer writes — comments, review-state changes,
  and follow-up writes, as well as filing; `dry_run` is the global
  guard — in dry-run the queue posts nothing and records planned
  actions in the shadow preview.

## Human handoff

- Escalation record: like the update queue's `escalation_reason` /
  `escalated_at`, persisted on the record so triage never depends on a
  captured run log. An escalated item stays parked until its server
  state changes or a human acts.
- Run report: each run lists the human-tier items with ref, tier,
  signal snapshot, ruleset version, and the exact question for the
  human. The report is the handoff; the human acts through the geectl
  `pull-request` CLI or the web UI.
- A human decision is recorded on the item (approved, declined,
  dismissed as not a queue item) so a re-run does not re-escalate the
  same submission. An approval records the approver identity, the
  server-side review-event id, and the snapshot hash of the exact
  reviewed revision; without all three it is not auditable evidence
  and authorizes no follow-up.
- The same return shape applies to the update queue: a worker that
  stops mid-item leaves a handoff record on the queue entry (target
  kind, step, progress refs, tried actions, unknown with fingerprint,
  remaining time and token allocation), a human decision recorded with
  `freshcrab decide` unparks the entry to `pending`, and the next
  dispatch resumes from the unknown step with the decision applied.
  A mechanical unknown for the LLM re-spawns the worker with the
  record instead of escalating (one re-spawn per unknown by default);
  an LLM-backend outage pauses LLM dispatch with one outage
  escalation, and a probe run that completes cleanly resumes it.

## Incoming queue

Discovery is watch-scope search. The incoming poll is the other
half: everything the acting login owns, escalated to the human.
Queue scope is ownership, never the update watch list — an item
outside the watch scope escalates exactly like one inside it.

- OBS leg, per configured instance with credentials: geectl's
  typed `incoming_requests` (own declined requests, new requests
  targeting maintained projects/packages, review-requested), the
  comments on newly seen bucket requests, and the login's unread
  comment/request/review notifications. A comment escalated from
  the comment list does not escalate again from its notification.
- GitHub leg, per configured GitHub forge with a token: by
  default the acting login's involvement queues — own pull
  requests with changes requested, review-requested,
  assigned, and items the login is mentioned in, commented
  on, or reviewed. Involved items queue only while active
  in the last 30 days and only when activity followed the
  login's own last comment or review on the item; the
  finding names the involvement reasons
  (mentioned/commented/reviewed) and that evidence, and a
  stored involved row the login has since answered stops
  presenting and purges. A configured tracking repo
  (`github_queue_repos`, e.g. `geckonia/geectl`) adds that
  repo's whole incoming queue: every open unassigned issue
  and pull request queues for triage. A configured owner
  (`github_queue_orgs`, an organization or a user login;
  both search spellings read) adds that owner's open
  unassigned queue wholesale, across every repo the owner
  has — only when the operator names it. Self-authored
  items are not needs-action and never escalate, except a
  changes-requested own pull request, and an item assigned
  to someone else never queues, whatever the relation; the
  searches exclude the login where the relation allows and
  a self-authored or assigned-elsewhere row any search
  returns is dropped. Queue scope is per host:
  `github_queue_orgs` / `github_queue_repos` serve the
  default host, any other host reads only its
  `github_queue_orgs_<HOST>` / `github_queue_repos_<HOST>`
  keys, and an owner named for one host is never searched
  on another. The queue tab names the tracking repos. An
  item escalates once per relation strength
  (changes-requested, then review-requested, then
  assigned, then involved, then org-queue/tracking): new
  activity alone never re-escalates it, a stronger
  relation does. Stored self-authored escalations and
  duplicate rows for one item prune on the next poll, a
  relation that strengthens replaces its weaker stored
  row in the same poll, and a stored escalation a complete
  poll no longer presents (merged, closed, approved past
  its ask, assigned to someone else) purges as terminal;
  the dedupe watermark stays, so pruned items stay pruned.
  A stored reviewer record a fresh detail read shows
  assigned to someone else retires as terminal, escalated
  or not. The legacy `github-authored` kind prunes only
  on the host whose poll is running.
  The OBS leg likewise drops self-authored
  incoming/review-requested SRs (comments by others on an
  own SR still escalate), purges bucket rows no bucket
  lists any more, and purges a request's findings on its
  terminal state change. One queue row lists per
  reference, under its richest kind, across reviewer
  records and incoming findings; terminal reviewer records
  are archive and never count in the queue.
  Search index lag delays an escalation. A
  query that fails (a renamed or inaccessible owner, say) keeps
  the items the other queries read and names itself in the
  warning; queries failing the same way collapse to one
  warning with a query count and examples. Only an auth
  rejection, rate limit, or refusal stops
  the remaining queries on that host. Each query collects at
  most 200 unseen items per poll and pages past already-seen
  items within the search window (ten pages of 100), so a queue
  over the cap drains over later polls, and the cap warning
  says so; unseen items past the search window do not escalate
  while the queue stays over the window, and an incomplete
  index promises nothing. Truncated searches collapse to
  one warning per reason, with a query count and examples,
  so routine cap draining never fills the banner.
- Escalate-only on both forges: the poll accepts, declines,
  comments on, marks read, merges, and reviews nothing. Every
  new finding lands in the UI queue (the `incoming` queue,
  state `escalated`) and the escalated tab with a summary, a
  proposed action, and the forge link; the webhook notification
  is the copy. Findings dedupe on a persisted watermark in the
  queue store, so a repeat poll over unchanged state is silent.
  There is no acknowledge/dismiss surface: the human acts on
  the forge, and retained escalations age out at the store cap.
- Watching nothing is loud. No OBS instance with credentials,
  no GitHub forge, a GitHub forge with no token, a skipped or
  configured-but-unscannable instance, a failed read or
  enumeration, a never-run or stale poll, or
  `incoming_poll: false` each banner in the UI and name
  themselves in the queue empty state — including when a
  refresh drains the queue to empty — instead of reading as
  an empty queue. The queue and escalated tabs state when
  the poll last ran, the arms it scanned, and the retained
  window served when the snapshot cuts it. A GitHub rate
  limit or refusal pauses that host for the poll and names
  the bound; it is not a credential rejection and other
  hosts still poll. A watch list of bare
  package names admits no repository to the review queue and
  banners the same way; qualify entries as `project/package`
  or `owner/repo`, or clear the list.
- Auth fails closed: a rejected credential is presented once,
  the poll stops, and the cycle's auth latch refuses later
  presentations. A failed read advances no watermark, so the
  next poll retries the same ground. Notifications read unread
  only: a comment already read on the web UI escalates from the
  comment leg when its request first appears, not from the
  notification leg. Per-poll caps bound a first poll over a
  long-standing queue; excess findings stay unseen — a comment
  list already read stays pending until every comment on it
  records, and a bucket finding whose comment check cannot
  queue defers whole — and escalate on later polls, with the
  deferral bannered. Deferred work is never dropped or
  marked seen.
- `incoming_poll` defaults on: reading is the whole authority,
  so it runs in report-only mode and a reload may toggle it
  either way. The kill switch pauses it.

## Notifications

- Discord and Slack webhooks notify a human when an item needs
  attention. The message carries the item handle, its state, and a
  link to the submission on the forge. Informational only: approval
  stays on the forge, and a notification never carries an approve
  action.
- With `ui_base_url` configured, the message carries a second link
  line to the item's dashboard page, after the forge link; unset
  means no UI line. The dashboard link is not part of the dedup
  key, so a base-URL change neither re-notifies nor suppresses.
- Events notify: an item lands in the human review
  queue, a self-owned submission's cooldown expires (24 hours), a
  hotfix-priority item arrives, an item becomes blocked or
  escalated, a stably unclassifiable unknown item needs human
  review (once per item and reason, re-notified on reason
  change, from the per-run notify_unknown_items sweep). The cooldown-expiry event fires once per cooldown
  period from the pipeline sweep; the hotfix-arrival event is
  recorded on the transition into hotfix membership and emitted
  by the per-run notify_hotfix_arrivals sweep. Terminal records
  never notify for either event: the ref is gone from the server.
- The review-queue landing and the escalation are wired to the
  queue itself: a record notifies when classification lands it in
  the `mid` or `human` tier (first classification, or a tier
  transition from `auto` — or unclassified — into `mid`/`human`);
  an escalation notifies on the escalation. Discovery notifies
  nothing: every in-scope open submission is upserted before
  classification runs, so notifying on discovery would post for
  items the ruleset handles as `auto`.
- One Discord URL and one Slack URL per deployment, in the
  environment (`FRESHCRAB_DISCORD_WEBHOOK_URL`,
  `FRESHCRAB_SLACK_WEBHOOK_URL`); all events are on by default.
  Only `https://` webhook URLs are accepted; any other value
  disables that channel with a warning. No URL configured means
  no notifications on that channel.
- Rate limiting is dedup by (event, item): each event notifies at
  most once per item per process, with a re-escalation on a changed
  snapshot notifying again. A failed send never fails the run; a
  later state change re-notifies.
- An event is recorded when the state change happens and sent only
  after that change is saved: a crash or a failed save before the
  send means no notification goes out for state that did not land.
- In dry-run, nothing is sent: the would-send is noted instead.

## Rollout staging

- Stage 1, report-only: discover and classify; no posts, no
  review-state changes. Proves discovery, dedup, and signals.
- Stage 2, comment-only: post triage comments on auto-actionable
  and mid-confidence items; no review-state changes.
- Stage 3, reject: request-changes for ruleset-covered cases only.
  OBS decline is human-only; the queue comments in the ruleset
  cases instead of declining. Auto-reject does not go live
  unproven: it starts only after stage 2 has run with its comments
  verified against the ruleset.
- Stage 4, trivial-fix approval: human approval plus follow-up fix,
  only for ruleset-covered trivial findings. It starts only after
  stage 3 has run with its actions verified against the ruleset. In
  stage 4, the approval is human-only, bound to the exact reviewed
  revision; the stage enables the agent's trivial-fix follow-up
  after that approval.
- Each stage starts only on an explicit go-ahead, the same gate as
  the dry-run / live switch. The kill switch pauses every stage.
- Each action (comment, request-changes, trivial-fix follow-up)
  has its own enable flag, default off. A stage going live enables
  only its own actions.
- Each run caps its actions (per-action caps and canary — see
  Per-action caps and canary). The daily SR cap does not throttle
  comments, rejects, or follow-up commits — those carry their own
  caps.
- The acting stages dispatch from the actionable list with the run's
  real config: a priority override reorders which records the stage
  acts on first, like it reorders the update dispatch.

## Per-action caps and canary

The acting stages share one action budget (`ActionBudget`): the
totals bound every kind together, the per-kind caps bound each
kind inside them.

| Kind | Per run | Per day |
|---|---|---|
| comment | 15 | 60 |
| accept | 15 | 60 |
| request-changes | 10 | 40 |
| trivial-fix follow-up | 5 | 20 |
| total, all kinds | 25 | 100 |

The kind caps sum to 45 per run, above the 25 total, so a mixed
run is still bound by the total and a kind cap bites exactly
when one kind dominates. Request-changes is tightest because it
blocks a human's submission; follow-up writes commits to other
people's branches, so it is tight too; comments are the common
triage action, so loosest. The day is 4x the run, matching the
25 to 100 ratio of the totals.

Two windows: per run (in-memory, reset every run — a daemon
restart resets it) and per UTC day (durable, read from the
records' `action_history`). An unparsable timestamp counts as
today's, so the cap fails closed.

Home: `config.yaml`, next to `daily_sr_cap` — the caps are
deployment tuning, not policy. The keys, with their defaults:

```yaml
max_review_actions_per_run: 25
max_review_actions_per_day: 100
max_comment_actions_per_run: 15
max_comment_actions_per_day: 60
max_request_changes_actions_per_run: 10
max_request_changes_actions_per_day: 40
max_follow_up_actions_per_run: 5
max_follow_up_actions_per_day: 20
max_accept_actions_per_run: 15
max_accept_actions_per_day: 60
review_canary_size: 3
```

They validate like `daily_sr_cap` (a non-negative int; a bad
value refuses the run) and default to the values above when
absent. An explicit 0 means unlimited for that cap, like the
observer budget caps. The ruleset carries no cap fields: it is signal to
action only, so a tuning change never forces a ruleset version
bump.

Canary: the first `review_canary_size` actions of a kind per
UTC day (3 by default) are the canary. The kind pauses until
every arm holding a canary record verifies it, and only then
continues to its cap. Verification re-runs every run while the
canary is outstanding: each run re-reads each canary action's
record from the server. The re-read requires the record present
and not escalated, a reference that parses, the request
readable — a failed read fails
closed — a status of Open, Merged, Withdrawn, Superseded or Closed,
the recorded binding while the request is still Open, and
the kind's own proof: the comment id
on the server, by the acting identity; the review by the
recorded reviewer, who must be the acting identity, still in
ChangesRequested state, on the recorded head when one was pinned and the
request is still Open; or the follow-up proof: a recorded snapshot
that parses, matching freshness when a token is given,
a recorded fingerprint and the action in the history,
plus the diff proof on Open or Merged; on Withdrawn or
Superseded those checks verify with no diff read. An
unresolvable acting identity never verifies a comment or a
review: the recorded id or reviewer name alone is not proof
the action is ours. A
declined request does not verify, because the
decline is new review state since the action
landed, and a deleted request does not, because its id no
longer exists. A closed request verifies for comment,
request-changes and accept — the comment or review is still
on the server, and the binding and head pins are waived once
the request left Open — but a follow-up on a closed request
stays paused, because the landing proof is inconclusive
outside Open or Merged. The gate is global
per kind: a failure on one arm pauses the kind on every arm
until that arm verifies. A canary that never verifies stays
paused for the day, and the pause is reported as a warning
naming the arm and the cause; a human decides. A canary action
on an arm that left the config is noted once
per run and no longer pauses the kind. A canary action on an
arm whose client fails to build no longer pauses the kind
either: the arm cannot verify, and its stage reports the
failed build. A canary size of 0
disables the canary: the kind never pauses on it. The canary
is not a cap: a pending canary skips the record as
canary_stopped, not a cap-hit. The 3-consecutive-failures arm
stop stays as the failure tripwire underneath it, and the
250 ms pacing between posts is unchanged.

Cap-hit: when a kind's cap is hit, further items of that kind
skip with the reason recorded — "comment cap reached (per
run)", "comment cap reached (per day)", and so on, or "review
action budget exhausted (per run/day)" when a total binds —
the stage continues with the other kinds, and the skip counts
in the stage report's `cap_stopped`. Nothing escalates on a
cap-hit: a cap is the bound working, not a failure. The next
run resumes, and the next UTC day resets the day caps. Only
landed actions consume a cap in live mode. In dry-run, planned
actions record in the shadow `action_history` and consume the
preview caps the same way, so the preview shows the cap pressure
a live run would hit; live caps are untouched.

Disclosure: `freshcrab status` shows today's per-kind usage
against the day cap — `comment 3/60, request-changes 1/40,
follow-up 0/20, total 4/100` — with "(cap reached)" on a kind
at its cap. A config that cannot be read shows the default
caps with a warning saying so, so a broken config never
blocks the read-only view.

## Reviewer capabilities and geectl dependencies

Each capability needs the geectl surface it uses to be in a geectl
release, with the freshcrab geectl pin bumped. Each capability's
implementing PR requires maintainer review before landing.

1. Review-record state file and discovery: search the OBS and Gitea
   arms, scoped, dedup, one record per ref — report-only. Needs the
   geectl pull-request read surface. The GitHub and GitLab legs poll
   the direct sources the same way, with no geectl surface. Stage 1.
2. Signal readers: build status, review state, diff scope, author,
   package risk — report-only. Needs the geectl pull-request read
   surface; build status is already in geectl. Stage 1.
3. Ruleset file and evaluator: fail-closed, first-match-wins, version
   recorded on every record — report-only. Stage 1.
4. Human handoff: escalation record and run report. Stage 1.
5. Comment action: post triage comments. Needs the geectl
   pull-request review-level act; the OBS arm also needs the
   per-action target revision and diff (see Discovery). Stage 2.
6. Request-changes action — reject. Needs the geectl
   pull-request review-level act; the OBS arm also needs the
   per-action target revision and diff (see Discovery). Stage 3.
7. Trivial-fix follow-up: after a human approval bound to the exact
   reviewed revision, the agent applies the trivial fix as a
   direct commit to the target package on both arms (or refile
   where the submission is freshcrab's own). Needs the geectl
   pull-request review-level act and the working-copy layer; the
   Gitea grace tier reads the target repo's
   `_maintainership.json`. Stage 4.
8. Parked follow-up reconcile: a daemon-cycle pass over parked
   records carrying a follow-up intent re-reads the server diff
   for the intent's refs. An empty diff records the follow-up
   landed; a still trivial-only diff clears the intent and
   requeues the record; anything else stays parked. A forge that
   answers nothing skips the item until it returns. The pass runs
   only when the follow-up stage is ready. Stage 4.

## Non-goals

- The reviewer queue never files submissions.
- The queue never auto-merges.
- The queue never auto-accepts.
- The queue never bypasses the dedup or review checks.
