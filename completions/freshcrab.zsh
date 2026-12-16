#compdef freshcrab

autoload -U is-at-least

_freshcrab() {
    typeset -A opt_args
    typeset -a _arguments_options
    local ret=1

    if is-at-least 5.2; then
        _arguments_options=(-s -S -C)
    else
        _arguments_options=(-s -C)
    fi

    local context curcontext="$curcontext" state line
    _arguments "${_arguments_options[@]}" : \
'--config=[path to config.yaml]:path:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--queue=[path to the queue state file]:path:_default' \
'--review-ruleset=[path to the review ruleset file]:path:_default' \
'--review-decide=[record a human decision (approved | declined | dismissed) on a review item and exit]:INSTANCE:_default:REF:_default:DECISION:_default' \
'(--live)--dry-run[force dry-run mode (default)]' \
'(--dry-run)--live[force live mode (writes the queue; overrides config and env)]' \
'(--no-testing)--testing[testing mode\: do the real work and file nothing (the submitter holds every filing for human review); overrides config and env]' \
'(--testing)--no-testing[force live filing mode (overrides config and env; cancels --testing)]' \
'-h[Print help (see more with '\''--help'\'')]' \
'--help[Print help (see more with '\''--help'\'')]' \
'-V[Print version]' \
'--version[Print version]' \
":: :_freshcrab_commands" \
"*::: :->freshcrab" \
&& ret=0
    case $state in
    (freshcrab)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:freshcrab-command-$line[1]:"
        case $line[1] in
            (hygiene)
_arguments "${_arguments_options[@]}" : \
'--config=[path to config.yaml (default\: config.yaml, or the top-level --config when given before hygiene)]:path:_default' \
'*--project=[sweep this OBS project (repeatable; overrides the auto-populated project list)]:project:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--enforce[run the enforcement sweep instead of the report-only sweeps\: delete/remove due entries after grace, with the same guards as the daemon path (open-requests guard, grace, delivery-gated notifications). Dry-run by default; pass --live before hygiene for live enforcement (--live is a top-level flag, not a hygiene flag)]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(daemon)
_arguments "${_arguments_options[@]}" : \
'--config=[path to config.yaml (default\: config.yaml, or the top-level --config when given before daemon)]:path:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
'--config=[path to config.yaml (default\: config.yaml, or the top-level --config when given before status)]:path:_default' \
'--limit=[rows shown per instance (default 40; 0 = uncapped). Declines take at most half the rows so open rows always get a share; when open rows are short, the leftover slots backfill from declines. The cut is announced]:n:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--json[print the store-read JSON document instead of the live view\: open items in the board'\''s open shape, counts, the budget with its attribution breakdown, and the in-flight answer; no live forge scan]' \
'--in-flight[answer only whether work is in flight, for a restart gate\: exit 0 when idle, 1 while work is live; store-read only, so the answer survives a container restart]' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(clear-backoff)
_arguments "${_arguments_options[@]}" : \
'--package=[the package whose unreadable waits to clear]:pkg:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(decide)
_arguments "${_arguments_options[@]}" : \
'--fingerprint=[the fingerprint of the unknown the decision answers (step + question, as recorded on the entry) — a testing review is \`testing-review\:<tree>\`, a graduation decision is \`testing-graduation\:<package>\`]:fingerprint:_default' \
'--decision=[the decision itself\: a value where the answer is one (approve / decline / a value), free text where it is not]:decision:_default' \
'--decided-by=[who decided]:who:_default' \
'--review-event-id=[the server-side review-event id (review items\: part of the approval-evidence triple with --snapshot-hash)]:id:_default' \
'--snapshot-hash=[the snapshot hash of the exact reviewed revision (review items\: part of the approval-evidence triple with --review-event-id)]:hash:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
':package -- the package whose escalated entry the decision answers:_default' \
&& ret=0
;;
(record-verdict)
_arguments "${_arguments_options[@]}" : \
'--grade=[the grade of the finding the verdict grades\: low | nit (FIXABLE only)]:grade:_default' \
'--stamp-key=[the stamp key derived from fresh forge reads contemporaneous with the grade]:key:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--touches-secrets[the finding touches secrets (FIXABLE only)]' \
'--touches-auth[the finding touches authentication (FIXABLE only)]' \
'--touches-secrecy[the finding touches secrecy (FIXABLE only)]' \
'--borderline[the grade is borderline\: escalate to a human for the grade instead of recording (FIXABLE only)]' \
'-h[Print help]' \
'--help[Print help]' \
':instance -- the instance the record belongs to:_default' \
':reference -- the reference the verdict grades:_default' \
':role -- the role the verdict grades:_default' \
':verdict -- the verdict\: PASS | FIXABLE | BLOCK:_default' \
':grader -- who graded it:_default' \
&& ret=0
;;
(heartbeat)
_arguments "${_arguments_options[@]}" : \
'--watcher=[the handover backend whose watcher reports liveness (\`muse\` or \`external\`)\: touches \`<handover-dir>/<backend>.alive\` instead of reporting on a queue item — no target, no step, no refs]:backend:(muse external)' \
'(--watcher)--step=[the pipeline step reached\: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records]:step:_default' \
'(--watcher)--branch-project=[the branch project the worker resolved]:project:_default' \
'(--watcher)--gate-stamp-tree=[the gate-stamp tree key for the tree under work]:tree:_default' \
'(--watcher)--instance=[the instance the item lives on\: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused]:instance:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'(--watcher)--pending-filing[a filing is pending for this item]' \
'-h[Print help]' \
'--help[Print help]' \
'::target -- the package (updater entry) or reference (review record) whose lock reports progress:_default' \
&& ret=0
;;
(event)
_arguments "${_arguments_options[@]}" : \
'--to=[the board phase the item moves to\: queued, updating, gating, reviewing, fixing, ready-to-file, blocked, waiting-user]:phase:_default' \
'--agent=[the worker recording the event (default "external")]:id:_default' \
'--event=[the event name printed in the board'\''s line (default "transition")]:name:_default' \
'--blocker=[the blocker the event reports, if any]:text:_default' \
'--ask=[the question the human answers (waiting-user only)\: opens a decision]:text:_default' \
'*--options=[the decision options, comma-separated (needs --ask)]:a,b,c:_default' \
'--instance=[the instance the item lives on (the entry identity is (package, instance))]:instance:_default' \
'--factory-version=[the Factory version, for a queued event creating the entry]:version:_default' \
'--upstream-version=[the upstream version, for a queued event creating the entry]:version:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
':package -- the package whose entry the event records:_default' \
&& ret=0
;;
(claim)
_arguments "${_arguments_options[@]}" : \
'--worker=[the worker taking the lock]:id:_default' \
'--run=[the run the claim belongs to, recorded in the journal]:id:_default' \
'--instance=[the instance the item lives on (the entry identity is (package, instance))]:instance:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
':package -- the package whose entry to claim:_default' \
&& ret=0
;;
(forward-check)
_arguments "${_arguments_options[@]}" : \
'--instance=[the OBS instance to check on (default\: the default instance)]:instance:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--json[print the verdicts as JSON instead of text]' \
'-h[Print help]' \
'--help[Print help]' \
':package -- the package to check:_default' \
&& ret=0
;;
(record-tokens)
_arguments "${_arguments_options[@]}" : \
'--package=[the package the tokens belong to]:pkg:_default' \
'--step=[the step or phase the tokens were spent in]:step:_default' \
'--model=[the model that spent the tokens (must be priced in the config)]:model:_default' \
'--backend=[the backend that spent the tokens (opencode | muse)]:backend:(opencode muse)' \
'--input=[uncached input tokens]:n:_default' \
'--output=[output tokens]:n:_default' \
'--cache-read=[input tokens served from cache]:n:_default' \
'--cache-write=[input tokens written to cache]:n:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'-h[Print help]' \
'--help[Print help]' \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
":: :_freshcrab__subcmd__help_commands" \
"*::: :->help" \
&& ret=0

    case $state in
    (help)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:freshcrab-help-command-$line[1]:"
        case $line[1] in
            (hygiene)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(daemon)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(clear-backoff)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(decide)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(record-verdict)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(heartbeat)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(event)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(claim)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(forward-check)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(record-tokens)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
        esac
    ;;
esac
}

(( $+functions[_freshcrab_commands] )) ||
_freshcrab_commands() {
    local commands; commands=(
'hygiene:run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce' \
'daemon:run the daemon loop\: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent' \
'status:print the live unified status view\: open OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, plus the store-read sections from the queue store (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps)' \
'clear-backoff:clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)' \
'decide:record a human decision on an escalated update-queue item and unpark it\: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step' \
'record-verdict:stage a verdict grade for a review record\: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)' \
'heartbeat:report progress on a locked queue item\: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead\: touch the backend'\''s liveness file, no queue item involved' \
'event:record one board event for a queue entry, from an external orchestrator\: the phase transition lands in the per-entry event journal; dry-run by default, pass --live before event to write (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve' \
'claim:take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default, pass --live before claim to write (--live is a top-level flag, not a claim flag)' \
'forward-check:print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict'\''s code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing' \
'record-tokens:record metered tokens for one package and step, from an external watcher\: the full split lands in the ledger and the attribution rows; dry-run by default, pass --live before record-tokens to write (--live is a top-level flag, not a record-tokens flag)' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'freshcrab commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__claim_commands] )) ||
_freshcrab__subcmd__claim_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab claim commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__clear-backoff_commands] )) ||
_freshcrab__subcmd__clear-backoff_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab clear-backoff commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__daemon_commands] )) ||
_freshcrab__subcmd__daemon_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab daemon commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__decide_commands] )) ||
_freshcrab__subcmd__decide_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab decide commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__event_commands] )) ||
_freshcrab__subcmd__event_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab event commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__forward-check_commands] )) ||
_freshcrab__subcmd__forward-check_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab forward-check commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__heartbeat_commands] )) ||
_freshcrab__subcmd__heartbeat_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab heartbeat commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help_commands] )) ||
_freshcrab__subcmd__help_commands() {
    local commands; commands=(
'hygiene:run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce' \
'daemon:run the daemon loop\: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent' \
'status:print the live unified status view\: open OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, plus the store-read sections from the queue store (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps)' \
'clear-backoff:clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)' \
'decide:record a human decision on an escalated update-queue item and unpark it\: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step' \
'record-verdict:stage a verdict grade for a review record\: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)' \
'heartbeat:report progress on a locked queue item\: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead\: touch the backend'\''s liveness file, no queue item involved' \
'event:record one board event for a queue entry, from an external orchestrator\: the phase transition lands in the per-entry event journal; dry-run by default, pass --live before event to write (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve' \
'claim:take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default, pass --live before claim to write (--live is a top-level flag, not a claim flag)' \
'forward-check:print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict'\''s code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing' \
'record-tokens:record metered tokens for one package and step, from an external watcher\: the full split lands in the ledger and the attribution rows; dry-run by default, pass --live before record-tokens to write (--live is a top-level flag, not a record-tokens flag)' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'freshcrab help commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__claim_commands] )) ||
_freshcrab__subcmd__help__subcmd__claim_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help claim commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__clear-backoff_commands] )) ||
_freshcrab__subcmd__help__subcmd__clear-backoff_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help clear-backoff commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__daemon_commands] )) ||
_freshcrab__subcmd__help__subcmd__daemon_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help daemon commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__decide_commands] )) ||
_freshcrab__subcmd__help__subcmd__decide_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help decide commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__event_commands] )) ||
_freshcrab__subcmd__help__subcmd__event_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help event commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__forward-check_commands] )) ||
_freshcrab__subcmd__help__subcmd__forward-check_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help forward-check commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__heartbeat_commands] )) ||
_freshcrab__subcmd__help__subcmd__heartbeat_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help heartbeat commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__help_commands] )) ||
_freshcrab__subcmd__help__subcmd__help_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help help commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__hygiene_commands] )) ||
_freshcrab__subcmd__help__subcmd__hygiene_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help hygiene commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__record-tokens_commands] )) ||
_freshcrab__subcmd__help__subcmd__record-tokens_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help record-tokens commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__record-verdict_commands] )) ||
_freshcrab__subcmd__help__subcmd__record-verdict_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help record-verdict commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__help__subcmd__status_commands] )) ||
_freshcrab__subcmd__help__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab help status commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__hygiene_commands] )) ||
_freshcrab__subcmd__hygiene_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab hygiene commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__record-tokens_commands] )) ||
_freshcrab__subcmd__record-tokens_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab record-tokens commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__record-verdict_commands] )) ||
_freshcrab__subcmd__record-verdict_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab record-verdict commands' commands "$@"
}
(( $+functions[_freshcrab__subcmd__status_commands] )) ||
_freshcrab__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab status commands' commands "$@"
}

if [ "$funcstack[1]" = "_freshcrab" ]; then
    _freshcrab "$@"
else
    compdef _freshcrab freshcrab
fi
