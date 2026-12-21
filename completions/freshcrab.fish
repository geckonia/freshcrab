# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_freshcrab_global_optspecs
    string join \n config= packages= packages-file= maintainer= queue= review-ruleset= review-decide= dry-run live testing no-testing h/help V/version
end

function __fish_freshcrab_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_freshcrab_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_freshcrab_using_subcommand
    set -l cmd (__fish_freshcrab_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c freshcrab -n "__fish_freshcrab_needs_command" -l config -d 'path to config.yaml' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l queue -d 'path to the queue state file' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l review-ruleset -d 'path to the review ruleset file' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l review-decide -d 'record a human decision (approved | declined | dismissed) on a review item and exit' -r
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l dry-run -d 'force dry-run mode (default)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l live -d 'force live mode (writes the queue; overrides config and env)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l testing -d 'testing mode: do the real work and file nothing (the submitter holds every filing for human review); overrides config and env'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -l no-testing -d 'force live filing mode (overrides config and env; cancels --testing)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -s V -l version -d 'Print version'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "hygiene" -d 'run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "daemon" -d 'run the daemon loop: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "status" -d 'print the unified status view: store-read sections first (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps), then the acting login\'s own OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, inside a seconds-scale live budget with partial results past it'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "clear-backoff" -d 'clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "decide" -d 'record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "record-verdict" -d 'stage a verdict grade for a review record: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "heartbeat" -d 'report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead: touch the backend\'s liveness file, no queue item involved'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "event" -d 'record one board event for a queue entry, from an external orchestrator: the phase transition lands in the per-entry event journal; dry-run by default, pass --live before event to write (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "claim" -d 'take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default, pass --live before claim to write (--live is a top-level flag, not a claim flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "forward-check" -d 'print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict\'s code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "record-tokens" -d 'record metered tokens for one package and step, from an external watcher: the full split lands in the ledger and the attribution rows; dry-run by default, pass --live before record-tokens to write (--live is a top-level flag, not a record-tokens flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l config -d 'path to config.yaml (default: config.yaml, or the top-level --config when given before hygiene)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l project -d 'sweep this OBS project (repeatable; overrides the auto-populated project list)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -l enforce -d 'run the enforcement sweep instead of the report-only sweeps: delete/remove due entries after grace, with the same guards as the daemon path (open-requests guard, grace, delivery-gated notifications). Dry-run by default; pass --live before hygiene for live enforcement (--live is a top-level flag, not a hygiene flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand hygiene" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand daemon" -l config -d 'path to config.yaml (default: config.yaml, or the top-level --config when given before daemon)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand daemon" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand daemon" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand daemon" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand daemon" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l config -d 'path to config.yaml (default: config.yaml, or the top-level --config when given before status)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l limit -d 'rows shown per instance (default 40; 0 = uncapped). Declines take at most half the rows so open rows always get a share; when open rows are short, the leftover slots backfill from declines. The cut is announced' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l json -d 'print the store-read JSON document instead of the live view: open items in the board\'s open shape, counts, the budget with its attribution breakdown, and the in-flight answer; no live forge scan'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -l in-flight -d 'answer only whether work is in flight, for a restart gate: exit 0 when idle, 1 while work is live; store-read only, so the answer survives a container restart'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l package -d 'the package whose unreadable waits to clear' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l fingerprint -d 'the fingerprint of the unknown the decision answers (step + question, as recorded on the entry) — a testing review is `testing-review:<tree>`, a graduation decision is `testing-graduation:<package>`' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l decision -d 'the decision itself: a value where the answer is one (approve / decline / a value), free text where it is not' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l decided-by -d 'who decided' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l instance -d 'the instance whose entry the decision answers; required when the package exists on several instances, and the empty string selects the default instance' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l review-event-id -d 'the server-side review-event id (review items: part of the approval-evidence triple with --snapshot-hash)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l snapshot-hash -d 'the snapshot hash of the exact reviewed revision (review items: part of the approval-evidence triple with --review-event-id)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l grade -d 'the grade of the finding the verdict grades: low | nit (FIXABLE only)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l stamp-key -d 'the stamp key derived from fresh forge reads contemporaneous with the grade' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l touches-secrets -d 'the finding touches secrets (FIXABLE only)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l touches-auth -d 'the finding touches authentication (FIXABLE only)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l touches-secrecy -d 'the finding touches secrecy (FIXABLE only)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -l borderline -d 'the grade is borderline: escalate to a human for the grade instead of recording (FIXABLE only)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-verdict" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l watcher -d 'the handover backend whose watcher reports liveness (`muse` or `external`): touches `<handover-dir>/<backend>.alive` instead of reporting on a queue item — no target, no step, no refs' -r -f -a "muse\t''
external\t''"
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l step -d 'the pipeline step reached: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l branch-project -d 'the branch project the worker resolved' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l gate-stamp-tree -d 'the gate-stamp tree key for the tree under work' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l instance -d 'the instance the item lives on: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l pending-filing -d 'a filing is pending for this item'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l to -d 'the board phase the item moves to: queued, updating, gating, reviewing, fixing, ready-to-file, blocked, waiting-user' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l agent -d 'the worker recording the event (default "external")' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l event -d 'the event name printed in the board\'s line (default "transition")' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l blocker -d 'the blocker the event reports, if any' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l ask -d 'the question the human answers (waiting-user only): opens a decision' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l options -d 'the decision options, comma-separated (needs --ask)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l instance -d 'the instance the item lives on (the entry identity is (package, instance))' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l factory-version -d 'the Factory version, for a queued event creating the entry' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l upstream-version -d 'the upstream version, for a queued event creating the entry' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand event" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l worker -d 'the worker taking the lock' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l run -d 'the run the claim belongs to, recorded in the journal' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l instance -d 'the instance the item lives on (the entry identity is (package, instance))' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand claim" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -l instance -d 'the OBS instance to check on (default: the default instance)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -l json -d 'print the verdicts as JSON instead of text'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand forward-check" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l package -d 'the package the tokens belong to' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l step -d 'the step or phase the tokens were spent in' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l model -d 'the model that spent the tokens (must be priced in the config)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l backend -d 'the backend that spent the tokens (opencode | muse)' -r -f -a "opencode\t''
muse\t''"
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l input -d 'uncached input tokens' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l output -d 'output tokens' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l cache-read -d 'input tokens served from cache' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l cache-write -d 'input tokens written to cache' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand record-tokens" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "hygiene" -d 'run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "daemon" -d 'run the daemon loop: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "status" -d 'print the unified status view: store-read sections first (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps), then the acting login\'s own OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, inside a seconds-scale live budget with partial results past it'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "clear-backoff" -d 'clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "decide" -d 'record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "record-verdict" -d 'stage a verdict grade for a review record: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "heartbeat" -d 'report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag). With --watcher, report watcher liveness instead: touch the backend\'s liveness file, no queue item involved'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "event" -d 'record one board event for a queue entry, from an external orchestrator: the phase transition lands in the per-entry event journal; dry-run by default, pass --live before event to write (--live is a top-level flag, not an event flag). A queued event for an unknown item creates the entry (needs --factory-version and --upstream-version); --ask opens a decision (waiting-user only) and the notification carries the ask and its options; resolution goes through decide, not --resolve'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "claim" -d 'take the assignment lock on a queue entry for an external worker, so heartbeat, stale reclaim, and content-silence escalation work for it; dry-run by default, pass --live before claim to write (--live is a top-level flag, not a claim flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "forward-check" -d 'print the autoforward gate verdict and the forward verdict for one package, from live OBS reads, and exit with the gate verdict\'s code (0 ELIGIBLE, 3 BLOCKED, 4 NOT_YOURS, 5 UNREADABLE, 6 WRONG-DEVEL, 2 usage); read-only, it files nothing and writes nothing'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "record-tokens" -d 'record metered tokens for one package and step, from an external watcher: the full split lands in the ledger and the attribution rows; dry-run by default, pass --live before record-tokens to write (--live is a top-level flag, not a record-tokens flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat event claim forward-check record-tokens help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
