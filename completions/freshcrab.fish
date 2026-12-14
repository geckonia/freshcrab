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
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "status" -d 'print the live unified status view: open OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, plus the store-read sections from the queue store (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "clear-backoff" -d 'clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "decide" -d 'record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "record-verdict" -d 'stage a verdict grade for a review record: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)'
complete -c freshcrab -n "__fish_freshcrab_needs_command" -f -a "heartbeat" -d 'report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag)'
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
complete -c freshcrab -n "__fish_freshcrab_using_subcommand status" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l package -d 'the package whose unreadable waits to clear' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand clear-backoff" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l fingerprint -d 'the fingerprint of the unknown the decision answers (step + question, as recorded on the entry) — a testing review is `testing-review:<tree>`, a graduation decision is `testing-graduation:<package>`' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l decision -d 'the decision itself: a value where the answer is one (approve / decline / a value), free text where it is not' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand decide" -l decided-by -d 'who decided' -r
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
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l step -d 'the pipeline step reached: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l branch-project -d 'the branch project the worker resolved' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l gate-stamp-tree -d 'the gate-stamp tree key for the tree under work' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l instance -d 'the instance the item lives on: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l packages -d 'check only these packages (overrides the config list). Repeatable; each use takes one package. Global: available after a subcommand too (`status --packages foo`)' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l packages-file -d 'check only the packages listed in the file (one per line, `#` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l maintainer -d 'check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global: available after a subcommand too' -r
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -l pending-filing -d 'a filing is pending for this item'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand heartbeat" -s h -l help -d 'Print help'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "hygiene" -d 'run both project-hygiene sweeps over the resolved projects and print the findings as JSON; report-only unless --enforce'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "daemon" -d 'run the daemon loop: poll the forges, ingest submissions as review records, and run the pipeline on the planner schedule, until the monthly budget is spent'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "status" -d 'print the live unified status view: open OBS submit requests and Gitea pull requests across all configured instances, declines first, with STALE checks on the OBS rows, plus the store-read sections from the queue store (held filings, escalated entries, in-progress locks with their step and refs, parked records with their reconciliation state, review action caps)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "clear-backoff" -d 'clear the unreadable waits for one package — the retry backoff, cooldown and submitter retry the daemon waits out — and exit; dry-run by default; pass --live before clear-backoff to write (--live is a top-level flag, not a clear-backoff flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "decide" -d 'record a human decision on an escalated update-queue item and unpark it: the entry returns to pending with the decision attached, and the next dispatch resumes from the unknown step'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "record-verdict" -d 'stage a verdict grade for a review record: the daemon reviewer stage records it on the next cycle; dry-run by default, pass --live before record-verdict to write (--live is a top-level flag, not a record-verdict flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "heartbeat" -d 'report progress on a locked queue item: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag)'
complete -c freshcrab -n "__fish_freshcrab_using_subcommand help; and not __fish_seen_subcommand_from hygiene daemon status clear-backoff decide record-verdict heartbeat help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
