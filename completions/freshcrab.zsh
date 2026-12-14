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
'--step=[the pipeline step reached\: branch, bump, build, validate, file for updater entries; comment, request-changes, accept, follow-up for review records]:step:_default' \
'--branch-project=[the branch project the worker resolved]:project:_default' \
'--gate-stamp-tree=[the gate-stamp tree key for the tree under work]:tree:_default' \
'--instance=[the instance the item lives on\: the reference carries no host and the entry identity is (package, instance), so the same ref or package on two instances is two items — without this, an ambiguous target is refused]:instance:_default' \
'*--packages=[check only these packages (overrides the config list). Repeatable; each use takes one package. Global\: available after a subcommand too (\`status --packages foo\`)]:pkg:_default' \
'(--maintainer)--packages-file=[check only the packages listed in the file (one per line, \`#\` comments, blank lines skipped). Combines with --packages; conflicts with --maintainer. Global\: available after a subcommand too]:path:_default' \
'(--packages --packages-file)--maintainer=[check only the packages LOGIN maintains on OBS (membership search, role maintainer). Conflicts with --packages and --packages-file. Global\: available after a subcommand too]:login:_default' \
'--pending-filing[a filing is pending for this item]' \
'-h[Print help]' \
'--help[Print help]' \
':target -- the package (updater entry) or reference (review record) whose lock reports progress:_default' \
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
'heartbeat:report progress on a locked queue item\: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag)' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'freshcrab commands' commands "$@"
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
'heartbeat:report progress on a locked queue item\: the live executor calls this per step (and at least every 10 minutes inside a long step); dry-run by default, pass --live before heartbeat to write (--live is a top-level flag, not a heartbeat flag)' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'freshcrab help commands' commands "$@"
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
