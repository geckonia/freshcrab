_freshcrab() {
    local i cur prev opts cmd
    COMPREPLY=()
    if [[ "${BASH_VERSINFO[0]}" -ge 4 ]]; then
        cur="$2"
    else
        cur="${COMP_WORDS[COMP_CWORD]}"
    fi
    prev="$3"
    cmd=""
    opts=""

    for i in "${COMP_WORDS[@]:0:COMP_CWORD}"
    do
        case "${cmd},${i}" in
            ",$1")
                cmd="freshcrab"
                ;;
            freshcrab,claim)
                cmd="freshcrab__subcmd__claim"
                ;;
            freshcrab,clear-backoff)
                cmd="freshcrab__subcmd__clear__subcmd__backoff"
                ;;
            freshcrab,daemon)
                cmd="freshcrab__subcmd__daemon"
                ;;
            freshcrab,decide)
                cmd="freshcrab__subcmd__decide"
                ;;
            freshcrab,event)
                cmd="freshcrab__subcmd__event"
                ;;
            freshcrab,forward-check)
                cmd="freshcrab__subcmd__forward__subcmd__check"
                ;;
            freshcrab,gate-stamp-identity)
                cmd="freshcrab__subcmd__gate__subcmd__stamp__subcmd__identity"
                ;;
            freshcrab,heartbeat)
                cmd="freshcrab__subcmd__heartbeat"
                ;;
            freshcrab,help)
                cmd="freshcrab__subcmd__help"
                ;;
            freshcrab,hygiene)
                cmd="freshcrab__subcmd__hygiene"
                ;;
            freshcrab,record-tokens)
                cmd="freshcrab__subcmd__record__subcmd__tokens"
                ;;
            freshcrab,record-verdict)
                cmd="freshcrab__subcmd__record__subcmd__verdict"
                ;;
            freshcrab,releaser)
                cmd="freshcrab__subcmd__releaser"
                ;;
            freshcrab,status)
                cmd="freshcrab__subcmd__status"
                ;;
            freshcrab,worker-egress-proxy)
                cmd="freshcrab__subcmd__worker__subcmd__egress__subcmd__proxy"
                ;;
            freshcrab,worker-obs)
                cmd="freshcrab__subcmd__worker__subcmd__obs"
                ;;
            freshcrab__subcmd__help,claim)
                cmd="freshcrab__subcmd__help__subcmd__claim"
                ;;
            freshcrab__subcmd__help,clear-backoff)
                cmd="freshcrab__subcmd__help__subcmd__clear__subcmd__backoff"
                ;;
            freshcrab__subcmd__help,daemon)
                cmd="freshcrab__subcmd__help__subcmd__daemon"
                ;;
            freshcrab__subcmd__help,decide)
                cmd="freshcrab__subcmd__help__subcmd__decide"
                ;;
            freshcrab__subcmd__help,event)
                cmd="freshcrab__subcmd__help__subcmd__event"
                ;;
            freshcrab__subcmd__help,forward-check)
                cmd="freshcrab__subcmd__help__subcmd__forward__subcmd__check"
                ;;
            freshcrab__subcmd__help,gate-stamp-identity)
                cmd="freshcrab__subcmd__help__subcmd__gate__subcmd__stamp__subcmd__identity"
                ;;
            freshcrab__subcmd__help,heartbeat)
                cmd="freshcrab__subcmd__help__subcmd__heartbeat"
                ;;
            freshcrab__subcmd__help,help)
                cmd="freshcrab__subcmd__help__subcmd__help"
                ;;
            freshcrab__subcmd__help,hygiene)
                cmd="freshcrab__subcmd__help__subcmd__hygiene"
                ;;
            freshcrab__subcmd__help,record-tokens)
                cmd="freshcrab__subcmd__help__subcmd__record__subcmd__tokens"
                ;;
            freshcrab__subcmd__help,record-verdict)
                cmd="freshcrab__subcmd__help__subcmd__record__subcmd__verdict"
                ;;
            freshcrab__subcmd__help,releaser)
                cmd="freshcrab__subcmd__help__subcmd__releaser"
                ;;
            freshcrab__subcmd__help,status)
                cmd="freshcrab__subcmd__help__subcmd__status"
                ;;
            freshcrab__subcmd__help,worker-egress-proxy)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__egress__subcmd__proxy"
                ;;
            freshcrab__subcmd__help,worker-obs)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,branch)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__branch"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,build-display)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__build__subcmd__display"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,build-log)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__build__subcmd__log"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,checkout)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__checkout"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,commit)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__commit"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,download-rpms)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__download__subcmd__rpms"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,ensure-specified-repository)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__ensure__subcmd__specified__subcmd__repository"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,gate-stamp-identity)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__gate__subcmd__stamp__subcmd__identity"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,list-repositories)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__list__subcmd__repositories"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,maintenance-branch)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__maintenance__subcmd__branch"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,prjconf-set)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__set"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,prjconf-show)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__show"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,rebuild)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__rebuild"
                ;;
            freshcrab__subcmd__help__subcmd__worker__subcmd__obs,source-files)
                cmd="freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__source__subcmd__files"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,branch)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__branch"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,build-display)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__build__subcmd__display"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,build-log)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__build__subcmd__log"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,checkout)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__checkout"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,commit)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__commit"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,download-rpms)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__download__subcmd__rpms"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,ensure-specified-repository)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__ensure__subcmd__specified__subcmd__repository"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,gate-stamp-identity)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__gate__subcmd__stamp__subcmd__identity"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,help)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,list-repositories)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__list__subcmd__repositories"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,maintenance-branch)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__maintenance__subcmd__branch"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,prjconf-set)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__set"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,prjconf-show)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__show"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,rebuild)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__rebuild"
                ;;
            freshcrab__subcmd__worker__subcmd__obs,source-files)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__source__subcmd__files"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,branch)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__branch"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,build-display)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__build__subcmd__display"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,build-log)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__build__subcmd__log"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,checkout)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__checkout"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,commit)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__commit"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,download-rpms)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__download__subcmd__rpms"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,ensure-specified-repository)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__ensure__subcmd__specified__subcmd__repository"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,gate-stamp-identity)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__gate__subcmd__stamp__subcmd__identity"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,help)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__help"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,list-repositories)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__list__subcmd__repositories"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,maintenance-branch)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__maintenance__subcmd__branch"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,prjconf-set)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__prjconf__subcmd__set"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,prjconf-show)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__prjconf__subcmd__show"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,rebuild)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__rebuild"
                ;;
            freshcrab__subcmd__worker__subcmd__obs__subcmd__help,source-files)
                cmd="freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__source__subcmd__files"
                ;;
            *)
                ;;
        esac
    done

    case "${cmd}" in
        freshcrab)
            opts="-h -V --config --packages --packages-file --maintainer --queue --review-ruleset --review-decide --dry-run --live --testing --no-testing --help --version hygiene daemon status clear-backoff releaser decide record-verdict heartbeat event claim forward-check gate-stamp-identity record-tokens worker-obs worker-egress-proxy help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 1 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --queue)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --review-ruleset)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --review-decide)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__claim)
            opts="-h --worker --run --instance --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --worker)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --run)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__clear__subcmd__backoff)
            opts="-h --package --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --package)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__daemon)
            opts="-h --config --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__decide)
            opts="-h --fingerprint --decision --decided-by --instance --review-event-id --snapshot-hash --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --fingerprint)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --decision)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --decided-by)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --review-event-id)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --snapshot-hash)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__event)
            opts="-h --to --agent --event --blocker --ask --options --instance --factory-version --upstream-version --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --to)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --agent)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --event)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --blocker)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --ask)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --options)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --factory-version)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --upstream-version)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__forward__subcmd__check)
            opts="-h --instance --json --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__gate__subcmd__stamp__subcmd__identity)
            opts="-h --project --package --tree --gitea-owner --gitea-repo --gitea-branch --instance --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --project)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --package)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --tree)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gitea-owner)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gitea-repo)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gitea-branch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__heartbeat)
            opts="-h --watcher --step --branch-project --gate-stamp-tree --gate-stamp-source-rev --gate-stamp-gitea-head-sha --pending-filing --instance --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --watcher)
                    COMPREPLY=($(compgen -W "muse external" -- "${cur}"))
                    return 0
                    ;;
                --step)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --branch-project)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gate-stamp-tree)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gate-stamp-source-rev)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --gate-stamp-gitea-head-sha)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help)
            opts="hygiene daemon status clear-backoff releaser decide record-verdict heartbeat event claim forward-check gate-stamp-identity record-tokens worker-obs worker-egress-proxy help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__claim)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__clear__subcmd__backoff)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__daemon)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__decide)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__event)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__forward__subcmd__check)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__gate__subcmd__stamp__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__heartbeat)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__hygiene)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__record__subcmd__tokens)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__record__subcmd__verdict)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__releaser)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__status)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__egress__subcmd__proxy)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs)
            opts="branch maintenance-branch prjconf-show prjconf-set checkout commit build-display build-log rebuild download-rpms list-repositories ensure-specified-repository source-files gate-stamp-identity"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__branch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__build__subcmd__display)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__build__subcmd__log)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__checkout)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__commit)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__download__subcmd__rpms)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__ensure__subcmd__specified__subcmd__repository)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__gate__subcmd__stamp__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__list__subcmd__repositories)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__maintenance__subcmd__branch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__set)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__show)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__rebuild)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__help__subcmd__worker__subcmd__obs__subcmd__source__subcmd__files)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__hygiene)
            opts="-h --config --project --rebuild-plan --rebuild-trigger --rebuild-state --enforce --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --project)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --rebuild-state)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__record__subcmd__tokens)
            opts="-h --package --step --model --backend --input --output --cache-read --cache-write --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --package)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --step)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --model)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --backend)
                    COMPREPLY=($(compgen -W "opencode muse" -- "${cur}"))
                    return 0
                    ;;
                --input)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --output)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cache-read)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --cache-write)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__record__subcmd__verdict)
            opts="-h --grade --touches-secrets --touches-auth --touches-secrecy --borderline --stamp-key --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --grade)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --stamp-key)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__releaser)
            opts="-h --config --instance --request --reason --by --project --package --repository --arch --workflow-project --staging --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --instance)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --request)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --reason)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --by)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --project)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --package)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --repository)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --arch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --workflow-project)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --staging)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__status)
            opts="-h --config --limit --json --in-flight --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --config)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --limit)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__egress__subcmd__proxy)
            opts="-h --socket --listen --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --socket)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --listen)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs)
            opts="-h --packages --packages-file --maintainer --help branch maintenance-branch prjconf-show prjconf-set checkout commit build-display build-log rebuild download-rpms list-repositories ensure-specified-repository source-files gate-stamp-identity help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 2 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__branch)
            opts="-h --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__build__subcmd__display)
            opts="-h --revision --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --revision)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__build__subcmd__log)
            opts="-h --repository --arch --flavor --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --repository)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --arch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --flavor)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__checkout)
            opts="-h --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__commit)
            opts="-h --message --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --message)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__download__subcmd__rpms)
            opts="-h --repository --arch --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --repository)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --arch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__ensure__subcmd__specified__subcmd__repository)
            opts="-h --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__gate__subcmd__stamp__subcmd__identity)
            opts="-h --tree --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --tree)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help)
            opts="branch maintenance-branch prjconf-show prjconf-set checkout commit build-display build-log rebuild download-rpms list-repositories ensure-specified-repository source-files gate-stamp-identity help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__branch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__build__subcmd__display)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__build__subcmd__log)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__checkout)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__commit)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__download__subcmd__rpms)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__ensure__subcmd__specified__subcmd__repository)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__gate__subcmd__stamp__subcmd__identity)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__help)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__list__subcmd__repositories)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__maintenance__subcmd__branch)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__prjconf__subcmd__set)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__prjconf__subcmd__show)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__rebuild)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__help__subcmd__source__subcmd__files)
            opts=""
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 4 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__list__subcmd__repositories)
            opts="-h --project --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --project)
                    COMPREPLY=($(compgen -W "branch devel release" -- "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__maintenance__subcmd__branch)
            opts="-h --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__set)
            opts="-h --from-file --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --from-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__prjconf__subcmd__show)
            opts="-h --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__rebuild)
            opts="-h --repository --arch --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --repository)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --arch)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
        freshcrab__subcmd__worker__subcmd__obs__subcmd__source__subcmd__files)
            opts="-h --project --packages --packages-file --maintainer --help"
            if [[ ${cur} == -* || ${COMP_CWORD} -eq 3 ]] ; then
                COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
                return 0
            fi
            case "${prev}" in
                --project)
                    COMPREPLY=($(compgen -W "branch devel release" -- "${cur}"))
                    return 0
                    ;;
                --packages)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --packages-file)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                --maintainer)
                    COMPREPLY=($(compgen -f "${cur}"))
                    return 0
                    ;;
                *)
                    COMPREPLY=()
                    ;;
            esac
            COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
            return 0
            ;;
    esac
}

if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -F _freshcrab -o nosort -o bashdefault -o default freshcrab
else
    complete -F _freshcrab -o bashdefault -o default freshcrab
fi
