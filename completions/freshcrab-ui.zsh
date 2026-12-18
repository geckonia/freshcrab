#compdef freshcrab-ui

autoload -U is-at-least

_freshcrab-ui() {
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
'--daemon-url=[Daemon API base URL (http\://host\:port)]:DAEMON_URL:_default' \
'--bind=[Bind address for the dashboard (IP literal)]:BIND:_default' \
'--port=[Port for the dashboard]:PORT:_default' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
}

(( $+functions[_freshcrab-ui_commands] )) ||
_freshcrab-ui_commands() {
    local commands; commands=()
    _describe -t commands 'freshcrab-ui commands' commands "$@"
}

if [ "$funcstack[1]" = "_freshcrab-ui" ]; then
    _freshcrab-ui "$@"
else
    compdef _freshcrab-ui freshcrab-ui
fi
