complete -c freshcrab-ui -l daemon-url -d 'Daemon API base URL (http://host:port)' -r
complete -c freshcrab-ui -l bind -d 'Bind address for the dashboard (IP literal)' -r
complete -c freshcrab-ui -l port -d 'Port for the dashboard' -r
complete -c freshcrab-ui -l hash-password -d 'Read a password from stdin and print its argon2id hash for FRESHCRAB_UI_PASSWORD_HASH, then exit. Pipe the password in; it is never taken from the command line'
complete -c freshcrab-ui -l discover-loopback-peers -d 'Discover the loopback-publish hairpin peers (every bridge-shaped default route\'s gateway and own address) and attest them passwordless, for a container whose published port is host-loopback only. An operator-set FRESHCRAB_UI_LOOPBACK_PEERS, empty included, wins over discovery'
complete -c freshcrab-ui -s h -l help -d 'Print help'
complete -c freshcrab-ui -s V -l version -d 'Print version'
