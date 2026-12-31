#!/usr/bin/env bash
# Regression tests for scripts/ui-a11y.sh validator
# probing and node version boundaries. The real script
# runs end to end in a scratch root with stub cargo,
# node, npm and podman on PATH: cargo dumps the exact
# expected page set (extracted from the script, so the
# test cannot drift from it) and its invocation is
# asserted verbatim, so dropping a test target or the
# dump filter cannot pass; a missing or extra dumped
# page is refused before any validator runs. npm ci
# installs a stub validator, and podman records that it
# was reached. A usable node with a validator whose
# --version fails must exit nonzero naming the validator
# path and the expected version, never silently under
# set -e; a missing node or npm, or an unusable or
# malformed node version, must fall through to podman.
# Cases that judge the version assert the probe ran, so
# an early exit cannot pass as a version judgement.
# With no usable route the terminal diagnostic names
# both routes.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/scripts" "$tmp/tools/ui-a11y" "$tmp/bin"
cp "$root/scripts/ui-a11y.sh" "$tmp/scripts/ui-a11y.sh"
printf '%s\n' '{"devDependencies":{"html-validate": "9.9.9"}}' \
    >"$tmp/tools/ui-a11y/package.json"
printf '%s\n' '{}' >"$tmp/tools/ui-a11y/package-lock.json"
awk '/^expected="/{flag=1} flag{print} flag&&/"$/{exit}' \
    "$tmp/scripts/ui-a11y.sh" \
    | sed -e 's/^expected="//' -e 's/"$//' >"$tmp/expected"

cat >"$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
printf 'cargo %s dump=%s\n' "$*" "${FRESHCRAB_A11Y_DUMP_DIR:-}" \
    >>"$STUB_LOG"
while IFS= read -r file; do
    [ -n "$file" ] || continue
    [ "$file" = "${STUB_OMIT_PAGE:-}" ] && continue
    : >"$FRESHCRAB_A11Y_DUMP_DIR/$file"
done <"$STUB_EXPECTED"
if [ -n "${STUB_EXTRA_PAGE:-}" ]; then
    : >"$FRESHCRAB_A11Y_DUMP_DIR/$STUB_EXTRA_PAGE"
fi
EOF
cat >"$tmp/bin/node" <<'EOF'
#!/usr/bin/env bash
printf 'node %s\n' "$*" >>"$STUB_LOG"
echo "v$STUB_NODE_VERSION"
EOF
cat >"$tmp/bin/npm" <<'EOF'
#!/usr/bin/env bash
printf 'npm %s\n' "$*" >>"$STUB_LOG"
mkdir -p node_modules/.bin
if [ "${STUB_VALIDATOR:-broken}" = good ]; then
    printf '%s\n' '#!/usr/bin/env bash' \
        'if [ "${1:-}" = --version ]; then echo html-validate-9.9.9; else printf "validator %s\n" "$*" >>"$STUB_LOG"; fi' \
        >node_modules/.bin/html-validate
elif [ "${STUB_VALIDATOR:-broken}" = mismatch ]; then
    printf '%s\n' '#!/usr/bin/env bash' \
        'echo html-validate-1.2.3' \
        >node_modules/.bin/html-validate
else
    printf '%s\n' '#!/usr/bin/env bash' 'exit 3' \
        >node_modules/.bin/html-validate
fi
chmod +x node_modules/.bin/html-validate
EOF
cat >"$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
printf 'podman %s\n' "$*" >>"$STUB_LOG"
case " $* " in
    *" npm "*)
        exit 0
        ;;
    *" --version "*)
        case "${STUB_VALIDATOR:-broken}" in
            good) echo html-validate-9.9.9 ;;
            mismatch) echo html-validate-1.2.3 ;;
            *) exit 3 ;;
        esac
        ;;
esac
exit 0
EOF
chmod +x "$tmp/bin/"*

fail=0
validator_ran() {
    # Anchored literal match: the log line must start
    # with the validator invocation naming this tmp
    # root, whose path is never a regex. The needle
    # rides the environment, not awk -v: GNU awk
    # escape-processes -v values, so a backslash in the
    # tmp path would mangle the needle.
    NEEDLE="validator --config $tmp/tools/ui-a11y/.htmlvalidate.json " \
        awk 'index($0, ENVIRON["NEEDLE"]) == 1 { found = 1 }
             END { exit !found }' \
        "$tmp/log"
}
page_ran() {
    # A dumped page is a whole field ending in /<page>:
    # a longer name sharing the prefix never counts.
    awk -v suffix="/$1" \
        '{ for (i = 1; i <= NF; i++) \
            if (substr($i, length($i) - length(suffix) + 1) == suffix) \
                found = 1 } \
         END { exit !found }' \
        "$tmp/log"
}

cargo_ran() {
    # The dump invocation verbatim, anchored at the log
    # line start: dropping --test auth, the a11y_dump
    # filter or --ignored, or dumping elsewhere, fails
    # here instead of passing on the stub's page set.
    NEEDLE="cargo test --locked -q -p freshcrab-ui --test webui --test auth a11y_dump -- --ignored dump=$tmp/.ui-a11y-dump." \
        awk 'index($0, ENVIRON["NEEDLE"]) == 1 { found = 1 }
             END { exit !found }' \
        "$tmp/log"
}

node_probed() {
    grep -qx 'node --version' "$tmp/log"
}

run_case() {
    # $1 node version, $2 validator, $3 want: diagnostic|podman|mismatch|podman-diagnostic|ok|podman-ok|dump-differs
    # $4 page the cargo stub omits, $5 extra page it dumps.
    : >"$tmp/log"
    rm -rf "$tmp/tools/ui-a11y/node_modules"
    set +e
    out="$(
        STUB_EXPECTED="$tmp/expected" STUB_LOG="$tmp/log" \
        STUB_NODE_VERSION="$1" STUB_VALIDATOR="$2" \
        STUB_OMIT_PAGE="${4:-}" STUB_EXTRA_PAGE="${5:-}" \
        PATH="$tmp/bin:$PATH" \
        bash "$tmp/scripts/ui-a11y.sh" 2>&1
    )"
    rc=$?
    set -e
    if ! cargo_ran; then
        echo "FAIL node $1: cargo dump invocation differs, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
    # npm is on PATH here, so every case except the dump
    # refusal (which exits before route selection) must
    # reach the version probe: a case that exits earlier
    # proves nothing about the version it names.
    if [ "$3" != dump-differs ] && ! node_probed; then
        echo "FAIL node $1: version probe never ran, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
    case "$out" in
        # Both bash wordings: older bash prints "integer
        # expression expected", bash 5.3 "integer expected".
        *"integer expression expected"* | *": integer expected"*)
            echo "FAIL node $1: version probe leaked a shell arithmetic error, out=$out" >&2
            fail=1
            ;;
    esac
    case "$3" in
        diagnostic)
            if [ "$rc" -eq 0 ] \
                || ! grep -q \
                    "node_modules/.bin/html-validate --version failed, want html-validate 9.9.9" \
                    <<<"$out"; then
                echo "FAIL node $1: want named diagnostic, rc=$rc out=$out" >&2
                fail=1
            fi
            ;;
        podman)
            if [ "$rc" -eq 0 ] || ! grep -q podman "$tmp/log"; then
                echo "FAIL node $1: want podman fallback, rc=$rc out=$out" >&2
                fail=1
            fi
            ;;
        mismatch)
            if [ "$rc" -eq 0 ] \
                || ! grep -q \
                    "installed html-validate 1.2.3 at .*node_modules/.bin/html-validate, want 9.9.9" \
                    <<<"$out"; then
                echo "FAIL node $1: want mismatch diagnostic, rc=$rc out=$out" >&2
                fail=1
            fi
            ;;
        podman-diagnostic)
            if [ "$rc" -eq 0 ] || ! grep -q podman "$tmp/log" \
                || ! grep -q \
                    "./node_modules/.bin/html-validate --version failed, want html-validate 9.9.9" \
                    <<<"$out"; then
                echo "FAIL node $1: want podman diagnostic, rc=$rc out=$out" >&2
                fail=1
            fi
            ;;
        ok)
            # Success means the validator actually ran over
            # the config and every dumped page, after one
            # install: exit status alone would pass a script
            # that skipped validation entirely.
            if [ "$rc" -ne 0 ] \
                || ! validator_ran \
                || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
                    -ne "$(wc -l <"$tmp/expected")" ] \
                || [ "$(grep -c '^npm ci' "$tmp/log")" -ne 1 ]; then
                echo "FAIL node $1: want validator over config+every dumped page after one install, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            while IFS= read -r page; do
                if ! page_ran "$page"; then
                    echo "FAIL node $1: validator missed dumped page $page" >&2
                    fail=1
                fi
            done <"$tmp/expected"
            ;;
        podman-ok)
            if [ "$rc" -ne 0 ] \
                || ! grep -qF -e \
                    '--config .htmlvalidate.json /dump/*.html' \
                    "$tmp/log" \
                || ! grep -q 'npm ci' "$tmp/log"; then
                echo "FAIL node $1: want podman install+validate, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            ;;
        dump-differs)
            # A missing or extra page refuses before any
            # install or validator, on either route.
            if [ "$rc" -eq 0 ] \
                || ! grep -qF \
                    'ui-a11y: dump file set differs from the expected pages' \
                    <<<"$out" \
                || grep -qE '^(npm|podman|validator) ' "$tmp/log"; then
                echo "FAIL dump set omit=${4:-} extra=${5:-}: want refusal before validator, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            ;;
    esac
}

# Node boundaries: ^22.22.0 or >=24.8.0 usable.
run_case 22.21.0 broken podman
run_case 22.22.0 broken diagnostic
run_case 23.0.0 broken podman
run_case 24.7.0 broken podman
run_case 24.8.0 broken diagnostic
run_case 25.0.0 broken diagnostic
run_case 22.22.0 good ok

# Reuse: the installed tree and its lockfile stamp survive
# from the ok case. A matching stamp skips the install but
# still validates; a changed lockfile reinstalls.
run_keep() {
    : >"$tmp/log"
    set +e
    out="$(
        STUB_EXPECTED="$tmp/expected" STUB_LOG="$tmp/log" \
        STUB_NODE_VERSION="${1:-22.22.0}" \
        STUB_VALIDATOR="${2:-good}" \
        PATH="$tmp/bin:$PATH" \
        bash "$tmp/scripts/ui-a11y.sh" 2>&1
    )"
    rc=$?
    set -e
    if ! cargo_ran; then
        echo "FAIL reuse: cargo dump invocation differs, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
    if ! node_probed; then
        echo "FAIL reuse: version probe never ran, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
}
run_keep
if [ "$rc" -ne 0 ] || grep -q '^npm ' "$tmp/log" \
    || ! validator_ran \
    || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
        -ne "$(wc -l <"$tmp/expected")" ]; then
    echo "FAIL reuse: want no install, validator runs, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{"changed":true}' >"$tmp/tools/ui-a11y/package-lock.json"
run_keep
if [ "$rc" -ne 0 ] || ! grep -q '^npm ci' "$tmp/log" \
    || ! validator_ran \
    || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
        -ne "$(wc -l <"$tmp/expected")" ]; then
    echo "FAIL lockfile change: want reinstall+validate, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{}' >"$tmp/tools/ui-a11y/package-lock.json"

seed_stamp() {
    mkdir -p "$tmp/tools/ui-a11y/node_modules"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$tmp/tools/ui-a11y/package-lock.json"
    else
        shasum -a 256 "$tmp/tools/ui-a11y/package-lock.json"
    fi | cut -d' ' -f1 \
        >"$tmp/tools/ui-a11y/node_modules/.freshcrab-ui-a11y-lock.sha256"
}

# Version half of the reuse condition: stamp matches the
# restored lockfile only after a reinstall, so seed it and
# present a mismatched installed validator: the version
# mismatch alone must trigger the reinstall, whose probe
# then names the mismatch.
seed_stamp
printf '%s\n' '#!/usr/bin/env bash' 'echo html-validate-1.2.3' \
    >"$tmp/tools/ui-a11y/node_modules/.bin/html-validate"
chmod +x "$tmp/tools/ui-a11y/node_modules/.bin/html-validate"
run_keep 22.22.0 mismatch
if [ "$rc" -eq 0 ] || ! grep -q '^npm ci' "$tmp/log" \
    || ! grep -q 'installed html-validate 1.2.3' <<<"$out"; then
    echo "FAIL version mismatch with matching stamp: want reinstall+mismatch diagnostic, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
run_case 22.22.0 mismatch mismatch
run_case 22.21.0 broken podman-diagnostic
run_case 22.21.0 mismatch mismatch
run_case 22.21.0 good podman-ok

# Podman reuse: the install runs inside the container, so
# seed the stamp the install would have written. A matching
# stamp skips the install but still validates; a changed
# lockfile reinstalls. Same stamp condition as the native
# branch, pinned in both.
seed_stamp
run_keep 22.21.0
if [ "$rc" -ne 0 ] || grep -q 'npm ci' "$tmp/log" \
    || ! grep -qF -e '--config .htmlvalidate.json /dump/*.html' \
        "$tmp/log"; then
    echo "FAIL podman reuse: want no install, validator runs, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{"changed":true}' >"$tmp/tools/ui-a11y/package-lock.json"
run_keep 22.21.0
if [ "$rc" -ne 0 ] || ! grep -q 'npm ci' "$tmp/log" \
    || ! grep -qF -e '--config .htmlvalidate.json /dump/*.html' \
        "$tmp/log"; then
    echo "FAIL podman lockfile change: want reinstall+validate, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{}' >"$tmp/tools/ui-a11y/package-lock.json"

# Podman version half, same shape: matching stamp, mismatched
# installed validator, reinstall must trigger and name it.
seed_stamp
run_keep 22.21.0 mismatch
if [ "$rc" -eq 0 ] || ! grep -q 'npm ci' "$tmp/log" \
    || ! grep -q 'installed html-validate 1.2.3' <<<"$out"; then
    echo "FAIL podman version mismatch with matching stamp: want reinstall+mismatch diagnostic, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi

# Malformed node output is unusable, never a shell
# arithmetic error or a usable version: it falls through
# to podman exactly like an old node.
run_case 22.x.0 good podman-ok
run_case 22..0 good podman-ok
run_case not-a-version broken podman-diagnostic
run_case '' good podman-ok

# The exact dump set is judged before the validator on
# either route: an omitted page and an extra page both
# refuse with a usable node, and with an old node whose
# only route is the podman stub.
run_case 22.22.0 good dump-differs needs-you.html
run_case 22.22.0 good dump-differs '' extra.html
run_case 22.21.0 good dump-differs needs-you.html
run_case 22.21.0 good dump-differs '' extra.html

# Isolated routes: PATH holds only the tools the script
# itself needs plus the stubs each case names, so no
# node, npm or podman leaks in from the host. Every
# early exit from the node check (no node, no npm,
# malformed or old version) is judged with podman
# available (fallback) and without it (terminal
# diagnostic naming both routes, no validator). The
# malformed and old cases carry an npm stub and assert
# the version probe ran: without npm the script exits
# before the probe and the case would prove nothing
# about the version. The missing-npm case instead keeps
# a usable node, so only the missing npm can route it
# to podman.
run_isolated() {
    # $1 label, $2 node version (empty: no node),
    # $3 npm stub (yes|no), $4 podman stub (yes|no),
    # $5 want (terminal|podman-ok), $6 probe (yes|any).
    iso="$tmp/bin-isolated-$1"
    mkdir -p "$iso"
    for tool in bash mktemp dirname basename sort sed cut cat rm mkdir; do
        ln -sf "$(command -v "$tool")" "$iso/$tool"
    done
    if command -v sha256sum >/dev/null 2>&1; then
        ln -sf "$(command -v sha256sum)" "$iso/sha256sum"
    else
        ln -sf "$(command -v shasum)" "$iso/shasum"
    fi
    cp "$tmp/bin/cargo" "$iso/cargo"
    if [ -n "$2" ]; then
        cp "$tmp/bin/node" "$iso/node"
    fi
    if [ "$3" = yes ]; then
        cp "$tmp/bin/npm" "$iso/npm"
    fi
    if [ "$4" = yes ]; then
        cp "$tmp/bin/podman" "$iso/podman"
    fi
    chmod +x "$iso/cargo"
    for stub in node npm podman; do
        if [ -f "$iso/$stub" ]; then
            chmod +x "$iso/$stub"
        fi
    done
    : >"$tmp/log"
    rm -rf "$tmp/tools/ui-a11y/node_modules"
    set +e
    out="$(
        STUB_EXPECTED="$tmp/expected" STUB_LOG="$tmp/log" \
        STUB_NODE_VERSION="$2" STUB_VALIDATOR=good \
        PATH="$iso" \
        /bin/bash "$tmp/scripts/ui-a11y.sh" 2>&1
    )"
    rc=$?
    set -e
    if ! cargo_ran; then
        echo "FAIL isolated $1: cargo dump invocation differs, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
    if [ "$6" = yes ] && ! node_probed; then
        echo "FAIL isolated $1: version probe never ran, log=$(cat "$tmp/log")" >&2
        fail=1
    fi
    case "$5" in
        terminal)
            if [ "$rc" -eq 0 ] \
                || ! grep -qF \
                    'ui-a11y: need node ^22.22.0 or >=24.8.0 with npm, or podman' \
                    <<<"$out" \
                || grep -qE '^(npm|podman|validator) ' "$tmp/log"; then
                echo "FAIL isolated $1: want named diagnostic, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            ;;
        podman-ok)
            if [ "$rc" -ne 0 ] \
                || ! grep -qF -e \
                    '--config .htmlvalidate.json /dump/*.html' \
                    "$tmp/log" \
                || grep -qE '^(npm|validator) ' "$tmp/log"; then
                echo "FAIL isolated $1: want podman fallback only, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            ;;
    esac
}
run_isolated malformed-node 22.x.0 yes no terminal yes
run_isolated old-node 22.21.0 yes no terminal yes
run_isolated no-node '' no no terminal any
run_isolated usable-node-no-npm 22.22.0 no no terminal any
run_isolated malformed-node-podman 22.x.0 yes yes podman-ok yes
run_isolated no-node-podman '' no yes podman-ok any
run_isolated usable-node-no-npm-podman 22.22.0 no yes podman-ok any

exit "$fail"
