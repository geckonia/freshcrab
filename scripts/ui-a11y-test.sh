#!/usr/bin/env bash
# Regression tests for scripts/ui-a11y.sh validator
# probing and node version boundaries. The real script
# runs end to end in a scratch root with stub cargo,
# node, npm and podman on PATH: cargo dumps the exact
# expected page set (extracted from the script, so the
# test cannot drift from it), npm ci installs a stub
# validator, and podman records that it was reached.
# A usable node with a validator whose --version fails
# must exit nonzero naming the validator path and the
# expected version, never silently under set -e; an
# unusable node must fall through to podman.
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
while IFS= read -r file; do
    [ -n "$file" ] && : >"$FRESHCRAB_A11Y_DUMP_DIR/$file"
done <"$STUB_EXPECTED"
EOF
cat >"$tmp/bin/node" <<'EOF'
#!/usr/bin/env bash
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
run_case() {
    # $1 node version, $2 validator, $3 want: diagnostic|podman|mismatch|podman-diagnostic|ok|podman-ok
    : >"$tmp/log"
    rm -rf "$tmp/tools/ui-a11y/node_modules"
    set +e
    out="$(
        STUB_EXPECTED="$tmp/expected" STUB_LOG="$tmp/log" \
        STUB_NODE_VERSION="$1" STUB_VALIDATOR="$2" \
        PATH="$tmp/bin:$PATH" \
        bash "$tmp/scripts/ui-a11y.sh" 2>&1
    )"
    rc=$?
    set -e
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
                || ! grep -q \
                    "^validator --config $tmp/tools/ui-a11y/.htmlvalidate.json " \
                    "$tmp/log" \
                || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
                    -ne "$(wc -l <"$tmp/expected")" ] \
                || [ "$(grep -c '^npm ci' "$tmp/log")" -ne 1 ]; then
                echo "FAIL node $1: want validator over config+every dumped page after one install, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
                fail=1
            fi
            while IFS= read -r page; do
                if ! grep -q "/$page" "$tmp/log"; then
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
}
run_keep
if [ "$rc" -ne 0 ] || grep -q '^npm ' "$tmp/log" \
    || ! grep -q \
        "^validator --config $tmp/tools/ui-a11y/.htmlvalidate.json " \
        "$tmp/log" \
    || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
        -ne "$(wc -l <"$tmp/expected")" ]; then
    echo "FAIL reuse: want no install, validator runs, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{"changed":true}' >"$tmp/tools/ui-a11y/package-lock.json"
run_keep
if [ "$rc" -ne 0 ] || ! grep -q '^npm ci' "$tmp/log" \
    || ! grep -q \
        "^validator --config $tmp/tools/ui-a11y/.htmlvalidate.json " \
        "$tmp/log" \
    || [ "$(tr ' ' '\n' <"$tmp/log" | grep -c '\.html$')" \
        -ne "$(wc -l <"$tmp/expected")" ]; then
    echo "FAIL lockfile change: want reinstall+validate, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi
printf '%s\n' '{}' >"$tmp/tools/ui-a11y/package-lock.json"

# Version half of the reuse condition: stamp matches the
# restored lockfile only after a reinstall, so seed it and
# present a mismatched installed validator: the version
# mismatch alone must trigger the reinstall, whose probe
# then names the mismatch.
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$tmp/tools/ui-a11y/package-lock.json"
else
    shasum -a 256 "$tmp/tools/ui-a11y/package-lock.json"
fi | cut -d' ' -f1 \
    >"$tmp/tools/ui-a11y/node_modules/.freshcrab-ui-a11y-lock.sha256"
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
mkdir -p "$tmp/tools/ui-a11y/node_modules"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$tmp/tools/ui-a11y/package-lock.json"
else
    shasum -a 256 "$tmp/tools/ui-a11y/package-lock.json"
fi | cut -d' ' -f1 \
    >"$tmp/tools/ui-a11y/node_modules/.freshcrab-ui-a11y-lock.sha256"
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
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$tmp/tools/ui-a11y/package-lock.json"
else
    shasum -a 256 "$tmp/tools/ui-a11y/package-lock.json"
fi | cut -d' ' -f1 \
    >"$tmp/tools/ui-a11y/node_modules/.freshcrab-ui-a11y-lock.sha256"
run_keep 22.21.0 mismatch
if [ "$rc" -eq 0 ] || ! grep -q 'npm ci' "$tmp/log" \
    || ! grep -q 'installed html-validate 1.2.3' <<<"$out"; then
    echo "FAIL podman version mismatch with matching stamp: want reinstall+mismatch diagnostic, rc=$rc out=$out log=$(cat "$tmp/log")" >&2
    fail=1
fi

exit "$fail"
