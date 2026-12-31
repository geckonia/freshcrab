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
mkdir -p node_modules/.bin
if [ "${STUB_VALIDATOR:-broken}" = good ]; then
    printf '%s\n' '#!/usr/bin/env bash' \
        'echo html-validate-9.9.9' \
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
echo podman >>"$STUB_LOG"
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
    # $1 node version, $2 validator, $3 want: diagnostic|podman|ok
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
            if [ "$rc" -ne 0 ]; then
                echo "FAIL node $1: want success, rc=$rc out=$out" >&2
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
run_case 22.22.0 mismatch mismatch
run_case 22.21.0 broken podman-diagnostic
run_case 22.21.0 mismatch mismatch

exit "$fail"
