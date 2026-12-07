# Crate list for the lockfile-refresh PR body, parsed from the
# `git diff` of Cargo.lock against the default branch — not from
# `cargo update` human output, whose format is unstable.
# Invoked from .github/workflows/lockfile-refresh.yml as
# `awk -f .github/workflows/lockfile-crates.awk`; tested by the
# co-located .github/workflows/lockfile-crates-test.sh.
#
# Each `[[package]]` block contributes one line:
#   - <name> <old> -> <new>   (version changed)
#   - <name> <new> (new)      (package added)
#   - <name> <old> (removed)  (package dropped)
# A block with no version change contributes nothing.
function flush() {
  if (name != "") {
    if (new != "" && old != "") printf "- %s %s -> %s\n", name, old, new;
    else if (new != "") printf "- %s %s (new)\n", name, new;
    else if (old != "") printf "- %s %s (removed)\n", name, old;
  }
  # Always clear, even when name is empty: a top-level `version = N`
  # change (the lockfile format version, outside any [[package]]
  # block) sets old/new with no name, and the next flush must not
  # carry them into the next package as a bogus line.
  name=""; old=""; new="";
}
/^[ +-]\[\[package\]\]/ { flush(); next }
/^\+name = / { name=$0; sub(/^\+name = "/, "", name); sub(/"$/, "", name); next }
/^ name = / { name=$0; sub(/^ name = "/, "", name); sub(/"$/, "", name); next }
/^-name = / { name=$0; sub(/^-name = "/, "", name); sub(/"$/, "", name); next }
/^-version = / { old=$0; sub(/^-version = "/, "", old); sub(/"$/, "", old); next }
/^\+version = / { new=$0; sub(/^\+version = "/, "", new); sub(/"$/, "", new); next }
END { flush() }
