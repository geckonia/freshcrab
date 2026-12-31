//! Merged-repo installcheck judges the merged set (target binaries, candidate
//! replacements applied): unprovided requirements, dropped capabilities still required,
//! candidate file clashes. Empty evidence never passes; candidate strict, target
//! lenient, so unrelated malformed target data can pass.
//!
//! Only judged cells count; none, incomplete snapshot, or empty candidate/target set is
//! Unknown. A target binary leaves when replaced by name (any arch) or obsoleted;
//! obsoletes never satisfy. A proven dropped output leaves with the replaced; sole
//! satisfaction by a plausible provider is Unknown; a provider-only entry's own broken
//! requirement or overlap is not — only a plausible dropped output proper makes it so.
//! A candidate requirement nothing co-installable provides fails, as does a survivor
//! requirement the replacement breaks; pre-existing breakage does not.
//! Candidate/co-installable-survivor clashes fail when provably different; shared
//! directories, identical files and the `exempt_coownership` exemptions pass; a
//! co-owned path outside them is still clash-checked; unprovable identity is Unknown.
//! Usrmerge aliases judge as `/usr` paths. Conflicts alone is not failure, only
//! non-co-installability; unversioned `otherproviders(...)` names every other provider,
//! other spellings fail closed.
//!
//! Unjudged rich shapes, malformed capability/EVR/path, duplicate name+arch or foreign
//! arch in a candidate is Unknown. Well-formed foreign/source-arch rows do not install;
//! malformed spellings never read as foreign, poison the verdict when touching the
//! replacement, judged by whole atoms. Judged rich shapes: plain, `with`, `or`, `and`,
//! `if`, `if/else`; conditionals fail proven when a definite trigger's required branch
//! is unsatisfiable, an uncertain trigger's branches are both unsatisfiable, or an
//! `if/else` trigger that cannot fire leaves an unsatisfiable fallback alone, even if
//! the required branch is satisfiable — a definite trigger alone proves nothing. Read
//! capability pairs are touch-checked whole-text; non-interacting pairs stay lenient. A
//! proven failure fails beside an Unknown. Pure over a supplied snapshot; target
//! indexed once per identity, cached bounded; no index or unbound identity is Unknown.

use crate::duplicated_binaries::{
    compat_host, malformed_arch, malformed_binary_arch, malformed_binary_name, normalized_name,
};
use crate::gates::CheckOutcome;
use crate::version::compare_dependency_evr;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

mod judge;
#[cfg(test)]
pub use judge::{ReplayCase, ReplayExpectation, replay_candidate_set};
mod snapshot;

#[cfg(test)]
pub(crate) use judge::snapshot_broken_reason;
pub use judge::{BinaryPackage, CapOp, Capability, PackageFile};
pub(crate) use judge::{
    CO_OWNED_IDENTITY_UNKNOWN, CellVerdict, Parsed, ParsedCaps, ProviderLookup, TargetIndex,
    TextForms, TouchNames, arch_in_cell, cap_names, co_installability_text_touch, co_installable,
    conditional_trigger_absent, conditional_trigger_definite, foreign_arch, group_providers,
    identity_names, malformed_identity, normalized_path, otherproviders_inner, parse_pkg,
    parsed_view, requirement_satisfied,
};
pub use judge::{
    RepoCell, RepoCellMapping, SnapshotCache, SnapshotChecksum, SnapshotIdentity, SnapshotSource,
    SourceIdentity, installcheck_outcome, installcheck_outcome_if_cached,
};
pub use judge::{snapshot_bound, unknown_only_co_owned_identity};
pub(crate) use snapshot::{cap_text, judge_cell, judge_cell_pinned};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use judge::{
    MAX_CACHED_SNAPSHOTS, cap_text_forms, installcheck_outcome_if_cached_with_cache,
    installcheck_outcome_with_cache,
};
