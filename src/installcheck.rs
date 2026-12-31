//! Merged-repo installcheck: a submission judged over the merged
//! set (target binaries with candidate replacements applied):
//! unprovided requirements, dropped capabilities the target still
//! requires, candidate file clashes. Empty evidence
//! never passes; candidate evidence parses strictly, target
//! binaries leniently, so malformed target data unrelated to the
//! replacement can pass.
//!
//! Only judged cells count; no judged cell, incomplete snapshot, or
//! empty candidate/target set is Unknown. A target binary leaves
//! when replaced by name on any arch or obsoleted; obsoletes never
//! satisfy requirements. A proven dropped output leaves with the
//! replaced binaries; a plausible provider makes sole satisfaction
//! by it Unknown, but a provider-only entry does not make its own
//! broken requirement or file overlap Unknown — only a plausible
//! dropped output proper does. A candidate requirement nothing
//! co-installable provides fails, as does a survivor requirement
//! the replacement breaks; pre-existing breakage does not.
//! Candidate/co-installable-survivor file clashes fail when
//! provably different; shared directories, identical files,
//! co-ownership pass; unprovable identity is Unknown. Usrmerge
//! aliases judge as `/usr` paths. Conflicts alone is not failure,
//! only non-co-installability; unversioned `otherproviders(...)`
//! names every other provider, other spellings fail closed.
//!
//! Candidate strictness: unjudged rich shapes, malformed
//! capability/EVR/path, duplicate name+arch, foreign arch is
//! Unknown. Well-formed foreign/source-arch rows do not install
//! in the cell; malformed spellings never read as foreign and
//! poison the verdict when they touch the replacement, judged by
//! whole atoms. Judged rich shapes: plain, `with`, `or`, `and`,
//! `if`, `if/else`; conditionals fail proven when the trigger
//! definitely fires and the required branch is unsatisfiable, or
//! an uncertain trigger's branches are both unsatisfiable — a
//! definite trigger alone proves nothing. Capability pairs the
//! verdict reads are touch-checked whole-text; non-interacting
//! pairs stay lenient. A proven failure in any judged cell fails
//! beside an Unknown. Pure over a supplied snapshot; target indexed
//! once per identity, cached bounded; no index or unbound identity
//! is Unknown.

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
