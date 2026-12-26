//! The `abi-symbols` warning leg: exported dynamic symbols
//! removed under a soname the candidate still provides.
//!
//! Complement to `soname-abi` (`crate::gates::soname_abi_outcome`),
//! which judges soname provides including symbol-version
//! provides (`libfoo.so.1(V1)(64bit)`): an unversioned symbol
//! dropped while `libfoo.so.1` stays is invisible there and
//! breaks downstream binaries at load time. This leg compares
//! the exported defined dynamic symbols of the candidate and
//! previous builds per retained soname and architecture, by
//! symbol name only — symbol versions stay the soname leg's
//! surface, so a version drop is not reported twice.
//!
//! Warning only, never red: the leg is non-red-able like
//! `parse-surface` and `changes-range`, because a Note or
//! Unknown on a red-able leg reads NOT-PROVEN and blocks
//! filing, which is stronger than a warning. Removed symbols
//! record a Note naming the soname, arch and symbols;
//! retained symbols Pass; unjudgeable evidence (a download,
//! extract or parse failure, missing evidence, no common
//! arch) is Unknown, never a silent Pass — fail-closed in
//! what it claims, without dead-legging the run. A soname
//! dropped or bumped outright is not judged here: the
//! soname leg owns drops, bumps, renames and the
//! `soname_removal_allow:` exemption, and re-reporting every
//! symbol of a bumped soname would bury the retained-soname
//! signal this leg exists for.
//!
//! The gateway downloads candidate and previous RPMs only
//! for binaries providing a soname retained on a common
//! architecture (the worker prefilters by metadata,
//! downloads each physical repository's and shipped
//! project's own RPMs — identical filenames across them
//! can carry different bytes — and bounds the leg's total
//! downloads),
//! extracts the payload with the `rpm` crate and parses
//! ELF dynamic symbols with the `object` crate — dedicated
//! libraries, no hand-rolled RPM or ELF parsing.
//! Downloads, payload, retained ELF bytes, symbol counts
//! and the recorded detail are bounded; exceeding a bound
//! is unjudgeable, never a truncated comparison that could
//! prove a false removal or hide a real one.

use crate::gates::CheckOutcome;
use std::collections::{BTreeMap, BTreeSet};

/// The largest RPM the leg downloads into memory: the
/// transport's own 100 MiB body cap, restated here so the
/// bound holds whatever path supplied the bytes.
pub const MAX_RPM_BYTES: usize = 100 * 1024 * 1024;
/// The most soname-providing binaries one surface read
/// downloads: past this the surface is unjudgeable rather
/// than an unbounded download loop.
pub const MAX_SYMBOL_BINARIES: usize = 512;
/// The most unique RPM downloads the whole leg (previous
/// projects plus every credited candidate spelling, after
/// the retained-soname prefilter and per-repository dedupe)
/// may make: past this the comparison is unjudgeable and
/// nothing downloads.
pub const MAX_LEG_SYMBOL_BINARIES: usize = 1_024;
/// The most RPM bytes the whole leg may download: once
/// spent, further binaries are unjudgeable rather than
/// downloaded. One in-flight RPM may overshoot by its own
/// size (itself bounded by [`MAX_RPM_BYTES`]).
pub const MAX_LEG_DOWNLOAD_BYTES: usize = 512 * 1024 * 1024;
/// The most payload bytes the whole leg may extract
/// across every downloaded RPM: compressed download
/// bytes do not bound decompression work, so extracted
/// bytes carry their own leg budget.
pub const MAX_LEG_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The most payload files one RPM may carry to be judged.
/// Payload entry matching in the rpm crate rescans the
/// header entries per legacy cpio entry, so extraction
/// work grows quadratically in this count; the bound
/// keeps that work at a fraction of a second per RPM.
const MAX_PAYLOAD_FILES: usize = 8_192;
/// The largest total payload (header file sizes) judged.
const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
/// The most payload entries (library files and symlinks)
/// retained from one RPM for soname resolution.
const MAX_RETAINED_ENTRIES: usize = 16_384;
/// The most library-shaped ELF files retained from one RPM.
const MAX_RETAINED_ELF_FILES: usize = 4_096;
/// The most retained ELF bytes from one RPM.
const MAX_RETAINED_ELF_BYTES: usize = 256 * 1024 * 1024;
/// The most judged sonames one binary may provide to be
/// read; more is unjudgeable metadata, not a download list.
pub(crate) const MAX_JUDGED_SONAMES_PER_BINARY: usize = 4_096;
/// The most exported symbols one soname may carry to be judged.
const MAX_SYMBOLS_PER_SONAME: usize = 1_000_000;
/// The most dynamic-symbol entries one library may carry
/// to be judged, duplicates included: bounding only the
/// distinct exported set would let a table of duplicates
/// amplify parse work past every bound.
const MAX_DYNSYM_ENTRIES: usize = 1_000_000;
/// The most dynamic-symbol name bytes examined in one
/// library, duplicates included.
const MAX_DYNSYM_NAME_BYTES: usize = 64 * 1024 * 1024;
/// The most soname/arch entries one surface may retain.
pub(crate) const MAX_TOTAL_ENTRIES: usize = 8_192;
/// The most exported symbols one surface may retain in
/// total, across every soname and arch.
pub(crate) const MAX_TOTAL_SYMBOLS: usize = 2_000_000;
/// The most exported symbol-name bytes one surface may
/// retain in total: the count bound alone would let
/// long names retain gigabytes across many libraries.
pub(crate) const MAX_TOTAL_SYMBOL_BYTES: usize = 128 * 1024 * 1024;
/// The longest payload path (dirname plus basename) or
/// symlink target judged: cpio entry names cap at the
/// same length, and a shared long header dirname is
/// cloned per entry by the streaming reader, so path
/// metadata is bounded before that reader is built.
const MAX_PATH_BYTES: usize = 4_096;
/// The most aggregate payload path bytes one RPM may
/// carry to be judged, counted over borrowed header
/// entries before any per-entry clone.
const MAX_TOTAL_PATH_BYTES: usize = 16 * 1024 * 1024;
/// The largest RPM header (index plus data section) judged:
/// header claims are validated against the input length
/// and this bound before the `rpm` crate parses, because
/// its header parser allocates from claimed sizes before
/// reading, so a crafted claim would allocate gigabytes
/// from a tiny input past every leg bound.
const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024;
/// The most unjudgeable reasons one surface retains; the
/// rest collapse into one summary reason.
pub(crate) const MAX_RETAINED_REASONS: usize = 64;
/// The longest symbol name judged; a longer name is
/// unjudgeable evidence, not a truncated identity.
pub(crate) const MAX_SYMBOL_NAME_BYTES: usize = 4_096;
/// The most removed symbols a Note lists by name; the rest
/// count as `+N more` so a mass removal stays one line.
const MAX_LISTED_REMOVED: usize = 50;
/// The most removed-symbol name bytes a Note lists.
const MAX_LISTED_REMOVED_BYTES: usize = 4_096;
/// The most soname/arch parts a Note lists; the rest count
/// as `+N more soname(s)`.
const MAX_LISTED_SONAMES: usize = 10;
/// The most unjudgeable reasons a Note or Unknown lists.
const MAX_LISTED_REASONS: usize = 10;
/// The longest single name or reason a Note or Unknown
/// lists; longer text is display-truncated (never an
/// identity the comparison judged by).
const MAX_LISTED_TEXT_BYTES: usize = 512;
/// The most symlink hops soname resolution follows.
const MAX_SYMLINK_HOPS: usize = 16;
/// The most payload entries soname resolution may visit
/// across every judged soname of one RPM: one budget
/// shared by every matching basename and every soname, so
/// many same-basename links cannot multiply the work.
/// Exhaustion is unjudgeable, never a truncated candidate
/// set that could prove a false removal.
const MAX_RESOLUTION_VISITS: usize = 262_144;

/// Linker-generated symbols no consumer binds by name:
/// their presence follows linker flags, not the library's
/// exported ABI, so judging them would warn on flag changes.
const LINKER_SYMBOLS: [&str; 7] = [
    "_init",
    "_fini",
    "_end",
    "_edata",
    "edata",
    "__bss_start",
    "__data_start",
];

/// Retained name bytes of one symbol set.
pub(crate) fn symbol_name_bytes(symbols: &BTreeSet<String>) -> usize {
    symbols.iter().map(|name| name.len()).sum()
}

/// One retained soname's exported symbols on one arch.
/// `soname` is the canonical judged soname: the
/// symbol-version qualifier stripped (versions are the
/// soname leg's surface), the bitness qualifier kept
/// (`libfoo.so.1(64bit)`), so a 32-bit compat copy never
/// judges against the 64-bit surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SonameSymbols {
    /// The canonical judged soname.
    pub soname: String,
    /// The architecture cell the symbols were read from.
    pub arch: String,
    /// Exported defined dynamic symbol names.
    pub symbols: BTreeSet<String>,
}

/// Why part of a surface could not be judged, tagged with
/// the arch it belongs to when it belongs to one: a reason
/// on an arch the comparison does not judge (no common
/// arch there) never pollutes the judged arches' verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnjudgeableReason {
    /// The arch the reason belongs to, when arch-scoped.
    pub arch: Option<String>,
    /// The canonical soname the reason belongs to, when
    /// soname-scoped: a reason for a soname the other side
    /// does not retain never pollutes the verdict.
    pub soname: Option<String>,
    /// The reason, naming the binary and soname.
    pub reason: String,
    /// For the reason-truncation summary only: the
    /// (soname, arch) scopes of the reasons the summary
    /// collapsed, so the summary filters with the reasons
    /// it stands for — a summary over sonames the judged
    /// spelling does not retain never pollutes its
    /// verdict, and one over a retained soname stands.
    /// Empty for every ordinary reason.
    pub omitted_scopes: Vec<(Option<String>, Option<String>)>,
}

impl UnjudgeableReason {
    /// An arch-scoped unjudgeable reason.
    pub fn for_arch(arch: &str, reason: String) -> Self {
        Self {
            arch: Some(arch.to_string()),
            soname: None,
            reason,
            omitted_scopes: Vec::new(),
        }
    }

    /// A soname/arch-scoped unjudgeable reason.
    pub fn for_soname(arch: &str, soname: &str, reason: String) -> Self {
        Self {
            arch: Some(arch.to_string()),
            soname: Some(soname.to_string()),
            reason,
            omitted_scopes: Vec::new(),
        }
    }

    /// A reason applying to the whole surface.
    pub fn general(reason: String) -> Self {
        Self {
            arch: None,
            soname: None,
            reason,
            omitted_scopes: Vec::new(),
        }
    }
}

/// The canonical judged sonames of one binary, retained
/// up to `cap` distinct names: metadata past the cap is
/// reported as overflow rather than retained whole, so a
/// binary claiming unbounded sonames cannot expand the
/// leg's retained metadata before any bound judges it.
pub(crate) fn canonical_sonames_bounded(
    sonames: &[String],
    cap: usize,
) -> (BTreeSet<String>, bool) {
    let mut canonical = BTreeSet::new();
    let mut overflow = false;
    for soname in sonames {
        let name = canonical_soname(soname);
        if name.len() > MAX_SYMBOL_NAME_BYTES {
            // An over-long claimed soname is unjudgeable
            // metadata, never retained in leg keys.
            overflow = true;
            break;
        }
        if canonical.contains(&name) {
            continue;
        }
        if canonical.len() >= cap {
            // Overflow is proven; further claimed names
            // cannot change the retained set or the verdict,
            // so none is canonicalized.
            overflow = true;
            break;
        }
        canonical.insert(name);
    }
    (canonical, overflow)
}

/// One whole-binary failure (a download, extract or bound
/// failure naming no single soname) scoped per canonical
/// judged soname the binary provides: one reason per
/// soname, so a comparison retaining only some of them
/// reads the failure for its retained sonames alone and a
/// spelling retaining none of them is not polluted by it.
/// A binary providing no judged soname scopes to its arch.
/// The expansion is bounded before it is built: past the
/// retained-reason bound the rest collapse into the same
/// truncation summary [`SymbolSurface::absorb`] records,
/// carrying their scopes.
#[cfg(test)]
fn scoped_unjudgeable(
    arch: &str,
    canonical_sonames: &BTreeSet<String>,
    reason: &str,
) -> Vec<UnjudgeableReason> {
    let mut surface = SymbolSurface::default();
    surface.add_scoped_unjudgeable(arch, canonical_sonames, false, reason);
    surface.unjudgeable
}

/// One side's symbol evidence: the installed binaries read,
/// the arches they cover, the per-soname symbol sets, and
/// the reasons any part could not be judged. A surface with
/// unjudgeable reasons proves no clean comparison: beside a
/// proven removal the Note names them, alone they read
/// Unknown. A soname/arch two binaries prove with different
/// symbol sets is ambiguous and excluded from the
/// comparison (unioning the copies could mask a removal
/// from one, or prove a false one); a surface past the
/// aggregate entry/symbol bounds is bound-exceeded and
/// judges nothing.
#[derive(Debug, Clone, Eq, Default)]
pub struct SymbolSurface {
    /// Installed binaries the surface was read from.
    pub binaries: usize,
    /// Architecture cells those binaries cover.
    pub arches: BTreeSet<String>,
    /// Per-soname exported symbol sets.
    pub entries: Vec<SonameSymbols>,
    /// Canonical soname/arch keys this surface was read
    /// for (metadata truth, including keys whose download
    /// or parse failed and so carry no entry): the retained
    /// intersection scopes unjudgeable reasons.
    pub judged_keys: BTreeSet<(String, String)>,
    /// Why parts of the surface could not be judged.
    pub unjudgeable: Vec<UnjudgeableReason>,
    /// Soname/arch keys proven with differing symbol sets
    /// by different binaries: excluded, never unioned.
    pub ambiguous: BTreeSet<(String, String)>,
    /// The surface exceeded an aggregate bound: the whole
    /// comparison is unjudgeable, never truncated.
    pub bound_exceeded: bool,
    /// RPM bytes downloaded to produce this surface.
    pub downloaded_bytes: usize,
    /// Payload bytes extracted reading this surface.
    pub extracted_bytes: u64,
    /// Incremental absorb index/totals, maintained as
    /// entries are added or dropped so absorbing many
    /// fragments never rescans the union. Rebuilt when
    /// a directly constructed surface carries entries
    /// without them.
    pub(crate) entry_index: BTreeMap<(String, String), usize>,
    pub(crate) total_symbols: usize,
    pub(crate) total_symbol_bytes: usize,
}

impl PartialEq for SymbolSurface {
    fn eq(&self, other: &Self) -> bool {
        self.binaries == other.binaries
            && self.arches == other.arches
            && self.entries == other.entries
            && self.judged_keys == other.judged_keys
            && self.unjudgeable == other.unjudgeable
            && self.ambiguous == other.ambiguous
            && self.bound_exceeded == other.bound_exceeded
            && self.downloaded_bytes == other.downloaded_bytes
            && self.extracted_bytes == other.extracted_bytes
    }
}

impl SymbolSurface {
    /// Record judged soname/arch keys, bounded before
    /// expansion: past the aggregate entry bound the
    /// surface is bound-exceeded and retains no further
    /// keys, however many the metadata claims. `overflow`
    /// (canonical names past their retention cap) is
    /// bound-exceeded the same way.
    pub(crate) fn add_judged_keys(
        &mut self,
        arch: &str,
        canonical: &BTreeSet<String>,
        overflow: bool,
    ) {
        if overflow {
            self.bound_exceeded = true;
        }
        for soname in canonical {
            let key = (soname.clone(), arch.to_string());
            if self.judged_keys.contains(&key) {
                continue;
            }
            if self.judged_keys.len() >= MAX_TOTAL_ENTRIES {
                self.bound_exceeded = true;
                break;
            }
            self.judged_keys.insert(key);
        }
    }

    /// Record one whole-binary failure scoped per judged
    /// soname, bounded before expansion: at most the
    /// retained-reason bound of individual reasons is
    /// built, the rest collapse into the truncation
    /// summary carrying their (bounded) scopes, exactly
    /// as [`SymbolSurface::absorb`] collapses them. Scopes
    /// past the aggregate entry bound mark the surface
    /// bound-exceeded rather than being retained or
    /// silently dropped beside a possible Pass.
    /// `overflow` (canonical names past their retention
    /// cap) scopes the summary to the whole arch, since
    /// the unretained names cannot be scoped by name.
    pub(crate) fn add_scoped_unjudgeable(
        &mut self,
        arch: &str,
        canonical: &BTreeSet<String>,
        overflow: bool,
        reason: &str,
    ) {
        // The scopes to record, in deterministic order; an
        // empty canonical set scopes to the arch alone.
        let total = canonical.len().max(1);
        let room = MAX_RETAINED_REASONS.saturating_sub(self.unjudgeable.len());
        if total <= room && !overflow {
            if canonical.is_empty() {
                self.unjudgeable
                    .push(UnjudgeableReason::for_arch(arch, reason.to_string()));
            } else {
                for soname in canonical {
                    self.unjudgeable.push(UnjudgeableReason::for_soname(
                        arch,
                        soname,
                        reason.to_string(),
                    ));
                }
            }
            return;
        }
        // Reserve one slot for the summary; with no slot
        // free the summary merges into the reasons already
        // held instead of growing past the bound.
        let individual = room.saturating_sub(1);
        let mut omitted_scopes: Vec<(Option<String>, Option<String>)> = Vec::new();
        if canonical.is_empty() {
            if individual == 0 {
                omitted_scopes.push((None, Some(arch.to_string())));
            } else {
                self.unjudgeable
                    .push(UnjudgeableReason::for_arch(arch, reason.to_string()));
            }
        } else {
            for soname in canonical.iter().take(individual) {
                self.unjudgeable.push(UnjudgeableReason::for_soname(
                    arch,
                    soname,
                    reason.to_string(),
                ));
            }
            let omitted = total - individual;
            if omitted > MAX_TOTAL_ENTRIES {
                self.bound_exceeded = true;
            }
            omitted_scopes.extend(
                canonical
                    .iter()
                    .skip(individual)
                    .take(MAX_TOTAL_ENTRIES)
                    .map(|soname| (Some(soname.clone()), Some(arch.to_string()))),
            );
        }
        if overflow {
            omitted_scopes.push((None, Some(arch.to_string())));
        }
        self.merge_omitted_scopes(omitted_scopes);
    }

    /// Fold omitted scopes into the truncation summary,
    /// creating it in the reserved slot or merging into
    /// the summary already held; scopes past the aggregate
    /// entry bound mark the surface bound-exceeded.
    fn merge_omitted_scopes(&mut self, omitted_scopes: Vec<(Option<String>, Option<String>)>) {
        if omitted_scopes.is_empty() {
            return;
        }
        if let Some(summary) = self
            .unjudgeable
            .iter_mut()
            .find(|held| !held.omitted_scopes.is_empty())
        {
            summary.omitted_scopes.extend(omitted_scopes);
            summary.omitted_scopes.sort();
            summary.omitted_scopes.dedup();
            if summary.omitted_scopes.len() > MAX_TOTAL_ENTRIES {
                self.bound_exceeded = true;
                summary.omitted_scopes.truncate(MAX_TOTAL_ENTRIES);
            }
            return;
        }
        let mut omitted_scopes = omitted_scopes;
        omitted_scopes.sort();
        omitted_scopes.dedup();
        if omitted_scopes.len() > MAX_TOTAL_ENTRIES {
            self.bound_exceeded = true;
            omitted_scopes.truncate(MAX_TOTAL_ENTRIES);
        }
        let mut summary = UnjudgeableReason::general(
            "further unjudgeable symbol evidence omitted past the reason bound".to_string(),
        );
        summary.omitted_scopes = omitted_scopes;
        if self.unjudgeable.len() < MAX_RETAINED_REASONS {
            self.unjudgeable.push(summary);
        } else if let Some(last) = self.unjudgeable.last_mut() {
            // No slot free and no summary held: the last
            // reason collapses into the summary, carrying
            // its own scope, so the bound still holds.
            let collapsed = (last.soname.take(), last.arch.take());
            summary.omitted_scopes.push(collapsed);
            summary.omitted_scopes.sort();
            summary.omitted_scopes.dedup();
            if summary.omitted_scopes.len() > MAX_TOTAL_ENTRIES {
                self.bound_exceeded = true;
                summary.omitted_scopes.truncate(MAX_TOTAL_ENTRIES);
            }
            *last = summary;
        } else {
            self.unjudgeable.push(summary);
        }
    }

    /// Bound every retained metadata set in place: judged
    /// keys, ambiguous keys and unjudgeable reasons past
    /// their bounds mark the surface bound-exceeded and
    /// truncate (reasons into the scoped summary), never
    /// retained whole beside a comparison that could read
    /// Pass. The one truncation every path that expands
    /// metadata shares.
    pub(crate) fn bound_metadata(&mut self) {
        if self.arches.len() > MAX_TOTAL_ENTRIES
            || self
                .arches
                .iter()
                .any(|arch| arch.len() > MAX_SYMBOL_NAME_BYTES)
        {
            self.bound_exceeded = true;
            while self.arches.len() > MAX_TOTAL_ENTRIES {
                self.arches.pop_last();
            }
        }
        if self.judged_keys.len() > MAX_TOTAL_ENTRIES {
            self.bound_exceeded = true;
            while self.judged_keys.len() > MAX_TOTAL_ENTRIES {
                self.judged_keys.pop_last();
            }
        }
        self.bound_ambiguous();
        if self.unjudgeable.len() > MAX_RETAINED_REASONS {
            let omitted = self.unjudgeable.split_off(MAX_RETAINED_REASONS - 1);
            let mut omitted_scopes: Vec<(Option<String>, Option<String>)> = Vec::new();
            for reason in omitted {
                omitted_scopes.push((reason.soname, reason.arch));
                omitted_scopes.extend(reason.omitted_scopes);
            }
            self.merge_omitted_scopes(omitted_scopes);
        }
    }

    /// Merge another surface into this one: binaries and
    /// arches add, identical symbol sets judge once,
    /// differing sets for one soname/arch become ambiguous,
    /// unjudgeable reasons accumulate (bounded). Past the
    /// aggregate entry/symbol bounds the surface is
    /// bound-exceeded rather than truncated.
    pub fn absorb(&mut self, other: SymbolSurface) {
        self.absorb_ref(&other);
    }

    /// [`SymbolSurface::absorb`] over a shared fragment:
    /// the fragment stays retained by its owner (the leg
    /// download cache) and only the entries the union
    /// newly proves are copied into it, bounded by the
    /// union's aggregate bounds.
    pub(crate) fn absorb_ref(&mut self, other: &SymbolSurface) {
        self.binaries += other.binaries;
        for arch in &other.arches {
            if self.arches.len() >= MAX_TOTAL_ENTRIES && !self.arches.contains(arch) {
                self.bound_exceeded = true;
                break;
            }
            self.arches.insert(arch.clone());
        }
        self.downloaded_bytes += other.downloaded_bytes;
        self.extracted_bytes += other.extracted_bytes;
        self.bound_exceeded |= other.bound_exceeded;
        // Judged and ambiguous keys merge bounded before
        // expansion: each set is already bound-retained,
        // and the union truncates at the same bound.
        for key in &other.judged_keys {
            if self.judged_keys.len() >= MAX_TOTAL_ENTRIES && !self.judged_keys.contains(key) {
                self.bound_exceeded = true;
                break;
            }
            self.judged_keys.insert(key.clone());
        }
        for key in &other.ambiguous {
            if self.ambiguous.len() >= MAX_TOTAL_ENTRIES && !self.ambiguous.contains(key) {
                self.bound_exceeded = true;
                break;
            }
            self.ambiguous.insert(key.clone());
        }
        // Incremental index/totals: rebuilt only for a
        // directly constructed surface, then maintained
        // as entries are added or dropped, so absorbing
        // many fragments never rescans the union.
        if self.entry_index.len() != self.entries.len() {
            self.entry_index = self
                .entries
                .iter()
                .enumerate()
                .map(|(index, entry)| ((entry.soname.clone(), entry.arch.clone()), index))
                .collect();
            self.total_symbols = self.entries.iter().map(|entry| entry.symbols.len()).sum();
            self.total_symbol_bytes = self
                .entries
                .iter()
                .map(|entry| symbol_name_bytes(&entry.symbols))
                .sum();
        }
        // Entries for ambiguous keys prove nothing; drop
        // any already held so the surface never carries a
        // set the comparison must not judge.
        let mut dropped: BTreeSet<usize> = BTreeSet::new();
        for key in &other.ambiguous {
            if let Some(index) = self.entry_index.remove(key) {
                self.total_symbols -= self.entries[index].symbols.len();
                self.total_symbol_bytes -= symbol_name_bytes(&self.entries[index].symbols);
                dropped.insert(index);
            }
        }
        for entry in &other.entries {
            let key = (entry.soname.clone(), entry.arch.clone());
            if self.ambiguous.contains(&key) {
                continue;
            }
            match self.entry_index.get(&key).copied() {
                Some(index) if self.entries[index].symbols == entry.symbols => {}
                Some(index) => {
                    self.total_symbols -= self.entries[index].symbols.len();
                    self.total_symbol_bytes -= symbol_name_bytes(&self.entries[index].symbols);
                    dropped.insert(index);
                    self.entry_index.remove(&key);
                    if self.ambiguous.len() >= MAX_TOTAL_ENTRIES {
                        self.bound_exceeded = true;
                    } else {
                        self.ambiguous.insert(key);
                    }
                }
                None => {
                    if self.entries.len() - dropped.len() >= MAX_TOTAL_ENTRIES
                        || self.total_symbols + entry.symbols.len() > MAX_TOTAL_SYMBOLS
                        || self.total_symbol_bytes + symbol_name_bytes(&entry.symbols)
                            > MAX_TOTAL_SYMBOL_BYTES
                    {
                        // Bound-exceeded judges nothing; no
                        // further entry can change that.
                        self.bound_exceeded = true;
                        break;
                    }
                    self.total_symbols += entry.symbols.len();
                    self.total_symbol_bytes += symbol_name_bytes(&entry.symbols);
                    self.entry_index.insert(key, self.entries.len());
                    self.entries.push(entry.clone());
                }
            }
        }
        if !dropped.is_empty() {
            // Swap-remove dropped positions descending,
            // updating only the swapped entry's index:
            // drops cost O(dropped), never a union rescan.
            let mut positions: Vec<usize> = dropped.into_iter().collect();
            positions.sort_unstable_by(|a, b| b.cmp(a));
            for position in positions {
                let last = self.entries.len() - 1;
                if position != last {
                    let swapped = &self.entries[last];
                    self.entry_index
                        .insert((swapped.soname.clone(), swapped.arch.clone()), position);
                }
                self.entries.swap_remove(position);
            }
        }
        // Reasons accumulate bounded before expansion:
        // only the reasons that fit are copied, the rest
        // collapse into the scoped summary without being
        // cloned whole first.
        let room = MAX_RETAINED_REASONS.saturating_sub(self.unjudgeable.len());
        if other.unjudgeable.len() <= room {
            self.unjudgeable.extend(other.unjudgeable.iter().cloned());
        } else {
            let individual = room.saturating_sub(1);
            self.unjudgeable
                .extend(other.unjudgeable.iter().take(individual).cloned());
            let mut omitted_scopes: Vec<(Option<String>, Option<String>)> = Vec::new();
            for reason in other.unjudgeable.iter().skip(individual) {
                if omitted_scopes.len() > MAX_TOTAL_ENTRIES {
                    self.bound_exceeded = true;
                    break;
                }
                omitted_scopes.push((reason.soname.clone(), reason.arch.clone()));
                omitted_scopes.extend(reason.omitted_scopes.iter().cloned());
            }
            self.merge_omitted_scopes(omitted_scopes);
        }
        self.bound_metadata();
    }

    /// The ambiguous set past the aggregate entry bound is
    /// bound-exceeded and truncated, never retained whole
    /// beside a comparison that could read Pass.
    fn bound_ambiguous(&mut self) {
        if self.ambiguous.len() > MAX_TOTAL_ENTRIES {
            self.bound_exceeded = true;
            while self.ambiguous.len() > MAX_TOTAL_ENTRIES {
                self.ambiguous.pop_last();
            }
        }
    }

    /// Whether the retained entries alone exceed the
    /// aggregate bounds (a directly constructed surface
    /// that never went through [`SymbolSurface::absorb`]).
    fn aggregate_bound_exceeded(&self) -> bool {
        self.bound_exceeded
            || self.entries.len() > MAX_TOTAL_ENTRIES
            || self.ambiguous.len() > MAX_TOTAL_ENTRIES
            || self.arches.len() > MAX_TOTAL_ENTRIES
            || self.judged_keys.len() > MAX_TOTAL_ENTRIES
            || self
                .entries
                .iter()
                .map(|entry| entry.symbols.len())
                .sum::<usize>()
                > MAX_TOTAL_SYMBOLS
            || self
                .entries
                .iter()
                .map(|entry| symbol_name_bytes(&entry.symbols))
                .sum::<usize>()
                > MAX_TOTAL_SYMBOL_BYTES
    }
}

/// The previous build's symbol evidence, distinguished like
/// the soname leg's: a new package provided nothing; an
/// existing package whose symbols were not read is missing
/// evidence, not a new package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviousSymbols {
    /// Absent from the shipped project: nothing provided.
    NewPackage,
    /// The shipped binaries' symbol surface.
    Surface(SymbolSurface),
    /// Not read: the comparison did not run.
    Unread,
}

/// The canonical form of a judged soname for symbol
/// comparison: the symbol-version qualifier stripped, the
/// bitness qualifier kept. `libfoo.so.1(V1)(64bit)` and
/// `libfoo.so.1()(64bit)` both canonicalize to
/// `libfoo.so.1(64bit)`; `libfoo.so(V1)` to `libfoo.so`.
pub fn canonical_soname(judged: &str) -> String {
    let base = judged.split('(').next().unwrap_or(judged);
    match judged
        .strip_suffix("(64bit)")
        .map(|_| "(64bit)")
        .or_else(|| judged.strip_suffix("(32bit)").map(|_| "(32bit)"))
    {
        Some(bitness) => format!("{base}{bitness}"),
        None => base.to_string(),
    }
}

/// The `abi-symbols` outcome: every exported symbol the
/// previous build provided under a soname the candidate
/// still provides (same canonical soname, same arch) must
/// still be exported. Removed symbols are a Note naming
/// soname, arch and symbols — a warning, never Fail.
/// Retained symbols Pass. Missing evidence is Unknown,
/// never Pass: no candidate surface, either side unread,
/// an existing previous package with no binaries, no
/// common arch, or a surface past the aggregate bounds.
/// Only [`PreviousSymbols::NewPackage`] passes without a
/// comparison, matching the soname leg. A soname only one
/// side provides is not judged here — drops and bumps are
/// the soname leg's verdict — so no common soname is Pass,
/// not a mass-removal Note. Unjudgeable reasons on arches
/// outside the common set never pollute the verdict, and
/// ambiguous soname/arch keys (differing sets from
/// different binaries) are excluded and named, never
/// unioned.
pub fn abi_symbols_outcome(
    previous: &PreviousSymbols,
    candidate: Option<&SymbolSurface>,
) -> CheckOutcome {
    let Some(candidate) = candidate else {
        return CheckOutcome::Unknown {
            reason: "candidate symbol evidence was not read, so the symbol comparison did not run"
                .to_string(),
        };
    };
    if candidate.binaries == 0 {
        return CheckOutcome::Unknown {
            reason: "candidate build carries no binaries to judge symbols on".to_string(),
        };
    }
    let previous = match previous {
        PreviousSymbols::NewPackage => return CheckOutcome::Pass,
        PreviousSymbols::Unread => {
            return CheckOutcome::Unknown {
                reason:
                    "previous symbol evidence was not read, so the symbol comparison did not run"
                        .to_string(),
            };
        }
        PreviousSymbols::Surface(surface) if surface.binaries == 0 => {
            return CheckOutcome::Unknown {
                reason: "previous package exists but carries no binaries to judge symbols against"
                    .to_string(),
            };
        }
        PreviousSymbols::Surface(surface) => surface,
    };
    if previous.aggregate_bound_exceeded() || candidate.aggregate_bound_exceeded() {
        return CheckOutcome::Unknown {
            reason: format!(
                "abi symbol comparison unjudgeable: symbol surface exceeds the aggregate bounds ({MAX_TOTAL_ENTRIES} soname/arch entries, {MAX_TOTAL_SYMBOLS} symbols)"
            ),
        };
    }
    let common_arches: Vec<&str> = candidate
        .arches
        .intersection(&previous.arches)
        .map(String::as_str)
        .collect();
    if common_arches.is_empty() {
        return CheckOutcome::Unknown {
            reason: "candidate and previous builds share no architecture to judge the symbol comparison on"
                .to_string(),
        };
    }
    let ambiguous: BTreeSet<(&str, &str)> = previous
        .ambiguous
        .iter()
        .chain(candidate.ambiguous.iter())
        .map(|(soname, arch)| (soname.as_str(), arch.as_str()))
        .collect();
    fn by_key<'a>(
        surface: &'a SymbolSurface,
        common_arches: &[&str],
        ambiguous: &BTreeSet<(&str, &str)>,
    ) -> BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>> {
        let mut map: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
        for entry in &surface.entries {
            let key = (entry.soname.as_str(), entry.arch.as_str());
            if common_arches.contains(&entry.arch.as_str()) && !ambiguous.contains(&key) {
                map.entry(key)
                    .or_default()
                    .extend(entry.symbols.iter().map(String::as_str));
            }
        }
        map
    }
    let previous_by_key = by_key(previous, &common_arches, &ambiguous);
    let candidate_by_key = by_key(candidate, &common_arches, &ambiguous);
    // Removed symbols per retained soname/arch, sorted by
    // the map's key order so the Note is deterministic.
    let mut removed: Vec<(&str, &str, Vec<&str>)> = Vec::new();
    for ((soname, arch), previous_symbols) in &previous_by_key {
        let Some(candidate_symbols) = candidate_by_key.get(&(*soname, *arch)) else {
            continue;
        };
        let gone: Vec<&str> = previous_symbols
            .difference(candidate_symbols)
            .copied()
            .collect();
        if !gone.is_empty() {
            removed.push((soname, arch, gone));
        }
    }
    // Unjudgeable reasons for the retained soname/arch
    // keys only (judged metadata keys and proven entry
    // keys, intersected across sides), plus the ambiguous
    // keys on the common arches. A reason scoped to a
    // non-common arch or a soname the other side does not
    // retain never pollutes the verdict.
    fn keys_of(surface: &SymbolSurface) -> BTreeSet<(&str, &str)> {
        surface
            .judged_keys
            .iter()
            .map(|(soname, arch)| (soname.as_str(), arch.as_str()))
            .chain(
                surface
                    .entries
                    .iter()
                    .map(|entry| (entry.soname.as_str(), entry.arch.as_str())),
            )
            // An ambiguous key is metadata truth the surface
            // was read for, like a judged key: it retains
            // against the other side's entry/judged key.
            .chain(
                surface
                    .ambiguous
                    .iter()
                    .map(|(soname, arch)| (soname.as_str(), arch.as_str())),
            )
            .collect()
    }
    let retained_keys: BTreeSet<(&str, &str)> = keys_of(previous)
        .intersection(&keys_of(candidate))
        .copied()
        .collect();
    fn scope_retained(
        soname: Option<&str>,
        arch: Option<&str>,
        common_arches: &[&str],
        retained_keys: &BTreeSet<(&str, &str)>,
    ) -> bool {
        arch.is_none_or(|arch| common_arches.contains(&arch))
            && match (soname, arch) {
                (Some(soname), Some(arch)) => retained_keys.contains(&(soname, arch)),
                (Some(soname), None) => retained_keys.iter().any(|(held, _)| *held == soname),
                _ => true,
            }
    }
    let mut unjudgeable: Vec<String> = previous
        .unjudgeable
        .iter()
        .chain(candidate.unjudgeable.iter())
        .filter(|reason| {
            // The truncation summary stands only when a
            // reason it collapsed was in scope.
            if reason.omitted_scopes.is_empty() {
                scope_retained(
                    reason.soname.as_deref(),
                    reason.arch.as_deref(),
                    &common_arches,
                    &retained_keys,
                )
            } else {
                reason.omitted_scopes.iter().any(|(soname, arch)| {
                    scope_retained(
                        soname.as_deref(),
                        arch.as_deref(),
                        &common_arches,
                        &retained_keys,
                    )
                })
            }
        })
        .map(|reason| reason.reason.clone())
        .collect();
    for (soname, arch) in &ambiguous {
        // Ambiguous keys filter to the retained set like
        // soname-scoped reasons: ambiguity over a soname
        // this spelling does not retain (another credited
        // spelling's retained soname in the shared previous
        // surface) never pollutes its verdict.
        if common_arches.contains(arch) && retained_keys.contains(&(*soname, *arch)) {
            unjudgeable.push(format!(
                "multiple binaries provide {soname} ({arch}) with different exported symbol sets"
            ));
        }
    }
    unjudgeable.sort_unstable();
    unjudgeable.dedup();
    if removed.is_empty() {
        if unjudgeable.is_empty() {
            return CheckOutcome::Pass;
        }
        return CheckOutcome::Unknown {
            reason: format!(
                "abi symbol comparison unjudgeable: {}",
                listed_reasons(&unjudgeable)
            ),
        };
    }
    let mut listed = 0usize;
    let mut listed_bytes = 0usize;
    let mut parts: Vec<String> = Vec::new();
    for (soname, arch, gone) in removed.iter().take(MAX_LISTED_SONAMES) {
        let mut shown: Vec<&str> = Vec::new();
        for symbol in gone {
            if listed >= MAX_LISTED_REMOVED
                || listed_bytes + symbol.len() > MAX_LISTED_REMOVED_BYTES
            {
                break;
            }
            listed += 1;
            listed_bytes += symbol.len();
            shown.push(symbol);
        }
        let mut part = format!(
            "{} ({arch}): {}",
            bounded_text(soname),
            shown
                .iter()
                .map(|symbol| bounded_text(symbol))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if gone.len() > shown.len() {
            part.push_str(&format!(", +{} more", gone.len() - shown.len()));
        }
        parts.push(part);
    }
    let mut detail = format!(
        "exported symbol(s) removed under retained soname(s): {}",
        parts.join("; ")
    );
    if removed.len() > MAX_LISTED_SONAMES {
        detail.push_str(&format!(
            "; +{} more soname(s) with removed symbols",
            removed.len() - MAX_LISTED_SONAMES
        ));
    }
    if !unjudgeable.is_empty() {
        detail.push_str(&format!(
            "; unjudgeable beside the proven removal: {}",
            listed_reasons(&unjudgeable)
        ));
    }
    CheckOutcome::Note { detail }
}

/// One listed name or reason, display-truncated at a char
/// boundary past the text bound.
fn bounded_text(text: &str) -> String {
    if text.len() <= MAX_LISTED_TEXT_BYTES {
        return text.to_string();
    }
    let mut end = MAX_LISTED_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Unjudgeable reasons as one bounded list.
fn listed_reasons(reasons: &[String]) -> String {
    let shown = &reasons[..reasons.len().min(MAX_LISTED_REASONS)];
    let mut listed = shown
        .iter()
        .map(|reason| bounded_text(reason))
        .collect::<Vec<_>>()
        .join("; ");
    if reasons.len() > shown.len() {
        listed.push_str(&format!("; +{} more", reasons.len() - shown.len()));
    }
    listed
}

/// Join detail parts into one bounded line: at most
/// `max_parts` parts (deduped by the caller), each
/// display-truncated to `max_part_bytes`, the whole line
/// at most `max_bytes` plus a `+N more` count of omitted
/// parts. The worker aggregation uses it so a Note beside
/// Unknowns from many credited repositories stays one
/// bounded line.
pub fn bounded_join(
    parts: &[String],
    max_parts: usize,
    max_part_bytes: usize,
    max_bytes: usize,
) -> String {
    let mut joined = String::new();
    let mut shown = 0usize;
    for part in parts.iter().take(max_parts) {
        let part = if part.len() > max_part_bytes {
            let mut end = max_part_bytes.min(part.len());
            while !part.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...", &part[..end])
        } else {
            part.clone()
        };
        let separator = if shown == 0 { 0 } else { 2 };
        if shown > 0 && joined.len() + separator + part.len() > max_bytes {
            break;
        }
        if shown == 0 && part.len() > max_bytes {
            let mut end = max_bytes.min(part.len());
            while !part.is_char_boundary(end) {
                end -= 1;
            }
            joined = format!("{}...", &part[..end]);
            shown = 1;
            break;
        }
        if shown > 0 {
            joined.push_str("; ");
        }
        joined.push_str(&part);
        shown += 1;
    }
    if parts.len() > shown {
        joined.push_str(&format!("; +{} more", parts.len() - shown));
    }
    joined
}

/// One payload entry retained for soname resolution: a
/// library-shaped regular ELF file with its bytes and its
/// recorded `DT_SONAME`, a symlink with its target, or a
/// contentless library entry (a hardlink member whose bytes
/// ride another entry, a ghost) identified by its header
/// digest and size.
struct PayloadEntry {
    path: String,
    linkto: Option<String>,
    content: Option<Vec<u8>>,
    digest: Option<String>,
    size: usize,
    dt_soname: Option<String>,
}

impl PayloadEntry {
    fn basename(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
    fn dirname(&self) -> &str {
        self.path.rsplit_once('/').map_or("", |(dir, _)| dir)
    }
}

/// A payload path with `.` and `..` components resolved
/// lexically (`..` clamps at the root): symlink targets
/// like `../lib64/libfoo.so.1.2.3` name the same entry as
/// the absolute path they resolve to.
fn normalize_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    let joined = components.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// The path a symlink target names: absolute as recorded,
/// relative beside the link, normalized either way.
fn symlink_target_path(entry: &PayloadEntry, target: &str) -> String {
    if target.starts_with('/') {
        normalize_path(target)
    } else {
        normalize_path(&format!("{}/{target}", entry.dirname()))
    }
}

/// Validate RPM lead/signature/main header claims
/// against the input before the `rpm` crate parses:
/// claimed index/data sizes and per-entry item counts
/// must fit the bytes actually present and the header
/// bound, so no allocation is sized by an unchecked
/// claim. This judges claims only; parsing stays with
/// the crate.
fn validate_rpm_header_claims(bytes: &[u8]) -> Result<usize, String> {
    // Lead: 96 bytes, then the signature header padded
    // to an 8-byte boundary, then the main header.
    if bytes.len() < 96 + 16 || bytes[..4] != [0xed, 0xab, 0xee, 0xdb] {
        return Err("RPM lead does not parse".to_string());
    }
    let mut offset = 96usize;
    // Aggregate claimed parsed size across every entry
    // of both headers: aliased entries each retain a
    // full parsed copy in the crate, so per-entry bounds
    // alone amplify quadratically in header size.
    let mut claimed_parsed: u64 = 0;
    for signature in [true, false] {
        if bytes.len() < offset + 16 || bytes[offset..offset + 3] != [0x8e, 0xad, 0xe8] {
            return Err("RPM header does not parse".to_string());
        }
        let read_u32 =
            |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as u64;
        let entries = read_u32(offset + 8);
        let data_bytes = read_u32(offset + 12);
        let header_bytes = 16 + entries * 16 + data_bytes;
        if header_bytes > MAX_HEADER_BYTES || offset as u64 + header_bytes > bytes.len() as u64 {
            return Err(format!(
                "RPM header claims {header_bytes} bytes, over the {MAX_HEADER_BYTES}-byte symbol bound"
            ));
        }
        // Per-entry item counts must fit the data section:
        // numeric arrays by element size, string arrays by
        // at least one byte per string, and every offset
        // inside the section. Claimed parsed size sums
        // across entries, weighted by retained element or
        // string-slot size, against the header bound.
        for index in 0..entries as usize {
            let at = offset + 16 + index * 16;
            let tag = read_u32(at);
            let kind = read_u32(at + 4);
            let entry_offset = read_u32(at + 8);
            let count = read_u32(at + 12);
            let element_bytes = match kind {
                3 => 2,
                4 => 4,
                5 => 8,
                _ => 1,
            };
            if entry_offset > data_bytes
                || (kind != 6 && kind != 9 && entry_offset + count * element_bytes > data_bytes)
                || ((kind == 8 || kind == 9) && count > data_bytes)
            {
                return Err(
                    "RPM header entry claims past its data section, over the symbol bound"
                        .to_string(),
                );
            }
            // Per-entry retained overhead plus the claimed
            // parsed payload.
            claimed_parsed += 64;
            claimed_parsed += match kind {
                6 | 9 => data_bytes.saturating_sub(entry_offset) + count * 16,
                8 => data_bytes.saturating_sub(entry_offset) + count * 16,
                _ => count * element_bytes,
            };
            // Claimed file count is bounded before file
            // entries expand downstream: per-file header
            // arrays past the payload-file bound refuse.
            if !signature
                && matches!(
                    tag,
                    1028..=1045 | 1095..=1097 | 1117..=1119 | 1140 | 1141 | 1147 | 5010 | 5045
                )
                && count > MAX_PAYLOAD_FILES as u64
            {
                return Err(format!(
                    "RPM header claims {count} payload files, over the {MAX_PAYLOAD_FILES}-file symbol bound"
                ));
            }
            if claimed_parsed > MAX_HEADER_BYTES {
                return Err(format!(
                    "RPM header entries claim {claimed_parsed} parsed bytes in aggregate, over the {MAX_HEADER_BYTES}-byte symbol bound"
                ));
            }
        }
        offset += header_bytes as usize;
        if signature {
            offset = offset.div_ceil(8) * 8;
        }
    }
    Ok(offset)
}

/// Validate cpio payload claims before the streaming
/// reader touches them: its legacy entry reader
/// allocates from the claimed name size before checking
/// it, past every extracted-byte budget. Every entry
/// is scanned, stripped or legacy, so a legacy entry
/// after a stripped one carries the same bound. The
/// payload is scanned entry by entry through the
/// decompressor, name sizes and claimed content bytes
/// bounded, content skipped through the same extracted
/// budget extraction enforces; claims only are judged,
/// extraction stays with the crate. Scanned bytes
/// charge the leg extracted budget on every exit.
fn validate_legacy_cpio_claims(
    bytes: &[u8],
    payload_offset: usize,
    compressor: rpm::CompressionType,
    payload_sizes: &[u64],
    charge: &std::cell::Cell<u64>,
) -> Result<(), String> {
    use std::io::Read as _;
    let payload = &bytes[payload_offset.min(bytes.len())..];
    let mut stream: Box<dyn std::io::Read> = match compressor {
        rpm::CompressionType::None => Box::new(payload),
        rpm::CompressionType::Gzip => Box::new(flate2::read::GzDecoder::new(payload)),
        rpm::CompressionType::Bzip2 => Box::new(bzip2::read::BzDecoder::new(payload)),
        rpm::CompressionType::Xz => Box::new(liblzma::read::XzDecoder::new(payload)),
        rpm::CompressionType::Zstd => match zstd::Decoder::new(payload) {
            Ok(decoder) => Box::new(decoder),
            Err(e) => return Err(format!("RPM payload unreadable: {e}")),
        },
    };
    // Scanned decompressed bytes (headers, names,
    // padding, content) and entry count are bounded
    // like extraction: at most the header file count
    // plus a trailer, and the payload byte bound plus
    // per-entry header/name overhead.
    let scanned_bound =
        MAX_PAYLOAD_BYTES + (payload_sizes.len() as u64 + 1) * (110 + MAX_PATH_BYTES as u64 + 8);
    let mut scanned: u64 = 0;
    let result = (|| -> Result<(), String> {
        let mut entries = 0usize;
        loop {
            entries += 1;
            if entries > payload_sizes.len() + 1 {
                return Err(format!(
                    "RPM payload carries over {} entries, over the symbol bound",
                    payload_sizes.len() + 1
                ));
            }
            let mut magic = [0u8; 6];
            match stream.read_exact(&mut magic) {
                Ok(()) => scanned += 6,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(format!("RPM payload unreadable: {e}")),
            }
            if &magic == b"07070X" {
                // Stripped entry: 8-byte hex index plus
                // padding, then header-sized content.
                // Scanning continues past it: a legacy
                // entry after a stripped one carries the
                // same name claim.
                let mut index_text = [0u8; 10];
                stream
                    .read_exact(&mut index_text)
                    .map_err(|e| format!("RPM payload unreadable: {e}"))?;
                scanned += 10;
                let index = u64::from_str_radix(
                    std::str::from_utf8(&index_text[..8])
                        .map_err(|_| "RPM payload cpio header does not parse".to_string())?,
                    16,
                )
                .map_err(|_| "RPM payload cpio header does not parse".to_string())?;
                if index == u64::from(u32::MAX) {
                    return Ok(());
                }
                let size = payload_sizes
                    .get(index as usize)
                    .copied()
                    .ok_or_else(|| "RPM payload entry index past the header entries".to_string())?;
                let skip = size.div_ceil(4) * 4;
                scanned = scanned.saturating_add(skip);
                if scanned > scanned_bound {
                    return Err(format!(
                        "RPM payload entries claim {scanned} scanned bytes, over the symbol bound"
                    ));
                }
                let skipped = std::io::copy(&mut stream.by_ref().take(skip), &mut std::io::sink())
                    .map_err(|e| format!("RPM payload unreadable: {e}"))?;
                if skipped != skip {
                    return Err("RPM payload entry extracts past the payload end".to_string());
                }
                continue;
            }
            if &magic != b"070701" && &magic != b"070702" {
                return Err("RPM payload is not cpio, over the symbol bound".to_string());
            }
            let mut header = [0u8; 110];
            header[..6].copy_from_slice(&magic);
            stream
                .read_exact(&mut header[6..])
                .map_err(|e| format!("RPM payload unreadable: {e}"))?;
            scanned += 104;
            let field = |index: usize| -> Result<u64, String> {
                let text = std::str::from_utf8(&header[6 + index * 8..6 + (index + 1) * 8])
                    .map_err(|_| "RPM payload cpio header does not parse".to_string())?;
                u64::from_str_radix(text, 16)
                    .map_err(|_| "RPM payload cpio header does not parse".to_string())
            };
            // c_filesize is field 6, c_namesize field 11.
            let file_size = field(6)?;
            let name_size = field(11)?;
            if name_size > MAX_PATH_BYTES as u64 + 1 {
                return Err(format!(
                    "RPM payload entry name claims {name_size} bytes, over the {MAX_PATH_BYTES}-byte symbol bound"
                ));
            }
            let name_padded = (110 + name_size).div_ceil(4) * 4 - 110;
            let mut name = vec![0u8; name_padded as usize];
            stream
                .read_exact(&mut name)
                .map_err(|e| format!("RPM payload unreadable: {e}"))?;
            scanned = scanned.saturating_add(name_padded);
            // Only the exact trailer name ends the scan,
            // as the streaming reader judges it: the name
            // bytes (the claimed size, NUL terminator and
            // any NUL padding inside it included) are
            // `TRAILER!!!` and nothing else. An entry
            // merely starting with it is a regular entry
            // whose claim is bounded below.
            let name_bytes = &name[..name_size as usize];
            if name_bytes.len() > 10
                && &name_bytes[..10] == b"TRAILER!!!"
                && name_bytes[10..].iter().all(|byte| *byte == 0)
            {
                return Ok(());
            }
            let skip = file_size.div_ceil(4) * 4;
            scanned = scanned.saturating_add(skip);
            if scanned > scanned_bound {
                return Err(format!(
                    "RPM payload entries claim {scanned} scanned bytes, over the symbol bound"
                ));
            }
            let skipped = std::io::copy(&mut stream.by_ref().take(skip), &mut std::io::sink())
                .map_err(|e| format!("RPM payload unreadable: {e}"))?;
            if skipped != skip {
                return Err("RPM payload entry extracts past the payload end".to_string());
            }
        }
    })();
    charge.set(charge.get() + scanned);
    result
}

/// The symbol sets one downloaded RPM proves for the judged
/// sonames its binary provides, with the reasons any soname
/// could not be judged. The payload is extracted with the
/// `rpm` crate and each resolved library parsed with the
/// `object` crate. A soname whose library file is absent,
/// ambiguous (two copies with different symbol sets), the
/// wrong ELF class for its bitness qualifier, or unparsable
/// is unjudgeable naming the binary and soname — never an
/// empty set that would prove a false removal on the other
/// side or hide one on this side.
pub(crate) fn symbols_from_rpm(
    bytes: &[u8],
    judged_sonames: &[String],
    arch: &str,
    binary: &str,
) -> (Vec<SonameSymbols>, Vec<UnjudgeableReason>, u64) {
    // One entry per canonical soname: symbol-version
    // provides of one library judge once, by name. The
    // canonical set is retained bounded before any
    // expansion: names past the aggregate entry bound
    // overflow to an arch-scoped summary instead of being
    // retained whole.
    let (canonical, canonical_overflow) =
        canonical_sonames_bounded(judged_sonames, MAX_TOTAL_ENTRIES);
    // A whole-RPM failure scopes per judged soname, so a
    // spelling retaining only some of this binary's
    // sonames is not polluted by the rest.
    // Extracted/scanned bytes charge the leg budget on
    // every exit, failure included: a crafted RPM that
    // decompresses then fails still spent the work.
    let extracted_charge = std::cell::Cell::new(0u64);
    let unjudgeable = |reason: String| {
        let mut surface = SymbolSurface::default();
        surface.add_scoped_unjudgeable(arch, &canonical, canonical_overflow, &reason);
        (Vec::new(), surface.unjudgeable, extracted_charge.get())
    };
    if canonical_overflow || canonical.len() > MAX_JUDGED_SONAMES_PER_BINARY {
        return unjudgeable(format!(
            "{binary} provides over {MAX_JUDGED_SONAMES_PER_BINARY} judged sonames, over the symbol bound"
        ));
    }
    if bytes.len() > MAX_RPM_BYTES {
        return unjudgeable(format!(
            "{binary} RPM is {} bytes, over the {MAX_RPM_BYTES}-byte symbol bound",
            bytes.len()
        ));
    }
    // Streaming extraction: entries are read through a
    // capped reader, never materialized whole by the
    // payload iterator. Header sizes alone do not bound
    // decompression — a crafted cpio entry can claim far
    // more bytes than its header entry — so every entry's
    // actual extracted bytes are counted against the
    // payload bound and checked against its header size,
    // and extraction aborts unjudgeable past either.
    // Header bounds before the streaming reader is built:
    // it clones every header entry owned, and a shared
    // long dirname would clone per file before any bound
    // ran, so file count, payload size, ghost flags and
    // path/target metadata are judged over borrowed
    // entries first.
    let payload_offset = match validate_rpm_header_claims(bytes) {
        Ok(offset) => offset,
        Err(reason) => return unjudgeable(format!("{binary} {reason}")),
    };
    let metadata = match rpm::PackageMetadata::parse(&mut std::io::Cursor::new(bytes)) {
        Ok(metadata) => metadata,
        Err(e) => return unjudgeable(format!("{binary} RPM does not parse: {e}")),
    };
    let (target_paths, target_basenames, payload_sizes) = {
        let header_entries = match metadata.get_file_entries() {
            Ok(entries) => entries,
            Err(e) => return unjudgeable(format!("{binary} RPM file entries unreadable: {e}")),
        };
        if header_entries.len() > MAX_PAYLOAD_FILES {
            return unjudgeable(format!(
                "{binary} RPM carries {} payload files, over the {MAX_PAYLOAD_FILES}-file symbol bound",
                header_entries.len()
            ));
        }
        let payload_bytes: u64 = header_entries.iter().fold(0u64, |total, entry| {
            total.saturating_add(entry.size() as u64)
        });
        let mut path_bytes = 0usize;
        for entry in &header_entries {
            let entry_path_bytes = entry.dirname().len() + entry.basename().len();
            path_bytes = path_bytes.saturating_add(entry_path_bytes);
            if entry_path_bytes > MAX_PATH_BYTES
                || path_bytes > MAX_TOTAL_PATH_BYTES
                || entry
                    .linkto()
                    .is_some_and(|target| target.len() > MAX_PATH_BYTES)
                || entry
                    .digest()
                    .is_some_and(|digest| digest.to_string().len() > MAX_PATH_BYTES)
            {
                return unjudgeable(format!(
                    "{binary} RPM payload path metadata exceeds the symbol bounds ({MAX_PATH_BYTES} bytes per path, {MAX_TOTAL_PATH_BYTES} bytes total)"
                ));
            }
        }
        if payload_bytes > MAX_PAYLOAD_BYTES {
            return unjudgeable(format!(
                "{binary} RPM payload is {payload_bytes} bytes, over the {MAX_PAYLOAD_BYTES}-byte symbol bound"
            ));
        }
        // A ghost record in a legacy payload is drained
        // inside the streaming reader before it returns,
        // past any extracted-byte budget this leg can
        // enforce, and the payload format is not exposed
        // to tell a safe stripped record from a crafted
        // legacy one: ghost-carrying RPMs are unjudgeable
        // before the payload is touched.
        if header_entries
            .iter()
            .any(|entry| entry.flags().contains(rpm::FileFlags::GHOST))
        {
            return unjudgeable(format!(
                "{binary} RPM carries ghost payload entries, over the symbol bound"
            ));
        }
        // Symlink targets from the header, so a regular file a
        // soname symlink names is retained even when its
        // basename carries no `.so` (extensionless targets).
        let mut target_paths: BTreeSet<String> = BTreeSet::new();
        let mut target_basenames: BTreeSet<String> = BTreeSet::new();
        for entry in &header_entries {
            if let Some(target) = entry.linkto() {
                // Retained target metadata is bounded like the
                // retained entries it selects: more targets than
                // entries can be retained is unjudgeable, never
                // an unbounded path set.
                if target_paths.len() >= MAX_RETAINED_ENTRIES
                    || target_basenames.len() >= MAX_RETAINED_ENTRIES
                {
                    return unjudgeable(format!(
                        "{binary} RPM carries over {MAX_RETAINED_ENTRIES} symlink targets, over the symbol bound"
                    ));
                }
                let path = entry.path().to_string_lossy().into_owned();
                let link = PayloadEntry {
                    path,
                    linkto: None,
                    content: None,
                    digest: None,
                    size: 0,
                    dt_soname: None,
                };
                target_paths.insert(symlink_target_path(&link, target));
                target_basenames.insert(target.rsplit('/').next().unwrap_or(target).to_string());
            }
        }
        // Payload content size per header entry, for the
        // mixed-format claim scan: hardlink non-content
        // members carry no payload bytes (ghosts already
        // refused above).
        let devices = metadata
            .header
            .get_entry_data_as_u32_array(rpm::IndexTag::RPMTAG_FILEDEVICES)
            .unwrap_or_default();
        let inodes = metadata
            .header
            .get_entry_data_as_u32_array(rpm::IndexTag::RPMTAG_FILEINODES)
            .unwrap_or_default();
        let mut payload_sizes: Vec<u64> = header_entries
            .iter()
            .map(|entry| entry.size() as u64)
            .collect();
        let mut groups: std::collections::BTreeMap<(u32, u32), Vec<usize>> =
            std::collections::BTreeMap::new();
        for (index, entry) in header_entries.iter().enumerate() {
            if matches!(entry.file_type(), rpm::FileType::Regular)
                && let (Some(device), Some(inode)) = (devices.get(index), inodes.get(index))
            {
                groups.entry((*device, *inode)).or_default().push(index);
            }
        }
        for indexes in groups.values() {
            if indexes.len() > 1 {
                for index in &indexes[..indexes.len() - 1] {
                    payload_sizes[*index] = 0;
                }
            }
        }
        (target_paths, target_basenames, payload_sizes)
    };
    let compressor = match metadata.get_payload_compressor() {
        Ok(compressor) => compressor,
        Err(e) => return unjudgeable(format!("{binary} RPM payload compressor unreadable: {e}")),
    };
    if let Err(reason) = validate_legacy_cpio_claims(
        bytes,
        payload_offset,
        compressor,
        &payload_sizes,
        &extracted_charge,
    ) {
        return unjudgeable(format!("{binary} {reason}"));
    }
    let mut reader = match rpm::PackageReader::parse(std::io::Cursor::new(bytes.to_vec())) {
        Ok(reader) => reader,
        Err(e) => return unjudgeable(format!("{binary} RPM does not parse: {e}")),
    };
    let mut retained: Vec<PayloadEntry> = Vec::new();
    let mut retained_bytes = 0usize;
    let mut retained_elf_files = 0usize;
    let scanned_bytes = extracted_charge.get();
    let mut extracted_bytes: u64 = 0;
    loop {
        use std::io::Read as _;
        let mut file = match reader.next_file() {
            Ok(Some(file)) => file,
            Ok(None) => break,
            Err(e) => {
                extracted_charge.set(scanned_bytes + extracted_bytes + MAX_PAYLOAD_BYTES + 1);
                return unjudgeable(format!("{binary} RPM payload unreadable: {e}"));
            }
        };
        let path = file.metadata.path().to_string_lossy().into_owned();
        let size = file.metadata.size();
        let has_payload = file.has_payload();
        // Only library-shaped ELF files are retained: a
        // judged soname's file (or its symlink target,
        // extensionless or not) is retained, and retaining
        // every executable and data file would hold the
        // whole payload in memory. Everything else is
        // drained through the extracted-byte budget.
        let basename = path.rsplit('/').next().unwrap_or(&path).to_string();
        let candidate = matches!(file.metadata.file_type(), rpm::FileType::Regular)
            && (basename.contains(".so")
                || target_paths.contains(&normalize_path(&path))
                || target_basenames.contains(&basename));
        let allowed = MAX_PAYLOAD_BYTES.saturating_sub(extracted_bytes);
        // Aborting extraction must not drain the crafted
        // entry: dropping the streaming file drains its
        // remaining claimed bytes, which is exactly the
        // unbounded decompression being refused, so the
        // file is forgotten and the reader dropped whole.
        macro_rules! abort {
            ($reason:expr) => {{
                std::mem::forget(file);
                return unjudgeable($reason);
            }};
        }
        let mut content: Option<Vec<u8>> = None;
        if has_payload {
            if candidate {
                // Peek the ELF magic before retaining: a
                // library-shaped non-ELF entry is drained,
                // never held whole.
                let mut peek = Vec::new();
                if let Err(e) = file.by_ref().take(4).read_to_end(&mut peek) {
                    extracted_charge.set(scanned_bytes + extracted_bytes + peek.len() as u64);
                    abort!(format!("{binary} RPM payload unreadable: {e}"));
                }
                if peek.starts_with(b"\x7fELF") {
                    // The retained bound is judged from the
                    // header size before the body is read,
                    // never after materializing it whole.
                    if retained_elf_files >= MAX_RETAINED_ELF_FILES
                        || retained_bytes + size > MAX_RETAINED_ELF_BYTES
                    {
                        extracted_charge.set(scanned_bytes + extracted_bytes + peek.len() as u64);
                        abort!(format!(
                            "{binary} RPM library payload exceeds the symbol bounds ({MAX_RETAINED_ELF_FILES} files, {MAX_RETAINED_ELF_BYTES} bytes)"
                        ));
                    }
                    let cap = (size as u64).min(allowed) + 1;
                    let mut bytes = peek;
                    if let Err(e) = file
                        .by_ref()
                        .take(cap.saturating_sub(bytes.len() as u64))
                        .read_to_end(&mut bytes)
                    {
                        extracted_charge.set(scanned_bytes + extracted_bytes + bytes.len() as u64);
                        abort!(format!("{binary} RPM payload unreadable: {e}"));
                    }
                    extracted_charge.set(scanned_bytes + extracted_bytes + bytes.len() as u64);
                    if bytes.len() as u64 > allowed {
                        abort!(format!(
                            "{binary} RPM extracted payload exceeds the {MAX_PAYLOAD_BYTES}-byte symbol bound"
                        ));
                    }
                    if bytes.len() != size {
                        abort!(format!(
                            "{binary} RPM payload entry {path} extracts {} bytes against a {size}-byte header entry",
                            bytes.len()
                        ));
                    }
                    extracted_bytes += bytes.len() as u64;
                    extracted_charge.set(scanned_bytes + extracted_bytes);
                    content = Some(bytes);
                } else {
                    let drained = match std::io::copy(
                        &mut file.by_ref().take(allowed + 1),
                        &mut std::io::sink(),
                    ) {
                        Ok(drained) => drained,
                        Err(e) => {
                            extracted_charge.set(scanned_bytes + extracted_bytes + allowed + 1);
                            abort!(format!("{binary} RPM payload unreadable: {e}"))
                        }
                    };
                    let total = peek.len() as u64 + drained;
                    extracted_charge.set(scanned_bytes + extracted_bytes + total);
                    if total > allowed {
                        abort!(format!(
                            "{binary} RPM extracted payload exceeds the {MAX_PAYLOAD_BYTES}-byte symbol bound"
                        ));
                    }
                    if total != size as u64 {
                        abort!(format!(
                            "{binary} RPM payload entry {path} extracts {total} bytes against a {size}-byte header entry"
                        ));
                    }
                    extracted_bytes += total;
                    extracted_charge.set(scanned_bytes + extracted_bytes);
                }
            } else {
                let drained =
                    match std::io::copy(&mut file.by_ref().take(allowed + 1), &mut std::io::sink())
                    {
                        Ok(drained) => drained,
                        Err(e) => {
                            extracted_charge.set(scanned_bytes + extracted_bytes + allowed + 1);
                            abort!(format!("{binary} RPM payload unreadable: {e}"))
                        }
                    };
                extracted_charge.set(scanned_bytes + extracted_bytes + drained);
                if drained > allowed {
                    abort!(format!(
                        "{binary} RPM extracted payload exceeds the {MAX_PAYLOAD_BYTES}-byte symbol bound"
                    ));
                }
                if drained != size as u64 {
                    abort!(format!(
                        "{binary} RPM payload entry {path} extracts {drained} bytes against a {size}-byte header entry"
                    ));
                }
                extracted_bytes += drained;
                extracted_charge.set(scanned_bytes + extracted_bytes);
            }
        }
        if !has_payload {
            // A hardlink non-content member carries no
            // payload bytes; a crafted legacy entry
            // claiming some must abort here, because
            // finishing would drain the whole claim past
            // the extracted-byte budget. One probed byte
            // proves the claim; aborting forgets the file
            // instead of draining the rest.
            let mut probe = [0u8; 1];
            match file.read(&mut probe) {
                Ok(0) => {}
                Ok(_) => {
                    extracted_charge.set(scanned_bytes + extracted_bytes + 1);
                    abort!(format!(
                        "{binary} RPM payload entry {path} extracts bytes against a payload-less header entry"
                    ))
                }
                Err(e) => {
                    extracted_charge.set(scanned_bytes + extracted_bytes + allowed + 1);
                    abort!(format!("{binary} RPM payload unreadable: {e}"))
                }
            }
        }
        // The entry is consumed exactly; finishing drains
        // only cpio padding.
        if let Err(e) = file.finish() {
            extracted_charge.set(scanned_bytes + extracted_bytes + allowed + 1);
            return unjudgeable(format!("{binary} RPM payload unreadable: {e}"));
        }
        let entry = match file.metadata.file_type() {
            rpm::FileType::SymbolicLink => Some(PayloadEntry {
                path,
                linkto: file.metadata.linkto().map(str::to_string),
                content: None,
                digest: None,
                size,
                dt_soname: None,
            }),
            rpm::FileType::Regular if candidate => {
                let digest = file.metadata.digest().map(|digest| digest.to_string());
                match content {
                    Some(content) => {
                        if retained_elf_files >= MAX_RETAINED_ELF_FILES
                            || retained_bytes + content.len() > MAX_RETAINED_ELF_BYTES
                        {
                            return unjudgeable(format!(
                                "{binary} RPM library payload exceeds the symbol bounds ({MAX_RETAINED_ELF_FILES} files, {MAX_RETAINED_ELF_BYTES} bytes)"
                            ));
                        }
                        retained_elf_files += 1;
                        retained_bytes += content.len();
                        let dt_soname = elf_dt_soname(&content);
                        Some(PayloadEntry {
                            path,
                            linkto: None,
                            content: Some(content),
                            digest,
                            size,
                            dt_soname,
                        })
                    }
                    // No ELF bytes here: a hardlink member or
                    // ghost whose library bytes ride another
                    // entry with the same header digest, or a
                    // library-shaped non-ELF file.
                    None => Some(PayloadEntry {
                        path,
                        linkto: None,
                        content: None,
                        digest,
                        size,
                        dt_soname: None,
                    }),
                }
            }
            _ => None,
        };
        if let Some(entry) = entry {
            if retained.len() >= MAX_RETAINED_ENTRIES {
                return unjudgeable(format!(
                    "{binary} RPM carries over {MAX_RETAINED_ENTRIES} library/symlink payload entries, over the symbol bound"
                ));
            }
            retained.push(entry);
        }
    }
    // One index over the retained payload and one
    // resolution budget and symbol cache shared by every
    // judged soname: resolution work and retained symbol
    // sets are bounded across the whole RPM, not reset
    // per soname or per matching basename.
    let index = PayloadIndex::new(&retained);
    let mut visits = MAX_RESOLUTION_VISITS;
    let mut cache = SymbolCache::default();
    let mut entries = Vec::new();
    let mut entry_symbols = 0usize;
    let mut entry_symbol_bytes = 0usize;
    let mut reasons = Vec::new();
    for soname in &canonical {
        match resolve_soname(&index, soname, &mut visits, &mut cache) {
            Ok(symbols) => {
                if entry_symbols + symbols.len() > MAX_TOTAL_SYMBOLS
                    || entry_symbol_bytes + symbol_name_bytes(&symbols) > MAX_TOTAL_SYMBOL_BYTES
                {
                    return unjudgeable(format!(
                        "{binary} RPM exported symbols exceed the symbol bounds ({MAX_TOTAL_SYMBOLS} symbols, {MAX_TOTAL_SYMBOL_BYTES} name bytes)"
                    ));
                }
                entry_symbols += symbols.len();
                entry_symbol_bytes += symbol_name_bytes(&symbols);
                entries.push(SonameSymbols {
                    soname: soname.clone(),
                    arch: arch.to_string(),
                    symbols: (*symbols).clone(),
                });
            }
            Err(reason) => reasons.push(UnjudgeableReason::for_soname(
                arch,
                soname,
                format!("{binary} {soname}: {reason}"),
            )),
        }
    }
    (entries, reasons, extracted_charge.get())
}

/// The retained payload indexed once for soname
/// resolution: normalized paths, basenames, hardlink
/// digests and recorded `DT_SONAME`s, so a symlink hop is
/// a map lookup rather than a scan that re-normalizes
/// every retained path. Many same-basename links in
/// distinct directories therefore cost the shared
/// resolution budget, not quadratic work.
struct PayloadIndex<'a> {
    entries: &'a [PayloadEntry],
    by_path: BTreeMap<String, Vec<usize>>,
    by_basename: BTreeMap<&'a str, Vec<usize>>,
    by_digest: BTreeMap<(&'a str, usize), Vec<usize>>,
    by_dt_soname: BTreeMap<&'a str, Vec<usize>>,
}

impl<'a> PayloadIndex<'a> {
    fn new(entries: &'a [PayloadEntry]) -> Self {
        let mut index = Self {
            entries,
            by_path: BTreeMap::new(),
            by_basename: BTreeMap::new(),
            by_digest: BTreeMap::new(),
            by_dt_soname: BTreeMap::new(),
        };
        for (position, entry) in entries.iter().enumerate() {
            index
                .by_path
                .entry(normalize_path(&entry.path))
                .or_default()
                .push(position);
            index
                .by_basename
                .entry(entry.basename())
                .or_default()
                .push(position);
            if entry.content.is_some() {
                if let Some(digest) = &entry.digest {
                    index
                        .by_digest
                        .entry((digest.as_str(), entry.size))
                        .or_default()
                        .push(position);
                }
                if let Some(dt_soname) = &entry.dt_soname {
                    index
                        .by_dt_soname
                        .entry(dt_soname.as_str())
                        .or_default()
                        .push(position);
                }
            }
        }
        index
    }

    /// The content-carrying entries one payload entry
    /// resolves to: itself when it carries bytes, its
    /// symlink target followed through chains (normalized
    /// paths, bounded hops, cycle-safe; a unique basename
    /// match when the named path is absent), or the digest
    /// twin of a hardlink member. Every visit draws on the
    /// one budget shared across matches and sonames;
    /// exhaustion sets `exhausted` and resolves nothing
    /// further, so the soname reads unjudgeable rather
    /// than judging a truncated candidate set.
    fn resolve_entry(
        &self,
        position: usize,
        visited: &mut BTreeSet<usize>,
        hops: usize,
        visits: &mut usize,
        exhausted: &mut bool,
    ) -> Vec<usize> {
        if *visits == 0 {
            *exhausted = true;
            return Vec::new();
        }
        *visits -= 1;
        let entry = &self.entries[position];
        if entry.content.is_some() {
            return vec![position];
        }
        if let Some(target) = &entry.linkto {
            if hops >= MAX_SYMLINK_HOPS || !visited.insert(position) {
                return Vec::new();
            }
            let target_path = symlink_target_path(entry, target);
            let next: &[usize] = match self.by_path.get(&target_path) {
                Some(named) if !named.is_empty() => named,
                _ => {
                    let target_base = target.rsplit('/').next().unwrap_or(target);
                    match self.by_basename.get(target_base) {
                        Some(by_base) if by_base.len() == 1 => by_base,
                        _ => &[],
                    }
                }
            };
            let next: Vec<usize> = next.to_vec();
            return next
                .into_iter()
                .flat_map(|held| self.resolve_entry(held, visited, hops + 1, visits, exhausted))
                .collect();
        }
        // A hardlink member: the entry carrying the bytes
        // has the same header digest and size. Every twin
        // returned charges the visit budget: header
        // digests are unverified, so many members naming
        // one digest must not amplify the candidate set
        // past the budget one visit at a time.
        match &entry.digest {
            Some(digest) => {
                let twins = self
                    .by_digest
                    .get(&(digest.as_str(), entry.size))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                if twins.len() > *visits {
                    *exhausted = true;
                    return Vec::new();
                }
                *visits -= twins.len();
                twins.to_vec()
            }
            None => Vec::new(),
        }
    }
}

/// Exported symbol sets parsed once per retained library
/// and shared across every soname it proves, retained
/// bounded across the whole RPM: a library proving many
/// sonames is parsed once, and the cache never retains
/// more symbols than one surface may judge.
type ParsedSymbols = Result<(bool, std::rc::Rc<BTreeSet<String>>), String>;

#[derive(Default)]
struct SymbolCache {
    parsed: BTreeMap<usize, ParsedSymbols>,
    retained_symbols: usize,
    retained_symbol_bytes: usize,
    /// Aggregate dynsym name bytes examined across
    /// every copy parsed in this RPM: duplicate copies
    /// each re-parse, so examined work is bounded in
    /// aggregate, not only per library.
    examined_name_bytes: usize,
}

impl SymbolCache {
    fn symbols(&mut self, index: &PayloadIndex<'_>, position: usize) -> ParsedSymbols {
        if let Some(parsed) = self.parsed.get(&position) {
            return parsed.clone();
        }
        let content = index.entries[position].content.as_deref().unwrap_or(&[]);
        let parsed = exported_symbols(content, &mut self.examined_name_bytes)
            .and_then(|(is_64, symbols)| {
            if self.retained_symbols + symbols.len() > MAX_TOTAL_SYMBOLS
                || self.retained_symbol_bytes + symbol_name_bytes(&symbols)
                    > MAX_TOTAL_SYMBOL_BYTES
            {
                return Err(format!(
                    "library exported symbols exceed the symbol bounds ({MAX_TOTAL_SYMBOLS} symbols, {MAX_TOTAL_SYMBOL_BYTES} name bytes)"
                ));
            }
            self.retained_symbols += symbols.len();
            self.retained_symbol_bytes += symbol_name_bytes(&symbols);
            Ok((is_64, std::rc::Rc::new(symbols)))
        });
        self.parsed.insert(position, parsed.clone());
        parsed
    }
}

/// The exported symbols of the library file one canonical
/// soname names in a payload: entries named for the soname
/// base (symlink chains and `../` targets resolved,
/// extensionless targets retained), the ELF class matching
/// the bitness qualifier when one is recorded. Libraries
/// whose recorded `DT_SONAME` is the base under a different
/// filename are the fallback only when no name-resolved
/// candidate exists: beside the named library, a differing
/// or malformed `DT_SONAME` copy never ambiguates it. Two
/// name-resolved copies proving different symbol sets are
/// ambiguous and unjudgeable; identical copies judge once.
/// Resolution draws on the budget shared across matches
/// and sonames; exhaustion is unjudgeable.
fn resolve_soname(
    index: &PayloadIndex<'_>,
    canonical: &str,
    visits: &mut usize,
    cache: &mut SymbolCache,
) -> Result<std::rc::Rc<BTreeSet<String>>, String> {
    let base = canonical.split('(').next().unwrap_or(canonical);
    let want_64 = if canonical.ends_with("(64bit)") {
        Some(true)
    } else if canonical.ends_with("(32bit)") {
        Some(false)
    } else {
        None
    };
    let mut candidates: Vec<usize> = Vec::new();
    let mut exhausted = false;
    if let Some(matches) = index.by_basename.get(base) {
        for position in matches {
            let mut visited = BTreeSet::new();
            candidates.extend(index.resolve_entry(
                *position,
                &mut visited,
                0,
                visits,
                &mut exhausted,
            ));
            if exhausted {
                return Err("soname resolution work exceeds the symbol bound".to_string());
            }
        }
    }
    if candidates.is_empty() {
        // Fallback: a library whose DT_SONAME is the judged
        // soname under a different filename, only when no
        // entry named for the soname resolved.
        if let Some(matches) = index.by_dt_soname.get(base) {
            candidates.extend(matches.iter().copied());
        }
    }
    // The same retained entry reached through many links
    // is one candidate: positions dedupe before any
    // content comparison, so link count cannot multiply
    // library-size comparisons outside the visit budget.
    candidates.sort_unstable();
    candidates.dedup();
    candidates.sort_by(|a, b| index.entries[*a].path.cmp(&index.entries[*b].path));
    // No content comparison here: identical copies judge
    // once through the per-position parse cache and
    // symbol-set equality, differing sets read ambiguous,
    // and full-byte compares per soname would multiply
    // retained ELF bytes by judged sonames uncharged.
    if candidates.is_empty() {
        return Err("no library file for the soname in the RPM payload".to_string());
    }
    let mut proven: Option<std::rc::Rc<BTreeSet<String>>> = None;
    for position in candidates {
        let (is_64, symbols) = cache.symbols(index, position)?;
        if want_64.is_some_and(|want| want != is_64) {
            continue;
        }
        match &proven {
            None => proven = Some(symbols),
            Some(held) if **held == *symbols => {}
            // Two differing sets are ambiguous; no further
            // candidate can change that, so none is parsed.
            Some(_) => {
                return Err(
                    "multiple library files for the soname prove different symbol sets".to_string(),
                );
            }
        }
    }
    proven.ok_or_else(|| {
        "library file ELF class does not match the soname bitness qualifier".to_string()
    })
}

/// The recorded `DT_SONAME` of one ELF library, when it
/// carries a well-formed one: parsed with the `object`
/// crate's dynamic table, bounded and control-free like a
/// symbol name. A malformed dynamic table records none;
/// the file can still resolve by name, and symbol parsing
/// judges its validity when it is a candidate.
fn elf_dt_soname(content: &[u8]) -> Option<String> {
    fn soname_of<Elf: object::read::elf::FileHeader>(content: &[u8]) -> Option<String> {
        let file = object::read::elf::ElfFile::<Elf>::parse(content).ok()?;
        let table = file.elf_dynamic_table().ok()?;
        for entry in table.iter() {
            if entry.tag == object::elf::DT_SONAME {
                let bytes = table.string(entry).ok()?;
                let soname = std::str::from_utf8(bytes).ok()?;
                if soname.is_empty()
                    || soname.len() > MAX_SYMBOL_NAME_BYTES
                    || soname.chars().any(char::is_control)
                {
                    return None;
                }
                return Some(soname.to_string());
            }
        }
        None
    }
    match content.get(4) {
        Some(2) => soname_of::<object::elf::FileHeader64<object::endian::Endianness>>(content),
        Some(1) => soname_of::<object::elf::FileHeader32<object::endian::Endianness>>(content),
        _ => None,
    }
}

/// The exported defined dynamic symbols of one ELF library,
/// with its ELF class: global/weak/GNU-unique binding (from
/// the raw `st_info`, since the unified scope maps
/// GNU-unique to Unknown), default/protected visibility,
/// defined in a section (common included, absolute
/// excluded — version symbols are absolute and stay the
/// soname leg's surface), linker-generated names excluded.
/// A library with no dynamic symbol table, a malformed or
/// over-long or control-carrying symbol name, or more
/// symbols than the bound is unjudgeable.
fn exported_symbols(
    content: &[u8],
    examined_name_bytes_total: &mut usize,
) -> Result<(bool, BTreeSet<String>), String> {
    use object::{Object, ObjectSymbol, SymbolFlags, SymbolSection};
    let file = object::read::File::parse(content)
        .map_err(|e| format!("library file does not parse as ELF: {e}"))?;
    if file.dynamic_symbol_table().is_none() {
        return Err("library file carries no dynamic symbol table".to_string());
    }
    let mut symbols = BTreeSet::new();
    let mut examined = 0usize;
    let mut examined_name_bytes = 0usize;
    for symbol in file.dynamic_symbols() {
        examined += 1;
        if examined > MAX_DYNSYM_ENTRIES {
            return Err(format!(
                "library carries over {MAX_DYNSYM_ENTRIES} dynamic symbols, over the symbol bound"
            ));
        }
        let exported_binding = matches!(
            symbol.flags(),
            SymbolFlags::Elf { st_info, .. }
                if matches!(
                    st_info.st_bind(),
                    object::elf::STB_GLOBAL
                        | object::elf::STB_WEAK
                        | object::elf::STB_GNU_UNIQUE
                )
        );
        if symbol.is_undefined()
            || !exported_binding
            || matches!(symbol.section(), SymbolSection::Absolute)
        {
            continue;
        }
        // Hidden and internal visibility are not exported.
        if let SymbolFlags::Elf { st_other, .. } = symbol.flags()
            && matches!(
                st_other.visibility(),
                object::elf::STV_HIDDEN | object::elf::STV_INTERNAL
            )
        {
            continue;
        }
        let name = symbol
            .name()
            .map_err(|_| "dynamic symbol name is not valid UTF-8".to_string())?;
        if name.is_empty() || LINKER_SYMBOLS.contains(&name) {
            continue;
        }
        examined_name_bytes += name.len();
        *examined_name_bytes_total += name.len();
        if examined_name_bytes > MAX_DYNSYM_NAME_BYTES {
            return Err(format!(
                "library dynamic symbol names exceed {MAX_DYNSYM_NAME_BYTES} bytes, over the symbol bound"
            ));
        }
        if *examined_name_bytes_total > MAX_TOTAL_SYMBOL_BYTES {
            return Err(format!(
                "dynamic symbol names examined across the RPM exceed {MAX_TOTAL_SYMBOL_BYTES} bytes, over the symbol bound"
            ));
        }
        if name.len() > MAX_SYMBOL_NAME_BYTES {
            return Err("dynamic symbol name exceeds the symbol bounds".to_string());
        }
        // A duplicate name was validated at first sight;
        // it is neither rescanned nor re-cloned.
        if symbols.contains(name) {
            continue;
        }
        if name.chars().any(char::is_control) {
            return Err("dynamic symbol name exceeds the symbol bounds".to_string());
        }
        symbols.insert(name.to_string());
        if symbols.len() > MAX_SYMBOLS_PER_SONAME {
            return Err(format!(
                "library exports over {MAX_SYMBOLS_PER_SONAME} symbols, over the symbol bound"
            ));
        }
    }
    Ok((file.is_64(), symbols))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface(binaries: usize, entries: Vec<SonameSymbols>) -> SymbolSurface {
        SymbolSurface {
            binaries,
            arches: entries.iter().map(|entry| entry.arch.clone()).collect(),
            entries,
            ..SymbolSurface::default()
        }
    }

    fn entry(soname: &str, arch: &str, symbols: &[&str]) -> SonameSymbols {
        SonameSymbols {
            soname: soname.to_string(),
            arch: arch.to_string(),
            symbols: symbols.iter().map(|symbol| symbol.to_string()).collect(),
        }
    }

    #[test]
    fn canonical_soname_strips_symbol_version_keeps_bitness() {
        assert_eq!(
            canonical_soname("libfoo.so.1(V1)(64bit)"),
            "libfoo.so.1(64bit)"
        );
        assert_eq!(
            canonical_soname("libfoo.so.1()(64bit)"),
            "libfoo.so.1(64bit)"
        );
        assert_eq!(canonical_soname("libfoo.so.1(32bit)"), "libfoo.so.1(32bit)");
        assert_eq!(canonical_soname("libfoo.so(V1)"), "libfoo.so");
        assert_eq!(canonical_soname("libfoo.so.1"), "libfoo.so.1");
    }

    #[test]
    fn removed_symbol_under_retained_soname_notes_never_fails() {
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry(
                "libfoo.so.1(64bit)",
                "x86_64",
                &["foo_bar", "foo_baz"],
            )],
        ));
        let candidate = surface(
            1,
            vec![entry(
                "libfoo.so.1(64bit)",
                "x86_64",
                &["foo_baz", "foo_new"],
            )],
        );
        assert_eq!(
            abi_symbols_outcome(&previous, Some(&candidate)),
            CheckOutcome::Note {
                detail: "exported symbol(s) removed under retained soname(s): \
                         libfoo.so.1(64bit) (x86_64): foo_bar"
                    .to_string()
            }
        );
    }

    #[test]
    fn non_common_arch_unjudgeable_beside_retained_common_arch_passes() {
        // An unjudgeable reason on an arch outside the
        // common set (a previous ppc64le download failure,
        // a candidate-only aarch64 one) never pollutes the
        // judged x86_64 comparison: retained symbols Pass.
        let mut previous_surface =
            surface(2, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        previous_surface.arches.insert("ppc64le".to_string());
        previous_surface.unjudgeable = vec![UnjudgeableReason::for_arch(
            "ppc64le",
            "libfoo1 (ppc64le) RPM download failed".to_string(),
        )];
        let mut candidate = surface(2, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.arches.insert("aarch64".to_string());
        candidate.unjudgeable = vec![UnjudgeableReason::for_arch(
            "aarch64",
            "libfoo1 (aarch64) RPM download failed".to_string(),
        )];
        assert_eq!(
            abi_symbols_outcome(
                &PreviousSymbols::Surface(previous_surface),
                Some(&candidate)
            ),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn soname_scoped_unjudgeable_outside_the_retained_set_passes() {
        // A previous failure for a soname this candidate
        // does not retain (another credited repository's
        // retained soname) never pollutes this comparison;
        // the same failure for the retained soname, with no
        // entry on either side, still reads Unknown.
        let mut previous_surface =
            surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        previous_surface.judged_keys = BTreeSet::from([
            ("libfoo.so.1(64bit)".to_string(), "x86_64".to_string()),
            ("libbar.so.1(64bit)".to_string(), "x86_64".to_string()),
        ]);
        previous_surface.unjudgeable = vec![UnjudgeableReason::for_soname(
            "x86_64",
            "libbar.so.1(64bit)",
            "libbar1 libbar.so.1(64bit): download failed".to_string(),
        )];
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.judged_keys =
            BTreeSet::from([("libfoo.so.1(64bit)".to_string(), "x86_64".to_string())]);
        assert_eq!(
            abi_symbols_outcome(
                &PreviousSymbols::Surface(previous_surface),
                Some(&candidate)
            ),
            CheckOutcome::Pass
        );
        let mut previous_surface = surface(1, Vec::new());
        previous_surface.arches.insert("x86_64".to_string());
        previous_surface.judged_keys =
            BTreeSet::from([("libfoo.so.1(64bit)".to_string(), "x86_64".to_string())]);
        previous_surface.unjudgeable = vec![UnjudgeableReason::for_soname(
            "x86_64",
            "libfoo.so.1(64bit)",
            "libfoo1 libfoo.so.1(64bit): download failed".to_string(),
        )];
        let mut candidate = surface(1, Vec::new());
        candidate.arches.insert("x86_64".to_string());
        candidate.judged_keys = previous_surface.judged_keys.clone();
        assert!(matches!(
            abi_symbols_outcome(
                &PreviousSymbols::Surface(previous_surface),
                Some(&candidate)
            ),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn retained_symbols_and_new_package_pass() {
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])],
        ));
        let candidate = surface(
            1,
            vec![entry(
                "libfoo.so.1(64bit)",
                "x86_64",
                &["foo_bar", "foo_new"],
            )],
        );
        assert_eq!(
            abi_symbols_outcome(&previous, Some(&candidate)),
            CheckOutcome::Pass
        );
        assert_eq!(
            abi_symbols_outcome(&PreviousSymbols::NewPackage, Some(&candidate)),
            CheckOutcome::Pass
        );
        // A bumped soname is the soname leg's verdict: no
        // common soname, no mass-removal Note here.
        let bumped = surface(1, vec![entry("libfoo.so.2(64bit)", "x86_64", &["foo_new"])]);
        assert_eq!(
            abi_symbols_outcome(&previous, Some(&bumped)),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn missing_evidence_is_unknown_never_pass() {
        let candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        for outcome in [
            abi_symbols_outcome(&PreviousSymbols::Unread, Some(&candidate)),
            abi_symbols_outcome(&PreviousSymbols::NewPackage, None),
            abi_symbols_outcome(
                &PreviousSymbols::Surface(surface(0, Vec::new())),
                Some(&candidate),
            ),
            abi_symbols_outcome(
                &PreviousSymbols::Surface(surface(
                    1,
                    vec![entry("libfoo.so.1(64bit)", "aarch64", &["foo_bar"])],
                )),
                Some(&candidate),
            ),
        ] {
            assert!(
                matches!(outcome, CheckOutcome::Unknown { .. }),
                "got {outcome:?}"
            );
        }
        // Unjudgeable beside no proven removal reads Unknown
        // naming the reason; beside a proven removal the
        // Note stands and names it too.
        let mut unreadable = candidate.clone();
        unreadable.unjudgeable = vec![UnjudgeableReason::for_arch(
            "x86_64",
            "libfoo1 libfoo.so.1(64bit): download failed".to_string(),
        )];
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])],
        ));
        assert!(matches!(
            abi_symbols_outcome(&previous, Some(&unreadable)),
            CheckOutcome::Unknown { .. }
        ));
        let previous_more = PreviousSymbols::Surface(surface(
            1,
            vec![entry(
                "libfoo.so.1(64bit)",
                "x86_64",
                &["foo_bar", "foo_gone"],
            )],
        ));
        match abi_symbols_outcome(&previous_more, Some(&unreadable)) {
            CheckOutcome::Note { detail } => {
                assert!(detail.contains("foo_gone"), "{detail}");
                assert!(detail.contains("download failed"), "{detail}");
            }
            other => panic!("expected Note, got {other:?}"),
        }
    }

    /// One synthetic ELF shared library (little-endian,
    /// 64- or 32-bit) carrying `symbols` as
    /// (name, bind, visibility, section index): section 1
    /// is `.dynstr`, so a defined symbol names it, an
    /// undefined one names 0, an absolute one 0xfff1.
    fn synthetic_elf(is_64: bool, symbols: &[(&str, u8, u8, u16)]) -> Vec<u8> {
        synthetic_elf_with_soname(is_64, symbols, None)
    }

    fn synthetic_elf_with_soname(
        is_64: bool,
        symbols: &[(&str, u8, u8, u16)],
        soname: Option<&str>,
    ) -> Vec<u8> {
        let mut dynstr = vec![0u8];
        let mut name_offsets = Vec::new();
        for (name, ..) in symbols {
            name_offsets.push(dynstr.len() as u32);
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
        }
        let soname_offset = soname.map(|soname| {
            let offset = dynstr.len() as u32;
            dynstr.extend_from_slice(soname.as_bytes());
            dynstr.push(0);
            offset
        });
        let shstrtab = b"\0.dynstr\0.dynsym\0.dynamic\0.shstrtab\0";
        let (ehdr_len, shdr_len, sym_len) = if is_64 { (64, 64, 24) } else { (52, 40, 16) };
        let dyn_len = if is_64 { 16 } else { 8 };
        let dynstr_off = ehdr_len;
        let dynsym_off = dynstr_off + dynstr.len();
        let sym_count = symbols.len() + 1;
        let dynamic_off = dynsym_off + sym_count * sym_len;
        let dynamic_len = if soname.is_some() { 2 * dyn_len } else { 0 };
        let shstrtab_off = dynamic_off + dynamic_len;
        let shdr_off = shstrtab_off + shstrtab.len();
        let mut elf = vec![0u8; shdr_off + 5 * shdr_len];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = if is_64 { 2 } else { 1 };
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        let put16 = |elf: &mut [u8], at: usize, value: u16| {
            elf[at..at + 2].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |elf: &mut [u8], at: usize, value: u32| {
            elf[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put16(&mut elf, 16, 3); // ET_DYN
        put16(&mut elf, 18, if is_64 { 62 } else { 3 });
        put32(&mut elf, 20, 1);
        if is_64 {
            elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
            put16(&mut elf, 52, ehdr_len as u16);
            put16(&mut elf, 58, shdr_len as u16);
            put16(&mut elf, 60, 5);
            put16(&mut elf, 62, 4);
        } else {
            put32(&mut elf, 32, shdr_off as u32);
            put16(&mut elf, 40, ehdr_len as u16);
            put16(&mut elf, 46, shdr_len as u16);
            put16(&mut elf, 48, 5);
            put16(&mut elf, 50, 4);
        }
        elf[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(&dynstr);
        elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);
        for (index, ((_, bind, visibility, shndx), name_off)) in
            symbols.iter().zip(&name_offsets).enumerate()
        {
            let at = dynsym_off + (index + 1) * sym_len;
            put32(&mut elf, at, *name_off);
            if is_64 {
                elf[at + 4] = (bind << 4) | 2; // STT_FUNC
                elf[at + 5] = *visibility;
                put16(&mut elf, at + 6, *shndx);
            } else {
                elf[at + 12] = (bind << 4) | 2;
                elf[at + 13] = *visibility;
                put16(&mut elf, at + 14, *shndx);
            }
        }
        if let Some(offset) = soname_offset {
            // DT_SONAME entry, then the DT_NULL terminator
            // (the buffer is zero-filled).
            if is_64 {
                elf[dynamic_off..dynamic_off + 8].copy_from_slice(&14i64.to_le_bytes());
                elf[dynamic_off + 8..dynamic_off + 16]
                    .copy_from_slice(&(offset as u64).to_le_bytes());
            } else {
                put32(&mut elf, dynamic_off, 14);
                put32(&mut elf, dynamic_off + 4, offset);
            }
        }
        // Section headers: null, .dynstr, .dynsym, .dynamic,
        // .shstrtab.
        let section = |elf: &mut [u8],
                       index: usize,
                       name: u32,
                       kind: u32,
                       off: usize,
                       size: usize,
                       link: u32,
                       entsize: usize| {
            let at = shdr_off + index * shdr_len;
            put32(elf, at, name);
            put32(elf, at + 4, kind);
            if is_64 {
                elf[at + 24..at + 32].copy_from_slice(&(off as u64).to_le_bytes());
                elf[at + 32..at + 40].copy_from_slice(&(size as u64).to_le_bytes());
                put32(elf, at + 40, link);
                elf[at + 56..at + 64].copy_from_slice(&(entsize as u64).to_le_bytes());
            } else {
                put32(elf, at + 16, off as u32);
                put32(elf, at + 20, size as u32);
                put32(elf, at + 24, link);
                put32(elf, at + 36, entsize as u32);
            }
        };
        section(&mut elf, 1, 1, 3, dynstr_off, dynstr.len(), 0, 0);
        section(
            &mut elf,
            2,
            9,
            11,
            dynsym_off,
            sym_count * sym_len,
            1,
            sym_len,
        );
        section(&mut elf, 3, 17, 6, dynamic_off, dynamic_len, 1, dyn_len);
        section(&mut elf, 4, 26, 3, shstrtab_off, shstrtab.len(), 0, 0);
        elf
    }

    fn synthetic_rpm(files: &[(&str, Vec<u8>)], links: &[(&str, &str)]) -> Vec<u8> {
        let mut builder =
            rpm::PackageBuilder::new("libfoo1", "1.0", "MIT", "x86_64", "synthetic library");
        for (path, content) in files {
            builder
                .with_file_contents(content.clone(), rpm::FileOptions::new(*path))
                .unwrap();
        }
        for (path, target) in links {
            builder
                .with_symlink(rpm::FileOptions::symlink(*path, *target))
                .unwrap();
        }
        let package = builder.build().unwrap();
        let mut bytes = Vec::new();
        package.write(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn rpm_payload_symbols_resolve_through_the_soname_symlink() {
        // Defined global/weak export; hidden, internal,
        // local, undefined, absolute (version) and linker
        // symbols do not.
        let library = synthetic_elf(
            true,
            &[
                ("foo_bar", 1, 0, 1),
                ("foo_weak", 2, 0, 1),
                ("foo_hidden", 1, 2, 1),
                ("foo_internal", 1, 1, 1),
                ("foo_local", 0, 0, 1),
                ("foo_undefined", 1, 0, 0),
                ("FOO_1.0", 1, 0, 0xfff1),
                ("_init", 1, 0, 1),
            ],
        );
        let bytes = synthetic_rpm(
            &[("/usr/lib64/libfoo.so.1.2.3", library)],
            &[("/usr/lib64/libfoo.so.1", "libfoo.so.1.2.3")],
        );
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &[
                "libfoo.so.1()(64bit)".to_string(),
                "libfoo.so.1(FOO_1.0)(64bit)".to_string(),
            ],
            "x86_64",
            "libfoo1",
        );
        assert!(reasons.is_empty(), "{reasons:?}");
        assert_eq!(
            entries,
            vec![entry(
                "libfoo.so.1(64bit)",
                "x86_64",
                &["foo_bar", "foo_weak"]
            )]
        );
    }

    #[test]
    fn hardlink_member_resolves_by_header_digest() {
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let size = library.len();
        let retained = vec![
            PayloadEntry {
                path: "/usr/lib64/libfoo.so.1".to_string(),
                linkto: None,
                content: None,
                digest: Some("abc".to_string()),
                size,
                dt_soname: None,
            },
            PayloadEntry {
                path: "/usr/lib64/libfoo.so.1.2.3".to_string(),
                linkto: None,
                content: Some(library),
                digest: Some("abc".to_string()),
                size,
                dt_soname: None,
            },
        ];
        assert_eq!(
            resolve_soname(
                &PayloadIndex::new(&retained),
                "libfoo.so.1(64bit)",
                &mut { MAX_RESOLUTION_VISITS },
                &mut SymbolCache::default()
            )
            .unwrap()
            .as_ref()
            .clone(),
            BTreeSet::from(["foo_bar".to_string()])
        );
    }

    #[test]
    fn rpm_payload_missing_or_wrong_class_library_is_unjudgeable() {
        let library32 = synthetic_elf(false, &[("foo_bar", 1, 0, 1)]);
        let bytes = synthetic_rpm(&[("/usr/lib/libfoo.so.1", library32)], &[]);
        // A 32-bit file cannot judge the 64-bit soname; the
        // same bytes judge the 32-bit soname.
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1-32bit",
        );
        assert!(entries.is_empty());
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(32bit)".to_string()],
            "x86_64",
            "libfoo1-32bit",
        );
        assert!(reasons.is_empty(), "{reasons:?}");
        assert_eq!(entries[0].symbols, BTreeSet::from(["foo_bar".to_string()]));
        // No library file at all, and bytes that are no RPM.
        let bytes = synthetic_rpm(&[("/usr/share/doc/readme", b"hi".to_vec())], &[]);
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty() && reasons.len() == 1, "{reasons:?}");
        let (entries, reasons, _) = symbols_from_rpm(
            b"not an rpm",
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty() && reasons.len() == 1, "{reasons:?}");
    }

    #[test]
    fn hardlink_digest_twins_charge_the_resolution_budget() {
        // Many content twins share one unverified header
        // digest; resolving one member returns them all,
        // so each returned candidate charges the shared
        // visit budget and a small budget exhausts
        // unjudgeable instead of amplifying candidates.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let size = library.len();
        let mut retained: Vec<PayloadEntry> = (0..64)
            .map(|index| PayloadEntry {
                path: format!("/usr/lib{index}/libfoo.so.1.2.3"),
                linkto: None,
                content: Some(library.clone()),
                digest: Some("abc".to_string()),
                size,
                dt_soname: None,
            })
            .collect();
        retained.push(PayloadEntry {
            path: "/usr/lib64/libfoo.so.1".to_string(),
            linkto: None,
            content: None,
            digest: Some("abc".to_string()),
            size,
            dt_soname: None,
        });
        let index = PayloadIndex::new(&retained);
        let mut visits = 10usize;
        let error = resolve_soname(
            &index,
            "libfoo.so.1(64bit)",
            &mut visits,
            &mut SymbolCache::default(),
        )
        .unwrap_err();
        assert!(error.contains("resolution work"), "{error}");
    }

    #[test]
    fn crafted_cpio_entry_size_past_the_header_is_unjudgeable() {
        // The header payload bound does not bound
        // decompression by itself: a cpio entry claiming
        // far more bytes than its header entry must abort
        // extraction unjudgeable, for a library candidate
        // and for a drained non-library entry alike,
        // without materializing the claimed bytes.
        fn newc(name: &str, claimed: u32, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"070701");
            for field in [
                1,
                0o100644,
                0,
                0,
                1,
                0,
                claimed,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ] {
                out.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(content);
            out
        }
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        for (path, content) in [
            ("/usr/lib64/libfoo.so.1", library.clone()),
            ("/usr/share/doc/readme", b"hi".to_vec()),
        ] {
            let mut builder =
                rpm::PackageBuilder::new("libfoo1", "1.0", "MIT", "x86_64", "synthetic library");
            builder.using_config(rpm::BuildConfig::v4().compression(rpm::CompressionType::None));
            builder
                .with_file_contents(content.clone(), rpm::FileOptions::new(path))
                .unwrap();
            let package = builder.build().unwrap();
            let mut bytes = Vec::new();
            package.write(&mut bytes).unwrap();
            let payload = bytes
                .windows(6)
                .position(|window| window == b"07070X" || window == b"070701")
                .expect("cpio magic");
            bytes.truncate(payload);
            bytes.extend(newc(&format!(".{path}"), 0x2000_0000, &content));
            bytes.extend(newc("TRAILER!!!", 0, &[]));
            let (entries, reasons, _) = symbols_from_rpm(
                &bytes,
                &["libfoo.so.1()(64bit)".to_string()],
                "x86_64",
                "libfoo1",
            );
            assert!(entries.is_empty(), "{entries:?}");
            assert_eq!(reasons.len(), 1, "{reasons:?}");
            assert!(
                reasons[0].reason.contains("payload"),
                "{}",
                reasons[0].reason
            );
        }
        // A ghost-carrying RPM is refused before the
        // payload is touched: a legacy ghost record would
        // drain inside the streaming reader past the
        // extracted-byte budget.
        let mut builder =
            rpm::PackageBuilder::new("libfoo1", "1.0", "MIT", "x86_64", "synthetic library");
        builder
            .with_file_contents(
                library.clone(),
                rpm::FileOptions::new("/usr/lib64/libfoo.so.1"),
            )
            .unwrap();
        builder
            .with_ghost(rpm::FileOptions::ghost("/var/lib/libfoo/state"))
            .unwrap();
        let package = builder.build().unwrap();
        let mut bytes = Vec::new();
        package.write(&mut bytes).unwrap();
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(reasons[0].reason.contains("ghost"), "{}", reasons[0].reason);
        // A hardlink non-content member claiming payload
        // bytes in a legacy entry aborts on the first
        // probed byte instead of draining the claim.
        let mut builder =
            rpm::PackageBuilder::new("libfoo1", "1.0", "MIT", "x86_64", "synthetic library");
        builder.using_config(rpm::BuildConfig::v4().compression(rpm::CompressionType::None));
        for path in ["/usr/lib64/libfoo.so.1", "/usr/lib64/libfoo.so.1.2.3"] {
            builder
                .with_file_contents(
                    library.clone(),
                    rpm::FileOptions::new(path).hardlink("libfoo"),
                )
                .unwrap();
        }
        let package = builder.build().unwrap();
        let mut bytes = Vec::new();
        package.write(&mut bytes).unwrap();
        let payload = bytes
            .windows(6)
            .position(|window| window == b"07070X" || window == b"070701")
            .expect("cpio magic");
        bytes.truncate(payload);
        bytes.extend(newc("./usr/lib64/libfoo.so.1", 0x2000_0000, &library));
        bytes.extend(newc(
            "./usr/lib64/libfoo.so.1.2.3",
            library.len() as u32,
            &library,
        ));
        bytes.extend(newc("TRAILER!!!", 0, &[]));
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].reason.contains("payload"),
            "{}",
            reasons[0].reason
        );
    }

    #[test]
    fn trailer_prefixed_entry_name_is_not_the_trailer() {
        // Only the exact trailer name ends the claim scan:
        // an entry merely starting with it is a regular
        // entry whose claimed size is bounded like any
        // other, never a scan exit that leaves its claim
        // (and every later entry's) unvalidated.
        fn newc(name: &str, claimed: u32, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"070701");
            for field in [
                1,
                0o100644,
                0,
                0,
                1,
                0,
                claimed,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ] {
                out.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(content);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        let charge = std::cell::Cell::new(0u64);
        let mut payload = newc("TRAILER!!!evil", 0x4000_0000, b"hi");
        payload.extend(newc("TRAILER!!!", 0, &[]));
        let error =
            validate_legacy_cpio_claims(&payload, 0, rpm::CompressionType::None, &[2], &charge)
                .unwrap_err();
        assert!(error.contains("scanned bytes"), "{error}");
        // The exact trailer still ends the scan, and a
        // regular entry before it scans clean.
        let mut payload = newc("./usr/share/doc/readme", 2, b"hi");
        payload.extend(newc("TRAILER!!!", 0, &[]));
        validate_legacy_cpio_claims(&payload, 0, rpm::CompressionType::None, &[2], &charge)
            .expect("exact trailer ends the scan");
    }

    #[test]
    fn long_shared_dirname_is_refused_before_reader_clones() {
        // A shared long header dirname clones per entry
        // inside the streaming reader; path metadata is
        // bounded over borrowed entries before that
        // reader is built.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let path = format!("/{}/libfoo.so.1", "a".repeat(5_000));
        let bytes = synthetic_rpm(&[(&path, library)], &[]);
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].reason.contains("path metadata"),
            "{}",
            reasons[0].reason
        );
    }

    #[test]
    fn crafted_header_claims_are_refused_before_parse_allocation() {
        // Claimed header/data sizes and per-entry counts
        // are validated against the input before the rpm
        // crate allocates from them.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let judged = ["libfoo.so.1()(64bit)".to_string()];
        // Signature header data-section claim far past
        // the input.
        let mut bytes = synthetic_rpm(&[("/usr/lib64/libfoo.so.1", library.clone())], &[]);
        bytes[96 + 12..96 + 16].copy_from_slice(&0xf000_0000u32.to_be_bytes());
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].reason.contains("header claims"),
            "{}",
            reasons[0].reason
        );
        // Per-entry count claim past the data section:
        // first signature index entry as an int64 array
        // of 2^30 items.
        let mut bytes = synthetic_rpm(&[("/usr/lib64/libfoo.so.1", library)], &[]);
        bytes[96 + 16 + 4..96 + 16 + 8].copy_from_slice(&5u32.to_be_bytes());
        bytes[96 + 16 + 12..96 + 16 + 16].copy_from_slice(&0x4000_0000u32.to_be_bytes());
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].reason.contains("past its data section"),
            "{}",
            reasons[0].reason
        );
    }

    #[test]
    fn aggregate_and_string_header_claims_are_bounded() {
        // Aliased entries each retain a parsed copy, so
        // claimed parsed size aggregates across entries;
        // string-array counts and offsets into an empty
        // data section are bounded before parse too.
        fn header(entries: &[(u32, u32, u32)], data: usize) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0]);
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(data as u32).to_be_bytes());
            for (kind, offset, count) in entries {
                out.extend_from_slice(&1u32.to_be_bytes());
                out.extend_from_slice(&kind.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
            }
            out.resize(out.len() + data, 0);
            out
        }
        fn rpm_bytes(signature: Vec<u8>) -> Vec<u8> {
            let mut bytes = vec![0u8; 96];
            bytes[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
            bytes.extend(signature);
            while !bytes.len().is_multiple_of(8) {
                bytes.push(0);
            }
            bytes.extend(header(&[], 0));
            bytes
        }
        // 1000 int64 entries aliasing one 128 KiB region
        // claim 128 MiB parsed in aggregate.
        let aliased = rpm_bytes(header(&vec![(5, 0, 16_384); 1000], 128 * 1024));
        let error = validate_rpm_header_claims(&aliased).unwrap_err();
        assert!(error.contains("aggregate"), "{error}");
        // I18N string count past the data section.
        let i18n = rpm_bytes(header(&[(9, 0, u32::MAX)], 16));
        assert!(validate_rpm_header_claims(&i18n).is_err());
        // String offset into an empty data section.
        let empty = rpm_bytes(header(&[(6, 100, 1)], 0));
        assert!(validate_rpm_header_claims(&empty).is_err());
    }

    #[test]
    fn mixed_stripped_then_legacy_namesize_claim_is_refused() {
        // The claim scan continues past a stripped entry:
        // a legacy entry after it claiming a huge name
        // size refuses before the streaming reader
        // allocates from the claim.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let mut builder =
            rpm::PackageBuilder::new("libfoo1", "1.0", "MIT", "x86_64", "synthetic library");
        builder.using_config(rpm::BuildConfig::v4().compression(rpm::CompressionType::None));
        for path in ["/usr/lib64/libfoo.so.1", "/usr/share/doc/readme"] {
            builder
                .with_file_contents(library.clone(), rpm::FileOptions::new(path))
                .unwrap();
        }
        let package = builder.build().unwrap();
        let mut bytes = Vec::new();
        package.write(&mut bytes).unwrap();
        let payload = bytes
            .windows(6)
            .position(|window| window == b"07070X" || window == b"070701")
            .expect("cpio magic");
        bytes.truncate(payload);
        // Stripped entry for header index 0 plus content.
        bytes.extend_from_slice(b"07070X");
        bytes.extend_from_slice(format!("{:08x}", 0).as_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&library);
        bytes.resize(bytes.len() + (4 - library.len() % 4) % 4, 0);
        // Legacy entry claiming a 1 GiB name.
        bytes.extend_from_slice(b"070701");
        for field in [1u32, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x4000_0000, 0] {
            bytes.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].reason.contains("entry name claims"),
            "{}",
            reasons[0].reason
        );
    }

    #[test]
    fn gnu_unique_exported_symbols_are_judged() {
        // STB_GNU_UNIQUE (10) is an exported defined dynamic
        // binding (C++ inline/static-local guards): its
        // removal under a retained soname must warn like a
        // global's.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1), ("foo_unique", 10, 0, 1)]);
        let bytes = synthetic_rpm(&[("/usr/lib64/libfoo.so.1", library)], &[]);
        let (entries, reasons, _) = symbols_from_rpm(
            &bytes,
            &["libfoo.so.1()(64bit)".to_string()],
            "x86_64",
            "libfoo1",
        );
        assert!(reasons.is_empty(), "{reasons:?}");
        assert_eq!(
            entries[0].symbols,
            BTreeSet::from(["foo_bar".to_string(), "foo_unique".to_string()])
        );
    }

    #[test]
    fn soname_resolution_chains_dotdot_extensionless_and_dt_soname() {
        let judged = ["libfoo.so.1()(64bit)".to_string()];
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        // Chained symlinks: .so.1 -> .so.1.2 -> .so.1.2.3.
        let bytes = synthetic_rpm(
            &[("/usr/lib64/libfoo.so.1.2.3", library.clone())],
            &[
                ("/usr/lib64/libfoo.so.1", "libfoo.so.1.2"),
                ("/usr/lib64/libfoo.so.1.2", "libfoo.so.1.2.3"),
            ],
        );
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(reasons.is_empty(), "chain: {reasons:?}");
        assert_eq!(entries[0].symbols, BTreeSet::from(["foo_bar".to_string()]));
        // A ../ target beside another copy of the basename:
        // normalization picks the named copy, not ambiguity.
        let decoy = synthetic_elf(true, &[("foo_decoy", 1, 0, 1)]);
        let bytes = synthetic_rpm(
            &[
                ("/usr/lib64/libfoo.so.1.2.3", library.clone()),
                ("/usr/lib/libfoo.so.1.2.3", decoy),
            ],
            &[("/usr/lib64/libfoo.so.1", "../lib64/libfoo.so.1.2.3")],
        );
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(reasons.is_empty(), "dotdot: {reasons:?}");
        assert_eq!(entries[0].symbols, BTreeSet::from(["foo_bar".to_string()]));
        // An extensionless symlink target is retained.
        let bytes = synthetic_rpm(
            &[("/usr/lib64/libfoo-1.2", library.clone())],
            &[("/usr/lib64/libfoo.so.1", "libfoo-1.2")],
        );
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(reasons.is_empty(), "extensionless: {reasons:?}");
        assert_eq!(entries[0].symbols, BTreeSet::from(["foo_bar".to_string()]));
        // DT_SONAME differs from the filename: the library
        // is found by its recorded soname.
        let named = synthetic_elf_with_soname(true, &[("foo_bar", 1, 0, 1)], Some("libfoo.so.1"));
        let bytes = synthetic_rpm(&[("/usr/lib64/libbar.so.2", named)], &[]);
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(reasons.is_empty(), "dt_soname: {reasons:?}");
        assert_eq!(entries[0].symbols, BTreeSet::from(["foo_bar".to_string()]));
        // A symlink cycle resolves to nothing, bounded.
        let bytes = synthetic_rpm(
            &[],
            &[
                ("/usr/lib64/libfoo.so.1", "libfoo.so.1.2"),
                ("/usr/lib64/libfoo.so.1.2", "libfoo.so.1"),
            ],
        );
        let (entries, reasons, _) = symbols_from_rpm(&bytes, &judged, "x86_64", "libfoo1");
        assert!(entries.is_empty() && reasons.len() == 1, "{reasons:?}");
    }

    #[test]
    fn cross_binary_same_soname_differing_sets_are_unjudgeable_not_union() {
        // Two candidate binaries provide one soname/arch
        // with different exports: unioning them would mask
        // a removal from one copy. Identical copies judge
        // once and Pass.
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_a", "foo_b"])],
        ));
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_a"])]);
        candidate.absorb(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_b"])],
        ));
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&candidate)),
                CheckOutcome::Unknown { .. }
            ),
            "differing copies must not union to Pass"
        );
        let mut candidate = surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_a", "foo_b"])],
        );
        candidate.absorb(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_a", "foo_b"])],
        ));
        assert_eq!(
            abi_symbols_outcome(&previous, Some(&candidate)),
            CheckOutcome::Pass
        );
    }

    #[test]
    fn ambiguous_and_truncated_reasons_outside_the_retained_set_pass() {
        // The shared previous surface is the union over
        // every credited spelling's retained sonames: a
        // spelling retaining only libfoo must not read
        // Unknown from libbar ambiguity, or from the
        // reason-truncation summary collapsing libbar-scoped
        // reasons, in that shared surface. The same
        // truncation over the retained soname still reads
        // Unknown.
        let mut previous_surface =
            surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        previous_surface.judged_keys = BTreeSet::from([
            ("libfoo.so.1(64bit)".to_string(), "x86_64".to_string()),
            ("libbar.so.1(64bit)".to_string(), "x86_64".to_string()),
        ]);
        previous_surface.ambiguous =
            BTreeSet::from([("libbar.so.1(64bit)".to_string(), "x86_64".to_string())]);
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.judged_keys =
            BTreeSet::from([("libfoo.so.1(64bit)".to_string(), "x86_64".to_string())]);
        assert_eq!(
            abi_symbols_outcome(
                &PreviousSymbols::Surface(previous_surface.clone()),
                Some(&candidate)
            ),
            CheckOutcome::Pass,
            "ambiguous libbar outside the retained set must not pollute"
        );
        // Past the retained-reason bound with libbar-scoped
        // reasons only: the truncation summary is scoped to
        // the omitted reasons, so it filters out with them.
        let mut truncated = previous_surface.clone();
        truncated.ambiguous.clear();
        truncated.absorb(SymbolSurface {
            unjudgeable: (0..100)
                .map(|index| {
                    UnjudgeableReason::for_soname(
                        "x86_64",
                        "libbar.so.1(64bit)",
                        format!("libbar{index} download failed"),
                    )
                })
                .collect(),
            ..SymbolSurface::default()
        });
        assert_eq!(
            abi_symbols_outcome(&PreviousSymbols::Surface(truncated), Some(&candidate)),
            CheckOutcome::Pass,
            "truncation summary over non-retained sonames must not pollute"
        );
        // Truncation over the retained soname: the summary
        // stands and the comparison reads Unknown.
        let mut truncated = previous_surface;
        truncated.ambiguous.clear();
        truncated.absorb(SymbolSurface {
            unjudgeable: (0..100)
                .map(|index| {
                    UnjudgeableReason::for_soname(
                        "x86_64",
                        "libfoo.so.1(64bit)",
                        format!("libfoo{index} download failed"),
                    )
                })
                .collect(),
            ..SymbolSurface::default()
        });
        assert!(
            matches!(
                abi_symbols_outcome(&PreviousSymbols::Surface(truncated), Some(&candidate)),
                CheckOutcome::Unknown { .. }
            ),
            "truncation summary over the retained soname must read Unknown"
        );
    }

    #[test]
    fn whole_binary_failure_scopes_per_judged_soname() {
        // A multi-soname binary's download/extract failure
        // is one reason per canonical soname: beside a
        // clean retained libfoo it reads Pass for a spelling
        // retaining only libfoo when the failure is
        // libbar's, and Unknown when it is libfoo's too.
        let canonical: BTreeSet<String> = ["libbar.so.1(64bit)", "libfoo.so.1(64bit)"]
            .iter()
            .map(|soname| soname.to_string())
            .collect();
        let reasons = scoped_unjudgeable("x86_64", &canonical, "libboth1 RPM download failed");
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            reasons
                .iter()
                .all(|reason| reason.arch.as_deref() == Some("x86_64") && reason.soname.is_some()),
            "{reasons:?}"
        );
        let mut previous_surface =
            surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        previous_surface.judged_keys = BTreeSet::from([
            ("libfoo.so.1(64bit)".to_string(), "x86_64".to_string()),
            ("libbar.so.1(64bit)".to_string(), "x86_64".to_string()),
        ]);
        previous_surface.unjudgeable = reasons
            .into_iter()
            .filter(|reason| reason.soname.as_deref() == Some("libbar.so.1(64bit)"))
            .collect();
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.judged_keys =
            BTreeSet::from([("libfoo.so.1(64bit)".to_string(), "x86_64".to_string())]);
        assert_eq!(
            abi_symbols_outcome(
                &PreviousSymbols::Surface(previous_surface),
                Some(&candidate)
            ),
            CheckOutcome::Pass
        );
        // No judged soname scopes to the arch alone.
        let reasons = scoped_unjudgeable("x86_64", &BTreeSet::new(), "download failed");
        assert_eq!(reasons.len(), 1);
        assert_eq!(reasons[0].soname, None);
    }

    #[test]
    fn dt_soname_copy_beside_a_named_library_does_not_ambiguate_it() {
        // DT_SONAME matching is the fallback for a library
        // whose filename is not the soname: beside a
        // name-resolved library, a differing or malformed
        // copy carrying the same DT_SONAME under another
        // path must not unjudge the named library.
        let named = PayloadEntry {
            path: "/usr/lib64/libfoo.so.1".to_string(),
            linkto: None,
            content: Some(synthetic_elf(true, &[("foo_bar", 1, 0, 1)])),
            digest: None,
            size: 0,
            dt_soname: Some("libfoo.so.1".to_string()),
        };
        let differing = PayloadEntry {
            path: "/usr/lib64/compat/libother.so.9".to_string(),
            linkto: None,
            content: Some(synthetic_elf_with_soname(
                true,
                &[("foo_other", 1, 0, 1)],
                Some("libfoo.so.1"),
            )),
            digest: None,
            size: 0,
            dt_soname: Some("libfoo.so.1".to_string()),
        };
        let malformed = PayloadEntry {
            path: "/usr/lib64/plugin/libbroken.so.9".to_string(),
            linkto: None,
            content: Some(b"\x7fELFgarbage".to_vec()),
            digest: None,
            size: 0,
            dt_soname: Some("libfoo.so.1".to_string()),
        };
        for extra in [differing, malformed] {
            let retained = vec![
                PayloadEntry {
                    path: named.path.clone(),
                    linkto: None,
                    content: named.content.clone(),
                    digest: None,
                    size: 0,
                    dt_soname: named.dt_soname.clone(),
                },
                extra,
            ];
            assert_eq!(
                resolve_soname(
                    &PayloadIndex::new(&retained),
                    "libfoo.so.1(64bit)",
                    &mut { MAX_RESOLUTION_VISITS },
                    &mut SymbolCache::default()
                )
                .unwrap()
                .as_ref()
                .clone(),
                BTreeSet::from(["foo_bar".to_string()]),
                "named library judges beside a DT_SONAME copy"
            );
        }
    }

    #[test]
    fn absorb_ambiguous_bound_is_enforced_after_the_extend() {
        // Absorbing a surface carrying more ambiguous keys
        // than the aggregate bound into an empty one is
        // bound-exceeded and reads Unknown, never a retained
        // oversized ambiguous set beside a Pass; a directly
        // constructed oversized ambiguous/judged-key set
        // reads Unknown the same way.
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])],
        ));
        let ambiguous: BTreeSet<(String, String)> = (0..=MAX_TOTAL_ENTRIES)
            .map(|index| (format!("lib{index}.so.1(64bit)"), "x86_64".to_string()))
            .collect();
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.absorb(SymbolSurface {
            ambiguous: ambiguous.clone(),
            ..SymbolSurface::default()
        });
        assert!(candidate.bound_exceeded, "absorb past the ambiguous bound");
        assert!(candidate.ambiguous.len() <= MAX_TOTAL_ENTRIES);
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&candidate)),
                CheckOutcome::Unknown { .. }
            ),
            "absorbed ambiguous bound excess reads Unknown"
        );
        let mut direct = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        direct.ambiguous = ambiguous;
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&direct)),
                CheckOutcome::Unknown { .. }
            ),
            "direct ambiguous bound excess reads Unknown"
        );
        let mut direct = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        direct.judged_keys = (0..=MAX_TOTAL_ENTRIES)
            .map(|index| (format!("lib{index}.so.1(64bit)"), "x86_64".to_string()))
            .collect();
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&direct)),
                CheckOutcome::Unknown { .. }
            ),
            "direct judged-keys bound excess reads Unknown"
        );
    }

    #[test]
    fn aggregate_entry_bound_and_note_detail_are_bounded() {
        // A surface past the aggregate entry bound is
        // unjudgeable, never a truncated Pass.
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])],
        ));
        let mut candidate = surface(1, vec![entry("libfoo.so.1(64bit)", "x86_64", &["foo_bar"])]);
        let many: Vec<SonameSymbols> = (0..10_000)
            .map(|index| SonameSymbols {
                soname: format!("lib{index}.so.1(64bit)"),
                arch: "x86_64".to_string(),
                symbols: BTreeSet::new(),
            })
            .collect();
        candidate.absorb(surface(1, many));
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&candidate)),
                CheckOutcome::Unknown { .. }
            ),
            "aggregate bound excess must read Unknown"
        );
        // A mass removal across many sonames stays one
        // bounded detail line.
        let previous_entries: Vec<SonameSymbols> = (0..100)
            .map(|index| SonameSymbols {
                soname: format!("lib{index}.so.1(64bit)"),
                arch: "x86_64".to_string(),
                symbols: (0..60)
                    .map(|symbol| format!("sym_{index}_{symbol}"))
                    .collect(),
            })
            .collect();
        let candidate_entries: Vec<SonameSymbols> = (0..100)
            .map(|index| SonameSymbols {
                soname: format!("lib{index}.so.1(64bit)"),
                arch: "x86_64".to_string(),
                symbols: BTreeSet::new(),
            })
            .collect();
        let previous = PreviousSymbols::Surface(surface(1, previous_entries));
        let candidate = surface(1, candidate_entries);
        match abi_symbols_outcome(&previous, Some(&candidate)) {
            CheckOutcome::Note { detail } => {
                assert!(detail.len() < 16_384, "detail {} bytes", detail.len());
                assert!(detail.contains("more"), "{detail}");
            }
            other => panic!("expected Note, got {other:?}"),
        }
    }
    #[test]
    fn scoped_reasons_bound_before_expansion_past_64() {
        // More than the retained-reason bound of scoped
        // reasons collapse into the summary carrying their
        // scopes, bounded before the expansion is built:
        // retained reasons never exceed the bound, a
        // retained soname in the omitted scopes still
        // reads Unknown, and one outside them passes.
        let canonical: BTreeSet<String> = (0..200)
            .map(|index| format!("lib{index}.so.1(64bit)"))
            .collect();
        let reasons = scoped_unjudgeable("x86_64", &canonical, "download failed");
        assert!(
            reasons.len() <= MAX_RETAINED_REASONS,
            "retained reasons {} past the bound",
            reasons.len()
        );
        let summary = reasons
            .iter()
            .find(|reason| !reason.omitted_scopes.is_empty())
            .expect("truncation summary");
        assert_eq!(
            summary.omitted_scopes.len(),
            200 - (MAX_RETAINED_REASONS - 1)
        );
        // Repeated scoped additions into one surface stay
        // bounded the same way.
        let mut candidate = surface(1, vec![entry("lib199.so.1(64bit)", "x86_64", &["foo_bar"])]);
        candidate.judged_keys = canonical
            .iter()
            .map(|soname| (soname.clone(), "x86_64".to_string()))
            .collect();
        for _ in 0..3 {
            candidate.add_scoped_unjudgeable("x86_64", &canonical, false, "download failed");
        }
        assert!(candidate.unjudgeable.len() <= MAX_RETAINED_REASONS);
        let previous = PreviousSymbols::Surface(surface(
            1,
            vec![entry("lib199.so.1(64bit)", "x86_64", &["foo_bar"])],
        ));
        assert!(
            matches!(
                abi_symbols_outcome(&previous, Some(&candidate)),
                CheckOutcome::Unknown { .. }
            ),
            "omitted scope over a retained soname reads Unknown"
        );
        // Judged keys record bounded before expansion.
        let many: BTreeSet<String> = (0..=MAX_TOTAL_ENTRIES)
            .map(|index| format!("lib{index}.so.1(64bit)"))
            .collect();
        let mut bounded = SymbolSurface::default();
        bounded.add_judged_keys("x86_64", &many, false);
        assert!(bounded.bound_exceeded);
        assert!(bounded.judged_keys.len() <= MAX_TOTAL_ENTRIES);
    }

    #[test]
    fn resolution_budget_is_shared_across_same_basename_matches() {
        // Many same-basename symlinks in distinct
        // directories, each chaining onward: resolution
        // draws on one budget shared across matches, and
        // exhaustion is unjudgeable rather than quadratic
        // work or a truncated candidate set.
        let library = synthetic_elf(true, &[("foo_bar", 1, 0, 1)]);
        let mut retained: Vec<PayloadEntry> = (0..64)
            .map(|index| PayloadEntry {
                path: format!("/usr/lib{index}/libfoo.so.1"),
                linkto: Some(format!("/usr/lib{index}/libfoo.so.1.2")),
                content: None,
                digest: None,
                size: 0,
                dt_soname: None,
            })
            .collect();
        retained.extend((0..64).map(|index| PayloadEntry {
            path: format!("/usr/lib{index}/libfoo.so.1.2"),
            linkto: Some("/usr/lib64/libfoo.so.1.2.3".to_string()),
            content: None,
            digest: None,
            size: 0,
            dt_soname: None,
        }));
        retained.push(PayloadEntry {
            path: "/usr/lib64/libfoo.so.1.2.3".to_string(),
            linkto: None,
            content: Some(library),
            digest: None,
            size: 0,
            dt_soname: None,
        });
        let index = PayloadIndex::new(&retained);
        // A budget too small for every match exhausts
        // instead of resetting per match.
        let mut visits = 10usize;
        let error = resolve_soname(
            &index,
            "libfoo.so.1(64bit)",
            &mut visits,
            &mut SymbolCache::default(),
        )
        .unwrap_err();
        assert!(error.contains("resolution work"), "{error}");
        // The full budget resolves every match through the
        // index to the one library.
        let mut visits = MAX_RESOLUTION_VISITS;
        let symbols = resolve_soname(
            &index,
            "libfoo.so.1(64bit)",
            &mut visits,
            &mut SymbolCache::default(),
        )
        .unwrap();
        assert_eq!(*symbols, BTreeSet::from(["foo_bar".to_string()]));
        assert!(
            MAX_RESOLUTION_VISITS - visits <= retained.len() * 3,
            "indexed resolution visits {} for {} entries",
            MAX_RESOLUTION_VISITS - visits,
            retained.len()
        );
    }
}
