use super::*;

/// One capability as RPM records it: a name, optionally
/// versioned (`libfoo.so.1()(64bit)`, `foo >= 1:2.0-1`,
/// `/usr/bin/foo`). Rich boolean dependencies are not a
/// capability this judge parses; they read Unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub name: String,
    pub op: Option<CapOp>,
    pub evr: Option<String>,
}

/// The comparison a versioned capability carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapOp {
    Less,
    LessEq,
    Equal,
    GreaterEq,
    Greater,
}

impl Capability {
    /// Parse one capability string. `None` is unparsable:
    /// empty, a rich (boolean) dependency, a name outside
    /// the RPM capability charset, an operator with no
    /// EVR, an EVR with no operator, or a malformed EVR.
    /// Parenthesised names are ordinary RPM capabilities
    /// (`pkgconfig(foo)`, `cmake(Foo)`, `perl(Module)`,
    /// `libfoo.so.1()(64bit)`, `foo(x86-64)`) and parse; a
    /// rich dependency is recognised by its boolean shape
    /// (a leading parenthesis or a boolean keyword),
    /// never by the mere presence of parentheses.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.starts_with('(') {
            return None;
        }
        let mut parts = text.split_whitespace();
        let name = parts.next()?;
        if !valid_capability_name(name)
            || matches!(
                name,
                "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
            )
        {
            return None;
        }
        let (op, evr) = match (parts.next(), parts.next(), parts.next()) {
            (None, None, None) => (None, None),
            (Some(op), Some(evr), None) => {
                let op = match op {
                    "<" => CapOp::Less,
                    "<=" => CapOp::LessEq,
                    "=" => CapOp::Equal,
                    ">=" => CapOp::GreaterEq,
                    ">" => CapOp::Greater,
                    _ => return None,
                };
                if !valid_evr(evr) {
                    return None;
                }
                (Some(op), Some(evr.to_string()))
            }
            _ => return None,
        };
        Some(Self {
            name: name.to_string(),
            op,
            evr,
        })
    }

    /// Whether a provide satisfies this requirement: same
    /// name, and when both sides are versioned they
    /// compare as required under dependency overlap
    /// semantics ([`compare_dependency_evr`]): epoch
    /// always compares (absent is 0), release only when
    /// both sides name it, so a provider `2.0-1`
    /// satisfies `= 2.0` and `2.0` satisfies `= 2.0-1`,
    /// but `3:2.0-1` does not satisfy `= 2.0`. An
    /// unversioned provide satisfies a versioned
    /// requirement by name: the published snapshot
    /// carries dozens of such requirements (`perl(Mouse)`
    /// at least 0.35 against the unversioned `perl(Mouse)`
    /// provide, a `-lang` sibling's base-name equality
    /// against the unversioned alias), and the solver
    /// resolves them, so reading them unsatisfied fails
    /// installable candidates. `None` when the
    /// comparison itself is unparsable: unknown, never a
    /// guessed satisfaction or refusal.
    pub(crate) fn satisfied_by(&self, provide: &Capability) -> Option<bool> {
        if self.name != provide.name {
            return Some(false);
        }
        match (self.op, &self.evr, &provide.evr) {
            (None, _, _) | (_, _, None) => Some(true),
            (Some(op), Some(want), Some(have)) => {
                let ord = compare_dependency_evr(have, want)?;
                Some(match op {
                    CapOp::Less => ord == Ordering::Less,
                    CapOp::LessEq => ord != Ordering::Greater,
                    CapOp::Equal => ord == Ordering::Equal,
                    CapOp::GreaterEq => ord != Ordering::Less,
                    CapOp::Greater => ord == Ordering::Greater,
                })
            }
            _ => Some(false),
        }
    }
}

/// One requirement as the judge reads it: a plain
/// capability, a parenthesised plain capability, rich
/// `with` `(A with B)`, rich alternatives
/// `(alt or alt ...)`, a rich conditional
/// `(required if trigger)`, or a rich conditional
/// with an else branch `(required if trigger else
/// fallback)`, whose sides are plain capabilities,
/// optionally versioned. A rich `and` `(A and B ...)`
/// parses to one plain requirement per side, which
/// is exactly its reading: every side required, each
/// through any provider, split providers included.
/// `alternatives` carries one entry per alternative;
/// an entry's bounds must all be satisfied by one
/// provider binary together (a `with` requirement is
/// one entry carrying both sides, the recorded
/// same-name version range included, and two
/// providers satisfying the sides separately do not
/// resolve it, which is exactly the false Pass
/// expanding `with` into two plain requirements
/// would earn), and one satisfied alternative
/// resolves the requirement. A conditional
/// carries its required capability as the sole
/// alternative and its trigger apart: the required
/// capability resolving resolves it, no trigger
/// provider in the judged set resolves it vacuously,
/// and only a definitely firing trigger beside a
/// proven unresolvable required capability fails it.
/// An else branch rides apart the same way: it is
/// the requirement when the trigger cannot fire, the
/// required capability is the requirement when the
/// trigger definitely fires, and between those both
/// branches must resolve (see
/// `requirement_satisfied`). Every other rich
/// shape is unparsable and fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Requirement {
    pub(crate) alternatives: Vec<Vec<Capability>>,
    pub(crate) trigger: Option<Capability>,
    pub(crate) else_required: Option<Capability>,
}

impl Requirement {
    /// Parse one recorded requirement text. A rich
    /// `and` expands to one plain requirement per
    /// side; every other judged shape is one
    /// requirement. `None` is unparsable.
    pub(crate) fn parse(text: &str) -> Option<Vec<Self>> {
        // otherproviders(...) is a Conflicts reading, not
        // a requirement shape; anywhere in a requirement
        // text it is unparsable and fails closed.
        if text
            .split_whitespace()
            .any(|token| token.trim_start_matches('(').starts_with("otherproviders("))
        {
            return None;
        }
        if let Some(cap) = Capability::parse(text) {
            return Some(vec![Self::plain(cap)]);
        }
        let inner = text.trim().strip_prefix('(')?.strip_suffix(')')?;
        let tokens: Vec<&str> = inner.split_whitespace().collect();
        let bound =
            |name: &str, op: &str, evr: &str| Capability::parse(&format!("{name} {op} {evr}"));
        let plain = |segment: &[&str]| match segment {
            [name] => Capability::parse(name),
            [name, op, evr] => bound(name, op, evr),
            _ => None,
        };
        if tokens.contains(&"or") {
            // Alternatives: each segment between `or`
            // keywords is one plain capability,
            // optionally versioned. A segment carrying
            // any other boolean shape (a `with` range, an
            // `and`/`if` arm, a nested group) is not a
            // plain capability and fails the whole parse.
            let mut alternatives = Vec::new();
            for segment in tokens.split(|token| *token == "or") {
                let cap = match segment {
                    [name] => Capability::parse(name)?,
                    [name, op, evr] => bound(name, op, evr)?,
                    _ => return None,
                };
                alternatives.push(vec![cap]);
            }
            if alternatives.len() < 2 {
                return None;
            }
            return Some(vec![Self {
                alternatives,
                trigger: None,
                else_required: None,
            }]);
        }
        if tokens.contains(&"and") {
            // And: each segment between `and` keywords
            // is one plain capability, optionally
            // versioned, required through any provider.
            // Expanding to one plain requirement per
            // side is the whole judgement, split
            // providers included; a segment carrying
            // any other boolean shape is not a plain
            // capability and fails the whole parse.
            let mut sides = Vec::new();
            for segment in tokens.split(|token| *token == "and") {
                sides.push(Self::plain(plain(segment)?));
            }
            if sides.len() < 2 {
                return None;
            }
            return Some(sides);
        }
        if tokens.contains(&"if") {
            // Conditional: the required side of the one
            // `if` keyword and the trigger after it are
            // plain capabilities, optionally versioned,
            // and one `else` arm after the trigger
            // carries the fallback capability the same
            // way. A second `if` or `else`, or a side
            // carrying any other boolean shape, is not a
            // plain capability and fails the whole parse.
            let mut sides = tokens.split(|token| *token == "if");
            let required = plain(sides.next()?)?;
            let rest = sides.next()?;
            if sides.next().is_some() {
                return None;
            }
            let mut arms = rest.split(|token| *token == "else");
            let trigger = plain(arms.next()?)?;
            let else_required = match arms.next() {
                Some(segment) => Some(plain(segment)?),
                None => None,
            };
            if arms.next().is_some() {
                return None;
            }
            return Some(vec![Self {
                alternatives: vec![vec![required]],
                trigger: Some(trigger),
                else_required,
            }]);
        }
        if tokens.contains(&"with") {
            // With: each side of the one `with` keyword
            // is one plain capability, optionally
            // versioned, same or different name. A
            // second `with`, or a side carrying any
            // other boolean shape, is not a plain
            // capability and fails the whole parse. Both
            // sides ride one alternative, so one
            // provider binary must satisfy them
            // together.
            let mut sides = tokens.split(|token| *token == "with");
            let left = plain(sides.next()?)?;
            let right = plain(sides.next()?)?;
            if sides.next().is_some() {
                return None;
            }
            return Some(vec![Self {
                alternatives: vec![vec![left, right]],
                trigger: None,
                else_required: None,
            }]);
        }
        match tokens.as_slice() {
            [name] => Some(vec![Self::plain(Capability::parse(name)?)]),
            [name, op, evr] => Some(vec![Self::plain(bound(name, op, evr)?)]),
            _ => None,
        }
    }

    pub(crate) fn plain(cap: Capability) -> Self {
        Self {
            alternatives: vec![vec![cap]],
            trigger: None,
            else_required: None,
        }
    }

    /// The branch requirements that can be the
    /// operative requirement in the judged set: a
    /// plain, alternatives or `with` requirement is
    /// its own sole branch; a conditional's required
    /// branch is operative unless its trigger provably
    /// cannot fire, when it resolves vacuously and no
    /// branch is operative; an else requirement's
    /// fallback branch alone is operative when the
    /// trigger cannot fire, its required branch alone
    /// when the trigger definitely fires, and either
    /// branch between those. The sole-satisfaction and
    /// pair-scoped arms judge every operative branch,
    /// so a branch past the required capability is
    /// never invisible to them.
    pub(crate) fn branches(&self, trigger_absent: bool, trigger_definite: bool) -> Vec<Self> {
        let Some(_) = &self.trigger else {
            return vec![self.clone()];
        };
        let required = Self {
            alternatives: self.alternatives.clone(),
            trigger: None,
            else_required: None,
        };
        match &self.else_required {
            None if trigger_absent => Vec::new(),
            None => vec![required],
            Some(fallback) if trigger_absent => vec![Self::plain(fallback.clone())],
            Some(_) if trigger_definite => vec![required],
            Some(fallback) => vec![required, Self::plain(fallback.clone())],
        }
    }

    /// Every capability the requirement names, across
    /// all alternatives, the conditional trigger and
    /// the else branch: the touch and provider-lookup
    /// arms judge all of them, so an alternative,
    /// trigger or fallback past the first name is
    /// never invisible to the replacement arms.
    /// A range names its one name twice; set and any-of
    /// callers read that as the one name it is.
    pub(crate) fn caps(&self) -> impl Iterator<Item = &Capability> {
        self.alternatives
            .iter()
            .flatten()
            .chain(self.trigger.iter())
            .chain(self.else_required.iter())
    }

    /// The exact-EVR pins an equality requirement
    /// carries: a plain equality (an `and` side
    /// included, each side parsing plain), and each
    /// equality side of a `with`, whose sides both
    /// bind the one provider binary. An alternatives
    /// or conditional requirement carries none: the
    /// other alternative may satisfy it, the trigger
    /// may never fire, or the else branch may be the
    /// operative one, so it pins nothing to the old
    /// build.
    pub(crate) fn exact_pins(&self) -> impl Iterator<Item = (&str, &str)> {
        // Borrowing, never a temporary Vec: the survivor
        // scan asks this per requirement and short-circuits
        // on the first pin that binds.
        let bounds: &[Capability] = if self.trigger.is_some() {
            &[]
        } else {
            match self.alternatives.as_slice() {
                [bounds] => bounds,
                _ => &[],
            }
        };
        bounds
            .iter()
            .filter(|cap| cap.op == Some(CapOp::Equal))
            .filter_map(|cap| cap.evr.as_deref().map(|evr| (cap.name.as_str(), evr)))
    }

    /// Whether one provider binary's provides satisfy
    /// this requirement's alternatives: some alternative
    /// whose every bound some provide of that same
    /// binary satisfies. For a conditional this reads
    /// the required capability only; whether the
    /// trigger fires and which branch is operative is
    /// `requirement_satisfied`'s and `branches`'
    /// judgement over the whole provider set. `None`
    /// when no alternative is satisfied and a bound
    /// comparison of an unsatisfied alternative is
    /// unparsable, so that alternative could still
    /// resolve it: unknown, never a guessed refusal.
    pub(crate) fn satisfied_by_provider(&self, provides: &[Capability]) -> Option<bool> {
        let mut unknown = false;
        for bounds in &self.alternatives {
            let mut alternative_unknown = false;
            let mut alternative_satisfied = true;
            for bound in bounds {
                let mut bound_unknown = false;
                let mut bound_satisfied = false;
                for provide in provides {
                    match bound.satisfied_by(provide) {
                        Some(true) => bound_satisfied = true,
                        Some(false) => {}
                        None => bound_unknown = true,
                    }
                }
                if !bound_satisfied {
                    alternative_satisfied = false;
                    if bound_unknown {
                        alternative_unknown = true;
                    } else {
                        // A bound proven unsatisfied kills
                        // the alternative however an earlier
                        // bound's comparison read.
                        alternative_unknown = false;
                        break;
                    }
                }
            }
            if alternative_satisfied {
                return Some(true);
            }
            if alternative_unknown {
                unknown = true;
            }
        }
        if unknown { None } else { Some(false) }
    }

    pub(crate) fn text(&self) -> String {
        if let Some(trigger) = &self.trigger
            && let [bounds] = self.alternatives.as_slice()
            && let [required] = bounds.as_slice()
        {
            // A conditional's sole alternative is its one
            // required capability by construction.
            return match &self.else_required {
                Some(fallback) => format!(
                    "({} if {} else {})",
                    cap_text(required),
                    cap_text(trigger),
                    cap_text(fallback)
                ),
                None => format!("({} if {})", cap_text(required), cap_text(trigger)),
            };
        }
        match self.alternatives.as_slice() {
            [bounds] => match bounds.as_slice() {
                [cap] => cap_text(cap),
                bounds => format!(
                    "({})",
                    bounds
                        .iter()
                        .map(cap_text)
                        .collect::<Vec<_>>()
                        .join(" with ")
                ),
            },
            alternatives => format!(
                "({})",
                alternatives
                    .iter()
                    .map(|bounds| bounds
                        .iter()
                        .map(cap_text)
                        .collect::<Vec<_>>()
                        .join(" with "))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        }
    }
}

/// Whether a capability name is in the RPM charset the
/// published distro records: an absolute valid path, a
/// `name:/path` file provide (`bash:/usr/bin/bash`), or a
/// base of alphanumerics and `-._+~` with up to three
/// parenthesised suffix groups. Group content carries the
/// separators capability generators emit - `::`, a single
/// colon (`locale(pkg:lang)`, `mvn(group:artifact)`), a
/// leading colon with `=` (`font(:lang=aa)`), a slash
/// (`mimehandler(image/jpeg)`), `;` fields
/// (`postscriptdriver(vendor;model;)`), `@` locale
/// modifiers, and one nested group
/// (`bundled(golang(example.com/pkg))`) - and an empty
/// group is the recorded form alone (`application()`,
/// `metainfo()`) or as the soname marker before `(64bit)`
/// (`libfoo.so.1()(64bit)`,
/// `gstreamer1(element-x)()(64bit)`). Nothing sits
/// between or after the groups. A name carrying any
/// other character or parenthesis placement (`oth/er`,
/// `oth;er`, `oth[er]`, `oth()er`, `oth()(er)`,
/// `libfoo.so.1()64bit`, a relative path `usr/bin/foo`)
/// is not a distinct capability; it is malformed
/// evidence collapsing to the identity it lexically
/// names, so it reads as unparsable text the touch arms
/// judge, never an exact-match miss that proves green.
/// The recorded shapes are exact-match distinct in RPM:
/// `application()` is provided and required as itself,
/// never as `application`.
pub(crate) fn valid_capability_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('(') {
        return false;
    }
    if name.starts_with('/') {
        return valid_path(name) && balanced_parens(name);
    }
    fn charset(c: char) -> bool {
        c.is_ascii_alphanumeric() || "-._+~".contains(c)
    }
    fn group_charset(c: char) -> bool {
        // Font capability names carry the font's own
        // script; the rest is the recorded ASCII separator
        // set.
        c.is_alphanumeric() || "-._+~:;/=@'\\".contains(c)
    }
    /// One group's content: nonempty, recorded separator
    /// characters only, parentheses balanced at most one
    /// level deep (the nested generator group), and no
    /// empty nested group.
    fn valid_group(content: &str) -> bool {
        if content.is_empty()
            || !content.chars().any(|c| c.is_alphanumeric())
            || content.contains(":::")
            || content.starts_with("::")
            || content.ends_with("::")
            || !content
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, ':' | '_'))
            || !content
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, ';' | ')' | '+' | ':'))
        {
            return false;
        }
        let mut depth = 0i32;
        let mut previous = '\0';
        for c in content.chars() {
            match c {
                '(' => {
                    depth += 1;
                    if depth > 1 {
                        return false;
                    }
                }
                ')' => {
                    if previous == '(' {
                        return false;
                    }
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ if group_charset(c) => {}
                _ => return false,
            }
            previous = c;
        }
        depth == 0
    }
    let Some(open) = name.find('(') else {
        if name.chars().all(charset) {
            return true;
        }
        // The `name:/path` file provide: a plain base, a
        // colon, and an absolute valid path.
        return match name.split_once(":/") {
            Some((base, path)) => {
                !base.is_empty() && base.chars().all(charset) && valid_path(&format!("/{path}"))
            }
            None => false,
        };
    };
    let (base, mut rest) = name.split_at(open);
    if base.is_empty() || !base.chars().all(charset) {
        return false;
    }
    // Split the suffix into its top-level groups; a
    // nested group stays inside its outer group's content.
    let mut groups: Vec<&str> = Vec::new();
    while let Some(stripped) = rest.strip_prefix('(') {
        let mut depth = 1i32;
        let mut close = None;
        for (at, c) in stripped.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(at);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            return false;
        };
        groups.push(&stripped[..close]);
        if groups.len() > 3 {
            return false;
        }
        rest = &stripped[close + 1..];
    }
    if !rest.is_empty() {
        return false;
    }
    match groups.as_slice() {
        [only] => only.is_empty() || valid_group(only),
        [first, second] => {
            (valid_group(first) || (first.is_empty() && *second == "64bit")) && valid_group(second)
        }
        [first, second, third] => valid_group(first) && second.is_empty() && *third == "64bit",
        _ => false,
    }
}

/// Parentheses in a capability name balance and never
/// close before they open.
pub(crate) fn balanced_parens(name: &str) -> bool {
    let mut depth = 0i32;
    for c in name.chars() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// An EVR the judge can order: exactly the shared EVR
/// grammar (`geectl::version::Evr::parse`) the dependency
/// comparison parses, so capability validation and
/// comparison can never disagree — `1.0-1-2` and `.1` are
/// malformed evidence here exactly as they are unparsable
/// there, and read Unknown, never a guessed ordering.
pub(crate) fn valid_evr(evr: &str) -> bool {
    geectl::version::Evr::parse(evr).is_some()
}

/// One file a binary package owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFile {
    /// Absolute path, as recorded.
    pub path: String,
    /// A directory entry: shared directories are not a
    /// conflict.
    pub is_dir: bool,
    /// A `%ghost` entry: the path is owned even though the
    /// payload may not ship it. Ghost ownership still
    /// clashes.
    pub ghost: bool,
    /// Content digest when the metadata carries one. Two
    /// files are provably identical only on equal digests
    /// or equal symlink targets.
    pub digest: Option<String>,
    /// Symlink target when the file is a symlink.
    pub link_target: Option<String>,
    /// File mode as recorded, when carried. Same digest
    /// with a different mode or owner is an RPM file
    /// conflict, not an identical file.
    pub mode: Option<String>,
    /// Owning user:group as recorded, when carried.
    pub owner: Option<String>,
}

/// The source package one binary was built from, as the
/// snapshot metadata reports it: a target row's
/// `rpm:sourcerpm`, a candidate header's `SOURCERPM` tag.
/// Version and release are the source package's own,
/// which a subpackage `%version` override can make
/// differ from the binary's; a dump carrying only the
/// source name leaves them `None`, and name-only
/// identity never proves a dropped output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceIdentity {
    pub name: String,
    pub version: Option<String>,
    pub release: Option<String>,
}

/// Whether a recorded source name is usable material:
/// empty or whitespace/control-bearing material binds
/// no source, however it is spelled.
pub(crate) fn source_name_usable(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
}

impl SourceIdentity {
    /// Whether this identity carries a usable source
    /// name, whatever its version and release carry.
    pub(crate) fn name_usable(&self) -> bool {
        source_name_usable(&self.name)
    }

    /// Whether this identity is well-formed whole: a
    /// usable name and no malformed version or release
    /// part.
    pub(crate) fn well_formed(&self) -> bool {
        self.name_usable()
            && [&self.version, &self.release].iter().all(|part| {
                part.as_deref().is_none_or(|part| {
                    !part.is_empty()
                        && part.trim() == part
                        && !part.chars().any(|c| c.is_whitespace() || c.is_control())
                })
            })
    }

    /// Whether this identity names one exact source
    /// build: name, version and release all carried.
    pub(crate) fn exact_build(&self) -> bool {
        self.well_formed() && self.version.is_some() && self.release.is_some()
    }
}

/// One binary package in a repository snapshot, with the
/// metadata the judge reads. Capability lists are the
/// recorded strings; the judge parses them and reads
/// Unknown on anything it cannot parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryPackage {
    pub name: String,
    pub arch: String,
    pub evr: String,
    /// The source package the binary was built from,
    /// when the metadata reports one. `None` is unknown,
    /// never a name guessed from the binary name.
    pub source: Option<SourceIdentity>,
    pub provides: Vec<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub obsoletes: Vec<String>,
    pub files: Vec<PackageFile>,
}

/// One repodata metadata checksum as `repomd.xml` states
/// it: the digest algorithm and the hex value a snapshot
/// read verified the metadata against.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotChecksum {
    pub algorithm: String,
    pub value: String,
}

impl SnapshotChecksum {
    /// Whether this is checksum material a snapshot read
    /// could have verified against: a known digest
    /// algorithm and a hex value of that digest's length.
    /// Whitespace, garbage or truncated material binds no
    /// snapshot, however it is spelled.
    pub(crate) fn well_formed(&self) -> bool {
        let hex_len = [
            ("md5", 32),
            ("sha1", 40),
            ("sha224", 56),
            ("sha256", 64),
            ("sha384", 96),
            ("sha512", 128),
        ]
        .iter()
        .find(|(algorithm, _)| self.algorithm.eq_ignore_ascii_case(algorithm))
        .map(|(_, len)| *len);
        hex_len == Some(self.value.len()) && self.value.chars().all(|c| c.is_ascii_hexdigit())
    }
}

/// One rpmmd source of a repository snapshot, as identity
/// material: where it is read from, the architecture and
/// archfilter deciding which of its rows the snapshot
/// carries, and its repomd revision and primary/filelists
/// checksums.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotSource {
    pub url: String,
    pub arch: Option<String>,
    pub archfilter: Option<String>,
    pub repomd_revision: Option<String>,
    pub primary_checksum: SnapshotChecksum,
    pub filelists_checksum: SnapshotChecksum,
}

/// The identity of one published repository snapshot: the
/// project, repository and architecture it was read for,
/// and every rpmmd source serving it. Two snapshots with
/// the same identity carry the same binaries, so the
/// target index is cached under this identity and a
/// changed identity is a changed snapshot, never a stale
/// index judged as current.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SnapshotIdentity {
    pub project: String,
    pub repository: String,
    pub arch: String,
    pub sources: Vec<SnapshotSource>,
}

impl SnapshotIdentity {
    /// Whether this identity names `cell`'s target snapshot
    /// and carries checksum material for every source. An
    /// identity for another cell, or with no source or an
    /// empty checksum, binds nothing: the snapshot it names
    /// was not read whole.
    pub(crate) fn binds(&self, cell: &RepoCell) -> bool {
        self.project == cell.project
            && self.repository == cell.target_repository
            && self.arch == cell.arch
            && !self.sources.is_empty()
            && self.sources.iter().all(|source| {
                !source.url.is_empty()
                    && source.url.trim() == source.url
                    && !source
                        .url
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control())
                    && source.primary_checksum.well_formed()
                    && source.filelists_checksum.well_formed()
            })
    }
}

/// One candidate build cell mapped to the target
/// repository it lands in: the candidate repository and
/// arch the submission built in, and the target project
/// and repository whose published binaries it is judged
/// among. Candidate and target repository names differ
/// in the branch shape (`openSUSE_Tumbleweed` x86_64
/// lands in `openSUSE:Factory`/`standard`,
/// `openSUSE_Factory_ARM` aarch64 in
/// `openSUSE:Factory:ARM`/`standard`), so the mapping is
/// stated per cell, never derived from a shared name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoCellMapping {
    pub candidate_repository: String,
    pub arch: String,
    pub target_project: String,
    pub target_repository: String,
}

/// One judged cell's merged-repo snapshot: the candidate
/// binaries the submission builds and the target
/// repository binaries they land among, for one
/// project/repository/arch cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCell {
    /// The target project whose repository the candidate
    /// lands in; judged scope keys on it.
    pub project: String,
    /// The source package the candidate binaries were built
    /// from: the snapshot's source identity, bound
    /// independently of binary names — a dotted maintenance
    /// source, or a source producing only differently named
    /// subpackages, need not emit a binary of its own name.
    pub source_package: String,
    /// The candidate repository the cell was built in
    /// (the branch repository name, e.g.
    /// `openSUSE_Tumbleweed`).
    pub repository: String,
    /// The target repository in `project` the candidate
    /// lands in (e.g. `standard`); the target snapshot
    /// identity binds this name, not the candidate one.
    pub target_repository: String,
    pub arch: String,
    /// The snapshot is the whole repository for the cell,
    /// read completely. Anything less is Unknown: a
    /// partial listing cannot prove a requirement
    /// unresolved or a file unclashed.
    pub complete: bool,
    /// This cell is a judged cell: in the gate scope, or
    /// the specified repository of a maintenance filing
    /// (judged 1:1 there even outside the devel scope).
    /// Unjudged cells are not judged at all.
    pub judged: bool,
    /// The identity of the target snapshot, when the read
    /// carried one. The target index is cached under it;
    /// `None` judges the supplied target uncached.
    pub target_identity: Option<SnapshotIdentity>,
    pub candidate: Vec<BinaryPackage>,
    pub target: Vec<BinaryPackage>,
}

/// The `installcheck` outcome over every judged cell in
/// the snapshot. No snapshot at all (`None`, no candidate
/// project named one) reads Unknown, exactly like an
/// empty or unparsable solver result: never Pass.
pub fn installcheck_outcome(cells: Option<&[RepoCell]>) -> CheckOutcome {
    installcheck_outcome_with_cache(cells, SnapshotCache::global())
}

/// The `installcheck` outcome judging target snapshots
/// through `cache`: a cell whose identity the cache holds
/// judges against the cached index, a cell naming a new
/// identity builds and caches its index from the supplied
/// target, and a cell naming an identity with neither a
/// cached index nor a supplied target reads Unknown.
pub fn installcheck_outcome_with_cache(
    cells: Option<&[RepoCell]>,
    cache: &SnapshotCache,
) -> CheckOutcome {
    let Some(cells) = cells else {
        return CheckOutcome::Unknown {
            reason: "merged-repo metadata was not read, so the installcheck did not run"
                .to_string(),
        };
    };
    let judged: Vec<&RepoCell> = cells.iter().filter(|cell| cell.judged).collect();
    if judged.is_empty() {
        return CheckOutcome::Unknown {
            reason:
                "no judged cell in the merged-repo snapshot, so the installcheck judged nothing"
                    .to_string(),
        };
    }
    // The caller omits judged cells the candidate does
    // not build; a judged cell supplied with an empty
    // candidate set is the empty-result Unknown in
    // judge_cell, never silently skipped - an omitted
    // arch and a failed arch read must not look alike.
    aggregate_cell_verdicts(
        judged
            .iter()
            .map(|cell| (*cell, judge_cell(cell, cache)))
            .collect(),
    )
}

/// The `installcheck` outcome for candidate-only cells
/// whose target snapshots the cache already holds: `Some`
/// when every judged cell names a binding identity with a
/// resident (or in-flight) index, judged against that
/// pinned index with no target supplied; `None` on any
/// cache miss, unbound identity, or no judged cell, so the
/// caller reads the target whole through the merged leaf
/// instead. The indexes are pinned before judging, so an
/// eviction between the cache check and the judge cannot
/// turn a hit into an unread-target Unknown.
pub fn installcheck_outcome_if_cached(cells: &[RepoCell]) -> Option<CheckOutcome> {
    installcheck_outcome_if_cached_with_cache(cells, SnapshotCache::global())
}

pub(crate) fn installcheck_outcome_if_cached_with_cache(
    cells: &[RepoCell],
    cache: &SnapshotCache,
) -> Option<CheckOutcome> {
    let judged: Vec<&RepoCell> = cells.iter().filter(|cell| cell.judged).collect();
    if judged.is_empty() {
        return None;
    }
    let mut pinned = Vec::with_capacity(judged.len());
    for cell in &judged {
        let identity = cell.target_identity.as_ref()?;
        if !identity.binds(cell) {
            return None;
        }
        pinned.push(cache.pinned(identity)?);
    }
    Some(aggregate_cell_verdicts(
        judged
            .iter()
            .zip(pinned)
            .map(|(cell, index)| (*cell, judge_cell_pinned(cell, index)))
            .collect(),
    ))
}

pub(crate) fn aggregate_cell_verdicts(verdicts: Vec<(&RepoCell, CellVerdict)>) -> CheckOutcome {
    let mut failures: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    for (cell, verdict) in verdicts {
        match verdict {
            CellVerdict::Pass => {}
            CellVerdict::Fail(problems) => failures.extend(
                problems
                    .into_iter()
                    .map(|p| format!("{}/{}: {p}", cell.repository, cell.arch)),
            ),
            CellVerdict::Unknown(reason) => {
                unknowns.push(format!("{}/{}: {reason}", cell.repository, cell.arch))
            }
        }
    }
    if !failures.is_empty() {
        failures.sort();
        failures.dedup();
        return CheckOutcome::Fail {
            reason: format!("installcheck: {}", failures.join("; ")),
        };
    }
    if !unknowns.is_empty() {
        unknowns.sort();
        unknowns.dedup();
        return CheckOutcome::Unknown {
            reason: format!("installcheck unproven: {}", unknowns.join("; ")),
        };
    }
    CheckOutcome::Pass
}

/// Whether a merged-repo snapshot is bound to the
/// submission it judges: every cell matches one of the
/// requested mappings per cell — candidate repository,
/// arch, target project and target repository — and
/// names the queried source package, and every mapping
/// returns a judged cell carrying candidate binaries. A cell
/// landing in a target project/repository no mapping
/// named, or built in a candidate repository/arch no
/// mapping named, binds nothing: the snapshot judged a
/// repository the caller did not ask for. Every mapping
/// must return a judged cell carrying candidate
/// binaries: callers derive mappings only from succeeded
/// cells, so a mapping with no returned cell is a cell
/// that went unjudged (status moved, binaries
/// unpublished), and a subset Pass would file it
/// unproven. Source identity is the cell's
/// `source_package`, never a binary name: a dotted
/// maintenance source or a source producing only
/// differently named subpackages binds exactly as a
/// source emitting its own name does.
pub fn snapshot_bound(
    cells: &[RepoCell],
    mappings: &[RepoCellMapping],
    source_package: &str,
) -> bool {
    !mappings.is_empty()
        && cells.iter().all(|cell| {
            cell.source_package == source_package
                && mappings.iter().any(|mapping| {
                    mapping.candidate_repository == cell.repository
                        && mapping.arch == cell.arch
                        && mapping.target_project == cell.project
                        && mapping.target_repository == cell.target_repository
                })
        })
        && mappings.iter().all(|mapping| {
            cells.iter().any(|cell| {
                cell.judged
                    && !cell.candidate.is_empty()
                    && mapping.candidate_repository == cell.repository
                    && mapping.arch == cell.arch
                    && mapping.target_project == cell.project
                    && mapping.target_repository == cell.target_repository
            })
        })
}

/// What a replay case is expected to judge, from evidence
/// outside the judge: a candidate set taken from the
/// published snapshot itself is expected to Pass (the
/// repository it came from passed staging), a planted
/// clash or dropped capability judges Fail, and a
/// shape the snapshot evidence cannot decide judges
/// Unknown. An expected-Pass case the judge Fails on
/// breakage the snapshot already carries is
/// snapshot-broken, counted apart from false positives:
/// the published repository, not the judge, is wrong
/// there.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayExpectation {
    Pass,
    Fail,
    Unknown,
}

/// One candidate set replayed against a pinned snapshot.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct ReplayCase {
    pub name: String,
    pub source_package: String,
    pub candidate: Vec<BinaryPackage>,
    pub expected: ReplayExpectation,
}

/// One replayed case's verdict.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct ReplayCaseResult {
    pub name: String,
    pub outcome: CheckOutcome,
    /// The snapshot breakage an expected-Pass Fail rests
    /// on, naming the broken requirement or the verbatim
    /// candidate set: `Some` only for a snapshot-broken
    /// case, never a false positive.
    pub snapshot_broken: Option<String>,
}

/// The candidate-replay report over one pinned snapshot:
/// false positives are expected-Pass cases the judge
/// Fails on breakage the snapshot does not already carry
/// (and expected-Unknown cases it Fails), false
/// negatives are expected-Fail (or expected-Unknown)
/// cases it Passes, snapshot-broken cases are
/// expected-Pass cases it Fails on breakage already in
/// the snapshot, and unproven cases are
/// expected-Pass/Fail cases it cannot decide from the
/// snapshot evidence. Unknown and snapshot-broken are
/// counted apart from both error rates: neither is a
/// false claim by the judge.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub struct ReplayReport {
    pub cases: Vec<ReplayCaseResult>,
    pub correct: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub snapshot_broken: usize,
    pub unproven: usize,
    /// Unproven cases by the evidence gap that left them
    /// undecided, so a replay names which exemption
    /// shape to pin next instead of one opaque rate.
    pub unproven_by_reason: BTreeMap<&'static str, usize>,
}

/// The co-owned file identity gap, spelled once: the
/// judge's Unknown reason carries it, and
/// `unknown_only_co_owned_identity` reads it back.
pub(crate) const CO_OWNED_IDENTITY_UNKNOWN: &str = "the snapshot carries no per-file identity \
proving the co-owned files identical or different";

/// Whether an Unknown verdict is unproven only on
/// co-owned file identity: every reason part the
/// aggregate joined carries that one gap. A mixed
/// Unknown, or a reason spelling the separator inside a
/// name or path, reads false, so a caller falling
/// through to a merged identity read on this predicate
/// never re-reads for a verdict that read cannot settle.
pub fn unknown_only_co_owned_identity(outcome: &CheckOutcome) -> bool {
    let CheckOutcome::Unknown { reason } = outcome else {
        return false;
    };
    let Some(rest) = reason.strip_prefix("installcheck unproven: ") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split("; ")
            .all(|part| part.contains(CO_OWNED_IDENTITY_UNKNOWN))
}

/// The evidence gap an unproven replay verdict rests on,
/// read off the judge's reason: co-owned file identity
/// the snapshot does not carry, plausible dropped-output
/// ownership, unparsable capability text or comparison,
/// malformed identity, or anything else.
#[cfg(test)]
pub(crate) fn unproven_reason(outcome: &CheckOutcome) -> &'static str {
    let CheckOutcome::Unknown { reason } = outcome else {
        return "other-unknown";
    };
    if reason.contains(CO_OWNED_IDENTITY_UNKNOWN) {
        "co-owned-file-identity"
    } else if reason.contains("plausible dropped output") {
        "dropped-output-ownership"
    } else if reason.contains("comparison is unparsable")
        || reason.contains("co-installability comparison")
    {
        "unparsable-comparison"
    } else if reason.contains("unparsable") {
        "unparsable-capability-text"
    } else if reason.contains("malformed") {
        "malformed-identity"
    } else {
        "other-unknown"
    }
}

#[cfg(test)]
impl ReplayReport {
    /// False positives over every replayed case.
    pub fn false_positive_rate(&self) -> f64 {
        rate(self.false_positives, self.cases.len())
    }

    /// False negatives over every replayed case.
    pub fn false_negative_rate(&self) -> f64 {
        rate(self.false_negatives, self.cases.len())
    }

    /// Snapshot-broken cases over every replayed case.
    pub fn snapshot_broken_rate(&self) -> f64 {
        rate(self.snapshot_broken, self.cases.len())
    }
}

#[cfg(test)]
pub(crate) fn rate(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

/// The snapshot breakage an expected-Pass Fail rests on,
/// when the breakage pre-exists in the unmodified
/// snapshot: a requirement recorded on a snapshot row
/// and named as a whole unresolved-requirement segment
/// in the Fail reason that nothing in the
/// unmodified snapshot satisfies (judged through the
/// judge's own provider lookup and satisfaction test,
/// co-installability included), or a candidate set
/// that is a verbatim subset of the snapshot rows, so
/// the repository as published already contains the
/// breakage the Fail names - a survivor requirement
/// only a replaced duplicate version satisfied, a
/// co-owned file clash between published rows. A
/// candidate the snapshot does not carry with a missing
/// requirement, or a planted clash, meets neither and
/// stays a false positive. Classification only: the
/// judge outcome is unchanged.
#[cfg(test)]
pub(crate) fn snapshot_broken_reason(
    arch: &str,
    target: &[BinaryPackage],
    index: &TargetIndex,
    case: &ReplayCase,
    outcome: &CheckOutcome,
) -> Option<String> {
    let CheckOutcome::Fail { reason } = outcome else {
        return None;
    };
    let views = index.parsed_views();
    let survivor = vec![true; views.len()];
    let candidate: &[Parsed<'_>] = &[];
    let lookup = ProviderLookup::new(index, candidate, &views, &survivor);
    for view in &views {
        if !arch_in_cell(arch, &view.pkg.arch) || malformed_identity(view.pkg) {
            continue;
        }
        for req in view.requires {
            // Anchor to the judge's unresolved-requirement
            // segment whole: the aggregated reason
            // prefixes each problem with
            // "{repository}/{arch}: " and joins problems
            // with "; ", so the segment is ": {name}
            // requires {cap}, which nothing co-installable
            // in the merged repo provides", ending the
            // reason or before "; ". An unanchored
            // substring masks a candidate Fail whose name,
            // capability or version merely extends the
            // snapshot row's, and the dropped-replacement
            // segment ("..., which the candidate
            // replacement drops ...") never matches: that
            // breakage is the candidate's, not the
            // snapshot's.
            let segment = format!(
                ": {} requires {}, which nothing co-installable in the merged repo provides",
                view.pkg.name,
                req.text()
            );
            let named = reason.match_indices(&segment).any(|(at, _)| {
                let rest = &reason[at + segment.len()..];
                rest.is_empty() || rest.starts_with("; ")
            });
            if !named {
                continue;
            }
            if requirement_satisfied(arch, view, req, &lookup.providers_for(req, false), index)
                == Some(false)
            {
                return Some(format!(
                    "{} requires {}, unsatisfied in the unmodified snapshot",
                    view.pkg.name,
                    req.text()
                ));
            }
        }
    }
    if !case.candidate.is_empty() {
        let mut used = vec![false; target.len()];
        let verbatim = case.candidate.iter().all(|cand| {
            match target
                .iter()
                .enumerate()
                .find(|(at, row)| !used[*at] && *row == cand)
            {
                Some((at, _)) => {
                    used[at] = true;
                    true
                }
                None => false,
            }
        });
        if verbatim {
            return Some(format!(
                "candidate set is verbatim in the snapshot: {reason}"
            ));
        }
    }
    None
}

/// Replay a candidate set against one pinned target
/// snapshot, judging every case through the same cached
/// snapshot index the daemon judges submissions against
/// (built once from `target`, keyed by `identity` when
/// the snapshot read carried one; without an identity
/// each case judges the supplied target uncached). This
/// Test-only candidate replay: judge cases (expected
/// Pass beside planted clashes expected Fail) through
/// the production judge and classify each outcome on
/// the report. An expected-Pass Fail on
/// breakage the snapshot already carries counts
/// snapshot-broken, apart from false positives, so the
/// false-positive rate gates judge regressions only.
#[cfg(test)]
pub fn replay_candidate_set(
    project: &str,
    repository: &str,
    arch: &str,
    identity: Option<SnapshotIdentity>,
    target: Vec<BinaryPackage>,
    cases: &[ReplayCase],
) -> ReplayReport {
    let cache = SnapshotCache::new();
    // Cases judge in parallel over the one cached index:
    // a whole-distro judge pass is seconds of CPU per
    // case, so a sequential replay is not usable.
    // Four workers bound the judge working set. The
    // first case judges alone first: it supplies the
    // snapshot the index is built from, and a case with
    // no target of its own reads Unknown until that
    // index is resident.
    let judge = |at: usize, case: &ReplayCase| {
        let cell = RepoCell {
            project: project.to_string(),
            source_package: case.source_package.clone(),
            repository: repository.to_string(),
            target_repository: repository.to_string(),
            arch: arch.to_string(),
            complete: true,
            judged: true,
            target_identity: identity.clone(),
            candidate: case.candidate.clone(),
            target: if identity.is_none() || at == 0 {
                target.clone()
            } else {
                Vec::new()
            },
        };
        installcheck_outcome_with_cache(Some(&[cell]), &cache)
    };
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(4)
        .min(cases.len().max(1));
    let first = cases.first().map(|case| judge(0, case));
    let outcomes: Vec<CheckOutcome> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for worker in 0..workers {
            let judge = &judge;
            handles.push(scope.spawn(move || {
                cases
                    .iter()
                    .enumerate()
                    .skip(worker + 1)
                    .step_by(workers)
                    .map(|(at, case)| (at, judge(at, case)))
                    .collect::<Vec<_>>()
            }));
        }
        let mut outcomes: Vec<Option<CheckOutcome>> = (0..cases.len()).map(|_| None).collect();
        if let Some(first) = first {
            outcomes[0] = Some(first);
        }
        for handle in handles {
            for (at, outcome) in handle.join().expect("replay worker panicked") {
                outcomes[at] = Some(outcome);
            }
        }
        outcomes
            .into_iter()
            .map(|outcome| outcome.expect("every case judged"))
            .collect()
    });
    let mut report = ReplayReport::default();
    // The unmodified-snapshot index the snapshot-broken
    // classification judges against, built only when an
    // expected-Pass case Fails.
    let mut snapshot_index: Option<TargetIndex> = None;
    for (case, outcome) in cases.iter().zip(outcomes) {
        let snapshot_broken = if matches!(
            (case.expected, &outcome),
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. })
        ) {
            let index =
                snapshot_index.get_or_insert_with(|| TargetIndex::build(None, target.clone()));
            snapshot_broken_reason(arch, &target, index, case, &outcome)
        } else {
            None
        };
        match (case.expected, &outcome) {
            (ReplayExpectation::Pass, CheckOutcome::Pass)
            | (ReplayExpectation::Fail, CheckOutcome::Fail { .. })
            | (ReplayExpectation::Unknown, CheckOutcome::Unknown { .. }) => {
                report.correct += 1;
            }
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. }) if snapshot_broken.is_some() => {
                report.snapshot_broken += 1;
            }
            (ReplayExpectation::Pass, CheckOutcome::Fail { .. })
            | (ReplayExpectation::Unknown, CheckOutcome::Fail { .. }) => {
                report.false_positives += 1;
            }
            (ReplayExpectation::Fail, CheckOutcome::Pass)
            | (ReplayExpectation::Unknown, CheckOutcome::Pass) => {
                report.false_negatives += 1;
            }
            _ => {
                report.unproven += 1;
                *report
                    .unproven_by_reason
                    .entry(unproven_reason(&outcome))
                    .or_default() += 1;
            }
        }
        report.cases.push(ReplayCaseResult {
            name: case.name.clone(),
            outcome,
            snapshot_broken,
        });
    }
    report
}

pub(crate) enum CellVerdict {
    Pass,
    Fail(Vec<String>),
    Unknown(String),
}

/// One raw capability text with the list it was recorded
/// in. The kind decides which touch set judges it: a
/// provide can hide a replacement or a satisfaction, a
/// conflict or obsolete can hide co-installability, a
/// requirement can hide a broken dependent.
pub(crate) struct RawCap {
    pub(crate) kind: &'static str,
    pub(crate) text: String,
}

/// A binary's capabilities, parsed once. Target caps live
/// in the snapshot index and are reused by every
/// submission judged against that snapshot; candidate
/// caps are parsed per submission.
pub(crate) struct ParsedCaps {
    pub(crate) provides: Vec<Capability>,
    pub(crate) requires: Vec<Requirement>,
    pub(crate) conflicts: Vec<Capability>,
    pub(crate) obsoletes: Vec<Capability>,
    /// Capability strings that did not parse. Empty for
    /// candidate binaries (strict); a target binary may
    /// carry rich dependencies the judge does not solve,
    /// and they only poison the cell when they touch a
    /// capability the candidate replaces, requires or
    /// obsoletes, or hide co-installability.
    pub(crate) unparsable: Vec<RawCap>,
    /// Every raw capability text of a malformed-identity
    /// target binary, plus its name. Its parsed caps are
    /// dropped - malformed evidence satisfies and replaces
    /// nothing - but the raw texts are retained whole so a
    /// requirement on a replaced capability or a provide
    /// of an obsoleted capability named anywhere in the
    /// text still touches the replacement. Empty for a
    /// well-formed identity.
    pub(crate) malformed_caps: Vec<RawCap>,
}

/// A binary with its parsed capabilities, borrowed: the
/// candidate side from the submission, the target side
/// from the snapshot index (`target_idx` names its index
/// row, whose owned files live in the index, not in
/// `pkg.files`).
pub(crate) struct Parsed<'a> {
    pub(crate) pkg: &'a BinaryPackage,
    pub(crate) provides: &'a [Capability],
    pub(crate) requires: &'a [Requirement],
    pub(crate) conflicts: &'a [Capability],
    pub(crate) obsoletes: &'a [Capability],
    pub(crate) unparsable: &'a [RawCap],
    pub(crate) malformed_caps: &'a [RawCap],
    pub(crate) target_idx: Option<usize>,
}

pub(crate) fn parsed_view<'a>(
    pkg: &'a BinaryPackage,
    caps: &'a ParsedCaps,
    target_idx: Option<usize>,
) -> Parsed<'a> {
    Parsed {
        pkg,
        provides: &caps.provides,
        requires: &caps.requires,
        conflicts: &caps.conflicts,
        obsoletes: &caps.obsoletes,
        unparsable: &caps.unparsable,
        malformed_caps: &caps.malformed_caps,
        target_idx,
    }
}

pub(crate) fn parse_one_cap(text: &str, kind: &str) -> Option<Capability> {
    // The recorded otherproviders(/path) form carries a
    // file path inside the group, outside the capability
    // charset; parse that one shape directly so the
    // Conflicts bound below judges it instead of the
    // charset refusing it whole.
    let cap = match Capability::parse(text) {
        Some(cap) => cap,
        None => {
            let mut parts = text.split_whitespace();
            let name = parts.next()?;
            if !name.starts_with("otherproviders(") || !balanced_parens(name) {
                return None;
            }
            let (op, evr) = match (parts.next(), parts.next(), parts.next()) {
                (None, None, None) => (None, None),
                (Some(op), Some(evr), None) => {
                    let op = match op {
                        "<" => CapOp::Less,
                        "<=" => CapOp::LessEq,
                        "=" => CapOp::Equal,
                        ">=" => CapOp::GreaterEq,
                        ">" => CapOp::Greater,
                        _ => return None,
                    };
                    if !valid_evr(evr) {
                        return None;
                    }
                    (Some(op), Some(evr.to_string()))
                }
                _ => return None,
            };
            Capability {
                name: name.to_string(),
                op,
                evr,
            }
        }
    };
    // A provide is unversioned or an equality; any other
    // operator on a provide is malformed, never a
    // guessed satisfaction.
    if kind == "provides" && !matches!(cap.op, None | Some(CapOp::Equal)) {
        return None;
    }
    // otherproviders(<capability>) is judged only as
    // the recorded unversioned Conflicts form; the same
    // text versioned, malformed, or in any other list
    // is unparsable and fails closed.
    if cap.name.starts_with("otherproviders(")
        && !(kind == "conflicts" && matches!(otherproviders_inner(&cap), Some(Some(_))))
    {
        return None;
    }
    Some(cap)
}

pub(crate) fn parse_caps(
    pkg: &BinaryPackage,
    list: &[String],
    kind: &str,
) -> Result<Vec<Capability>, String> {
    list.iter()
        .map(|text| {
            parse_one_cap(text, kind)
                .ok_or_else(|| format!("{}: unparsable {kind} capability {text:?}", pkg.name))
        })
        .collect()
}

pub(crate) fn parse_requirements(pkg: &BinaryPackage) -> Result<Vec<Requirement>, String> {
    let mut reqs = Vec::new();
    for text in &pkg.requires {
        // A rich `and` expands to one plain requirement
        // per side; the recorded text is one entry.
        let parsed = Requirement::parse(text)
            .ok_or_else(|| format!("{}: unparsable requires capability {text:?}", pkg.name))?;
        reqs.extend(parsed);
    }
    Ok(reqs)
}

pub(crate) fn parse_requirements_lenient(
    list: &[String],
    unparsable: &mut Vec<RawCap>,
) -> Vec<Requirement> {
    let mut reqs = Vec::new();
    for text in list {
        match Requirement::parse(text) {
            Some(parsed) => reqs.extend(parsed),
            None => unparsable.push(RawCap {
                kind: "requires",
                text: text.clone(),
            }),
        }
    }
    reqs
}

pub(crate) fn parse_caps_lenient(
    list: &[String],
    kind: &'static str,
    unparsable: &mut Vec<RawCap>,
) -> Vec<Capability> {
    let mut caps = Vec::new();
    for text in list {
        match parse_one_cap(text, kind) {
            Some(cap) => caps.push(cap),
            None => unparsable.push(RawCap {
                kind,
                text: text.clone(),
            }),
        }
    }
    caps
}

/// The whole capability atoms a raw text carries, with
/// their normalized spellings: each whitespace-separated
/// token trimmed of rich-dependency parentheses, boolean
/// keywords and version bounds dropped as separators, and
/// consecutive atoms also joined, so a split spelling
/// (`libfoo.so.1 ()(64bit)`) forms the atom it lexically
/// carries. Matching is whole-atom, never substring: a
/// rich alternative naming `foobar` does not touch a
/// replacement named `foo`, while a control-bearing or
/// charset spelling of the whole atom (`lib/foo.so.1`,
/// `oth/er`) touches through its normalized form, which
/// collapses to the name it lexically carries.
pub(crate) fn cap_text_forms(text: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut atoms: Vec<Option<String>> = Vec::new();
    let mut skip_bound = false;
    for token in text.split_whitespace() {
        let mut token = token;
        while token.len() > 1 && token.starts_with('(') && !token[1..].starts_with(')') {
            token = &token[1..];
        }
        while token.ends_with(')') && token.matches(')').count() > token.matches('(').count() {
            token = &token[..token.len() - 1];
        }
        if token.is_empty() || skip_bound {
            skip_bound = false;
            atoms.push(None);
            continue;
        }
        if matches!(
            token,
            "and" | "or" | "with" | "without" | "if" | "else" | "unless" | "not"
        ) {
            atoms.push(None);
            continue;
        }
        if matches!(token, "<" | "<=" | "=" | ">=" | ">") {
            skip_bound = true;
            atoms.push(None);
            continue;
        }
        // A bound glued to its atom (`foo>=1.0`) still
        // names the atom before the operator.
        let atom = match token.find(['<', '=', '>']) {
            Some(at) if at > 0 => &token[..at],
            Some(_) => {
                atoms.push(None);
                continue;
            }
            None => token,
        };
        if normalized_name(atom).is_empty() {
            // An empty fragment (`()`, `/`) names nothing;
            // dropping it keeps a split spelling's halves
            // adjacent for the join below.
            continue;
        }
        atoms.push(Some(atom.to_string()));
    }
    let mut forms: BTreeSet<String> = BTreeSet::new();
    for (at, atom) in atoms.iter().enumerate() {
        let Some(atom) = atom else { continue };
        forms.insert(atom.clone());
        // Joins of consecutive atoms, bounded: a split
        // spelling is a few fragments, never a whole text.
        let mut joined = atom.clone();
        for next in atoms[at + 1..].iter().take(3) {
            let Some(next) = next else { break };
            joined.push_str(next);
            if joined.len() > 256 {
                break;
            }
            forms.insert(joined.clone());
        }
    }
    // An otherproviders(<capability>) atom names the
    // capability it wraps, so unjudged spellings of it
    // (versioned, or outside Conflicts) still touch
    // the identity they hide co-installability with.
    let inners: Vec<String> = forms
        .iter()
        .filter_map(|form| {
            form.strip_prefix("otherproviders(")
                .and_then(|rest| rest.strip_suffix(')'))
                .filter(|inner| !inner.is_empty() && balanced_parens(inner))
                .map(str::to_string)
        })
        .collect();
    forms.extend(inners);
    let normalized = forms
        .iter()
        .map(|form| normalized_name(form))
        .filter(|form| !form.is_empty())
        .collect();
    (forms, normalized)
}

/// A name set indexed for capability-text touch checks:
/// the exact spellings and their normalized forms, built
/// once per judged cell. Whether raw capability text
/// names any of the set as a whole atom, in exact or
/// normalized spelling, is then a lookup per atom form,
/// never a scan of the set: the replaced-name set carries
/// every file path a replaced binary owns, and rich
/// (unparsable) dependencies are common across a whole
/// repository, so scanning it per survivor capability is
/// quadratic in the repository size.
pub(crate) struct TouchNames {
    pub(crate) exact: HashSet<String>,
    pub(crate) normalized: HashSet<String>,
}

impl TouchNames {
    pub(crate) fn new<'a>(names: impl Iterator<Item = &'a str>) -> Self {
        let mut exact = HashSet::new();
        let mut normalized = HashSet::new();
        for name in names {
            if name.is_empty() {
                continue;
            }
            exact.insert(name.to_string());
            let normalized_name = normalized_name(name);
            if !normalized_name.is_empty() {
                normalized.insert(normalized_name);
            }
        }
        Self { exact, normalized }
    }

    pub(crate) fn touches(&self, text: &str) -> bool {
        let (forms, normalized_forms) = cap_text_forms(text);
        forms.iter().any(|form| self.exact.contains(form))
            || normalized_forms
                .iter()
                .any(|form| self.normalized.contains(form))
    }
}

/// The atom forms of many raw capability texts, unioned
/// once: whether one more text touches any of them, or
/// any of them names one given name, is a lookup instead
/// of a scan of every survivor's raw text per replaced
/// capability or path.
#[derive(Default)]
pub(crate) struct TextForms {
    pub(crate) exact: HashSet<String>,
    pub(crate) normalized: HashSet<String>,
}

impl TextForms {
    pub(crate) fn add_text(&mut self, text: &str) {
        let (forms, normalized_forms) = cap_text_forms(text);
        self.exact.extend(forms);
        self.normalized.extend(normalized_forms);
    }

    /// Whether `text` shares a whole atom with any added
    /// text, exact or normalized: `cap_texts_touch`
    /// against the union.
    pub(crate) fn touches_text(&self, text: &str) -> bool {
        let (forms, normalized_forms) = cap_text_forms(text);
        forms.iter().any(|form| self.exact.contains(form))
            || normalized_forms
                .iter()
                .any(|form| self.normalized.contains(form))
    }

    /// Whether any added text names `name` as a whole
    /// atom, exact or normalized.
    pub(crate) fn touches_name(&self, name: &str) -> bool {
        if name.is_empty() {
            return false;
        }
        if self.exact.contains(name) {
            return true;
        }
        let normalized = normalized_name(name);
        !normalized.is_empty() && self.normalized.contains(&normalized)
    }
}

/// Whether two raw capability texts name a common whole
/// atom, in exact or normalized spelling: a split
/// provide and a rich requirement naming the same
/// capability in any position touch each other, and a
/// longer capability naming a shorter one as a prefix
/// does not.
pub(crate) fn cap_texts_touch(a: &str, b: &str) -> bool {
    let (a_forms, a_normalized) = cap_text_forms(a);
    let (b_forms, b_normalized) = cap_text_forms(b);
    a_forms.iter().any(|form| b_forms.contains(form))
        || a_normalized.iter().any(|form| b_normalized.contains(form))
}

/// The identity names a parsed binary answers to: its
/// name, its parsed provides and its owned file paths -
/// the same three the provide index records, so a
/// conflicts or obsoletes entry naming any of them names
/// the binary. A target binary's paths are reconstructed
/// from the snapshot index, one package at a time.
pub(crate) fn identity_names(parsed: &Parsed<'_>, index: &TargetIndex) -> Vec<String> {
    let mut names = vec![parsed.pkg.name.clone()];
    names.extend(parsed.provides.iter().map(|cap| cap.name.clone()));
    match parsed.target_idx {
        Some(idx) => names.extend(index.pkg_file_paths(idx)),
        None => names.extend(parsed.pkg.files.iter().map(|file| file.path.clone())),
    }
    names
}

/// The parsed conflicts and obsoletes names a binary
/// carries: a provide naming any of them hides whether
/// the two binaries can co-install.
pub(crate) fn conflict_names<'a>(parsed: &'a Parsed<'a>) -> impl Iterator<Item = &'a str> {
    parsed
        .conflicts
        .iter()
        .chain(parsed.obsoletes.iter())
        .flat_map(|cap| {
            // An otherproviders(<capability>) conflict
            // names the capability it wraps as well as
            // its whole spelling.
            let inner = match otherproviders_inner(cap) {
                Some(Some(inner)) => Some(inner),
                _ => None,
            };
            [Some(cap.name.as_str()), inner].into_iter().flatten()
        })
}

/// The shared co-installability text touch for one pair
/// of binaries, both directions: unparsable conflicts or
/// obsoletes text naming the other identity or touching
/// its unparsable provides text, and unparsable provides
/// text naming the other conflict names or touching its
/// unparsable conflicts or obsoletes text. Malformed-
/// identity raw text is not judged here: it satisfies
/// and replaces nothing, and its arms are the deferred
/// touches in judge_cell.
pub(crate) fn co_installability_text_touch(
    a: &Parsed<'_>,
    b: &Parsed<'_>,
    index: &TargetIndex,
    identity_cache: &mut HashMap<usize, TouchNames>,
) -> bool {
    fn direction(
        a: &Parsed<'_>,
        b: &Parsed<'_>,
        index: &TargetIndex,
        identity_cache: &mut HashMap<usize, TouchNames>,
    ) -> bool {
        // The identity set carries every file path `b`
        // owns; it is built once per target row per cell
        // and reused across every pair that row joins,
        // never rebuilt per pair or per raw capability.
        let mut identity: Option<TouchNames> = None;
        let conflicts = TouchNames::new(conflict_names(b));
        for raw in a.unparsable {
            let touched = match raw.kind {
                "conflicts" | "obsoletes" => {
                    let identity = match b.target_idx {
                        Some(idx) => identity_cache.entry(idx).or_insert_with(|| {
                            TouchNames::new(
                                identity_names(b, index).iter().map(|name| name.as_str()),
                            )
                        }),
                        None => identity.get_or_insert_with(|| {
                            TouchNames::new(
                                identity_names(b, index).iter().map(|name| name.as_str()),
                            )
                        }),
                    };
                    identity.touches(&raw.text)
                        || b.unparsable
                            .iter()
                            .filter(|other| other.kind == "provides")
                            .any(|other| cap_texts_touch(&raw.text, &other.text))
                }
                "provides" => {
                    conflicts.touches(&raw.text)
                        || b.unparsable
                            .iter()
                            .filter(|other| matches!(other.kind, "conflicts" | "obsoletes"))
                            .any(|other| cap_texts_touch(&raw.text, &other.text))
                }
                _ => false,
            };
            if touched {
                return true;
            }
        }
        false
    }
    direction(a, b, index, identity_cache) || direction(b, a, index, identity_cache)
}

/// Whether a binary carries a malformed identity: a
/// malformed name or arch under the shared validation, or
/// an EVR the judge cannot order. A candidate binary with
/// a malformed identity is Unknown; a target binary with
/// one satisfies nothing, and reads Unknown where it
/// touches the candidate replacement.
pub(crate) fn malformed_identity(pkg: &BinaryPackage) -> bool {
    malformed_binary_name(&pkg.name) || malformed_arch(&pkg.arch) || !valid_evr(&pkg.evr)
}

pub(crate) fn parse_pkg(pkg: &BinaryPackage) -> Result<ParsedCaps, String> {
    parse_pkg_inner(pkg, true)
}

/// Target binaries parse leniently: a rich dependency or
/// other unparsable capability on an unrelated target
/// package does not poison the cell. It is recorded and
/// only matters when it touches a replaced or required
/// capability (see judge_cell).
pub(crate) fn parse_pkg_lenient(pkg: &BinaryPackage) -> ParsedCaps {
    // Lenient parsing never refuses: malformed identity
    // and unparsable text are recorded, not fatal.
    parse_pkg_inner(pkg, false).expect("lenient parse is infallible")
}

pub(crate) fn parse_pkg_inner(pkg: &BinaryPackage, strict: bool) -> Result<ParsedCaps, String> {
    if malformed_identity(pkg) {
        if strict {
            return Err(format!(
                "binary {:?} carries a malformed name, arch or EVR",
                pkg.name
            ));
        }
        // A malformed target binary anywhere in the whole
        // repository does not poison the cell; its parsed
        // caps are dropped and its raw capability texts
        // retained whole, and it only matters if one of
        // them touches the replacement.
        let mut malformed_caps = vec![RawCap {
            kind: "name",
            text: pkg.name.clone(),
        }];
        for (kind, list) in [
            ("provides", &pkg.provides),
            ("requires", &pkg.requires),
            ("conflicts", &pkg.conflicts),
            ("obsoletes", &pkg.obsoletes),
        ] {
            malformed_caps.extend(list.iter().map(|text| RawCap {
                kind,
                text: text.clone(),
            }));
        }
        return Ok(ParsedCaps {
            provides: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            unparsable: Vec::new(),
            malformed_caps,
        });
    }
    let mut seen_files: BTreeMap<&str, &PackageFile> = BTreeMap::new();
    for file in &pkg.files {
        if strict && !valid_path(&file.path) {
            return Err(format!(
                "{}: unparsable file path {:?}",
                pkg.name, file.path
            ));
        }
        if strict
            && let Some(previous) = seen_files.insert(file.path.as_str(), file)
            && previous != file
        {
            return Err(format!(
                "{}: duplicate file {} with differing metadata",
                pkg.name, file.path
            ));
        }
    }
    if strict {
        Ok(ParsedCaps {
            provides: parse_caps(pkg, &pkg.provides, "provides")?,
            requires: parse_requirements(pkg)?,
            conflicts: parse_caps(pkg, &pkg.conflicts, "conflicts")?,
            obsoletes: parse_caps(pkg, &pkg.obsoletes, "obsoletes")?,
            unparsable: Vec::new(),
            malformed_caps: Vec::new(),
        })
    } else {
        let mut unparsable = Vec::new();
        let provides = parse_caps_lenient(&pkg.provides, "provides", &mut unparsable);
        let requires = parse_requirements_lenient(&pkg.requires, &mut unparsable);
        let conflicts = parse_caps_lenient(&pkg.conflicts, "conflicts", &mut unparsable);
        let obsoletes = parse_caps_lenient(&pkg.obsoletes, "obsoletes", &mut unparsable);
        Ok(ParsedCaps {
            provides,
            requires,
            conflicts,
            obsoletes,
            unparsable,
            malformed_caps: Vec::new(),
        })
    }
}

pub(crate) fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && !path.ends_with('/')
        && !path.split('/').any(|part| part == ".." || part == ".")
        && !path.contains("//")
        && !path.chars().any(|c| c.is_control())
}

/// The path a file spelling lexically names: empty, `.`
/// and control-bearing segments collapse, `..` pops one
/// segment, and a relative spelling names the same path
/// from the root. A survivor path whose spelling differs
/// from the candidate path it lexically names is
/// malformed evidence touching the candidate, never a
/// non-matching path that proves no clash.
pub(crate) fn normalized_path(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for part in path.split('/') {
        let part: String = part.chars().filter(|c| !c.is_control()).collect();
        match part.as_str() {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether `arch` is installable in a cell of
/// `cell_arch`: the cell arch itself, `noarch`, or a
/// compat arch of the cell (the shared compat table).
pub(crate) fn arch_in_cell(cell_arch: &str, arch: &str) -> bool {
    arch == cell_arch || arch == "noarch" || compat_host(arch) == Some(cell_arch)
}

/// Whether a binary's arch is a well-formed foreign or
/// source arch for the cell: readable evidence that it is
/// not installable here, so its capability text, files
/// and requirements are not this cell's. A malformed arch
/// spelling is not foreign; it touches where the rest of
/// the evidence touches.
pub(crate) fn foreign_arch(cell_arch: &str, pkg: &BinaryPackage) -> bool {
    !malformed_arch(&pkg.arch) && !arch_in_cell(cell_arch, &pkg.arch)
}

/// Provider lookup over one judged cell: the candidate
/// side indexed per submission (it is small), the target
/// side answered from the snapshot index - provides and
/// the implicit self-provide by name, owned file paths
/// by the dir-interned file array - filtered to survivors
/// for the merged set and unfiltered for the target set
/// as it stood before the candidate. Malformed-identity
/// target evidence satisfies nothing and is in neither
/// index, exactly as the provide index recorded it.
pub(crate) struct ProviderLookup<'a> {
    pub(crate) index: &'a TargetIndex,
    pub(crate) candidate: &'a [Parsed<'a>],
    pub(crate) target: &'a [Parsed<'a>],
    pub(crate) survivor: &'a [bool],
    pub(crate) candidate_provides: HashMap<String, Vec<(usize, Capability)>>,
}

impl<'a> ProviderLookup<'a> {
    pub(crate) fn new(
        index: &'a TargetIndex,
        candidate: &'a [Parsed<'a>],
        target: &'a [Parsed<'a>],
        survivor: &'a [bool],
    ) -> Self {
        let mut candidate_provides: HashMap<String, Vec<(usize, Capability)>> = HashMap::new();
        for (at, parsed) in candidate.iter().enumerate() {
            for cap in parsed.provides {
                candidate_provides
                    .entry(cap.name.clone())
                    .or_default()
                    .push((at, cap.clone()));
            }
            candidate_provides
                .entry(parsed.pkg.name.clone())
                .or_default()
                .push((
                    at,
                    Capability {
                        name: parsed.pkg.name.clone(),
                        op: Some(CapOp::Equal),
                        evr: Some(parsed.pkg.evr.clone()),
                    },
                ));
            for file in &parsed.pkg.files {
                candidate_provides
                    .entry(file.path.clone())
                    .or_default()
                    .push((
                        at,
                        Capability {
                            name: file.path.clone(),
                            op: None,
                            evr: None,
                        },
                    ));
            }
        }
        Self {
            index,
            candidate,
            target,
            survivor,
            candidate_provides,
        }
    }

    /// Every provider of `name` in the merged set
    /// (`merged`) or in the target set before the
    /// candidate. A file requirement is satisfied by the
    /// package that owns the path, candidate and target
    /// alike.
    pub(crate) fn providers(&self, name: &str, merged: bool) -> Vec<(&'a Parsed<'a>, Capability)> {
        let mut providers = Vec::new();
        if merged && let Some(entries) = self.candidate_provides.get(name) {
            providers.extend(
                entries
                    .iter()
                    .map(|(at, cap)| (&self.candidate[*at], cap.clone())),
            );
        }
        if let Some(entries) = self.index.provides.get(name) {
            for (idx, cap_at) in entries {
                let idx = *idx as usize;
                if merged && !self.survivor[idx] {
                    continue;
                }
                let cap = match cap_at {
                    Some(cap_at) => self.index.caps[idx].provides[*cap_at as usize].clone(),
                    None => Capability {
                        name: self.index.binaries[idx].name.clone(),
                        op: Some(CapOp::Equal),
                        evr: Some(self.index.binaries[idx].evr.clone()),
                    },
                };
                providers.push((&self.target[idx], cap));
            }
        }
        for entry in self.index.files_for_path(name) {
            let idx = entry.pkg as usize;
            if merged && !self.survivor[idx] {
                continue;
            }
            if malformed_identity(&self.index.binaries[idx]) {
                continue;
            }
            providers.push((
                &self.target[idx],
                Capability {
                    name: name.to_string(),
                    op: None,
                    evr: None,
                },
            ));
        }
        providers
    }

    /// Every provider of any name `req` names, in the
    /// merged set (`merged`) or the target set before
    /// the candidate: an alternatives requirement
    /// resolves through a provider of any alternative,
    /// a `with` requirement through a provider of both
    /// sides, and a conditional's trigger presence and
    /// else branch are judged over their providers, so
    /// the lookup unions its names (grouping by binary
    /// downstream merges a provider of two names into
    /// one entry).
    pub(crate) fn providers_for(
        &self,
        req: &Requirement,
        merged: bool,
    ) -> Vec<(&'a Parsed<'a>, Capability)> {
        let mut seen: Vec<&str> = Vec::new();
        let mut providers = Vec::new();
        for cap in req.caps() {
            if !seen.contains(&cap.name.as_str()) {
                seen.push(cap.name.as_str());
                providers.extend(self.providers(&cap.name, merged));
            }
        }
        providers
    }
}

/// Provider entries grouped by binary, first-seen
/// order: a `with` requirement's sides must be
/// satisfied by one provider binary together, never
/// split across two providers. Indexed by
/// binary pointer so grouping a ubiquitous name's
/// provider list stays linear.
pub(crate) fn group_providers<'p, 'a>(
    providers: &[(&'p Parsed<'a>, Capability)],
) -> Vec<(&'p Parsed<'a>, Vec<Capability>)> {
    let mut grouped: Vec<(&Parsed<'_>, Vec<Capability>)> = Vec::new();
    let mut at: HashMap<*const Parsed<'_>, usize> = HashMap::new();
    for (provider, cap) in providers {
        match at.get(&(*provider as *const Parsed<'_>)) {
            Some(&idx) => grouped[idx].1.push(cap.clone()),
            None => {
                at.insert(*provider as *const Parsed<'_>, grouped.len());
                grouped.push((provider, vec![cap.clone()]));
            }
        }
    }
    grouped
}

/// Whether `requirer`'s requirement resolves in the
/// judged set. A conditional `(required if trigger)`
/// resolves when its required capability resolves
/// through a co-installable provider, whatever the
/// trigger, or when no provider of the trigger exists
/// in the judged set, so it cannot fire; it fails
/// proven only when the required capability is proven
/// unresolvable and the trigger definitely fires: the
/// requirer itself satisfies the trigger, or the
/// candidate replacement does against a survivor
/// requirer (the replacement is what the judged
/// transaction installs beside the survivor; a sibling
/// candidate output is not definitely installed beside
/// a candidate requirer, and a trigger provider merely
/// existing in the repository is not definitely
/// installed beside anyone). An else branch
/// `(required if trigger else fallback)` is the
/// requirement when the trigger cannot fire and the
/// required capability is the requirement when the
/// trigger definitely fires; between those, both
/// branches resolving resolves it and both branches
/// proven unresolvable fails it proven, whichever
/// branch the trigger's presence makes operative.
/// Every other conditional reading is Unknown, never
/// a guessed verdict. The alternatives judgement
/// itself is `alternatives_satisfied`.
pub(crate) fn requirement_satisfied(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    providers: &[(&Parsed<'_>, Capability)],
    index: &TargetIndex,
) -> Option<bool> {
    if req.trigger.is_none() {
        return alternatives_satisfied(cell_arch, requirer, req, providers, index);
    }
    let required = alternatives_satisfied(cell_arch, requirer, req, providers, index);
    let fallback = req.else_required.as_ref().map(|cap| {
        alternatives_satisfied(
            cell_arch,
            requirer,
            &Requirement::plain(cap.clone()),
            providers,
            index,
        )
    });
    match fallback {
        None if required == Some(true) => return Some(true),
        Some(fallback) if required == Some(true) && fallback == Some(true) => {
            return Some(true);
        }
        _ => {}
    }
    let grouped = group_providers(providers);
    if conditional_trigger_absent(cell_arch, req, &grouped) {
        // No trigger provider can fire: a plain
        // conditional resolves vacuously, an else
        // requirement reads its fallback branch alone.
        return fallback.unwrap_or(Some(true));
    }
    if conditional_trigger_definite(cell_arch, requirer, req, &grouped) {
        // The trigger definitely fires: the required
        // branch alone judges, fallback or not.
        return required;
    }
    if required == Some(false) && fallback == Some(Some(false)) {
        return Some(false);
    }
    None
}

/// Whether a conditional requirement's trigger
/// definitely fires beside `requirer`: the requirer
/// itself satisfies the trigger, or the candidate
/// replacement does against a survivor requirer (the
/// replacement is what the judged transaction
/// installs beside the survivor; a sibling candidate
/// output is not definitely installed beside a
/// candidate requirer, and a trigger provider merely
/// existing in the repository is not definitely
/// installed beside anyone). The provider entries are
/// the requirement's own lookup, which unions the
/// trigger name, grouped by binary.
pub(crate) fn conditional_trigger_definite(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    grouped: &[(&Parsed<'_>, Vec<Capability>)],
) -> bool {
    let Some(trigger) = &req.trigger else {
        return false;
    };
    grouped.iter().any(|(provider, caps)| {
        arch_in_cell(cell_arch, &provider.pkg.arch)
            && (std::ptr::eq(*provider, requirer)
                || (requirer.target_idx.is_some() && provider.target_idx.is_none()))
            && caps
                .iter()
                .any(|cap| trigger.satisfied_by(cap) == Some(true))
    })
}

/// Whether a conditional requirement's trigger provably
/// cannot fire in the judged set: no provider in the
/// cell satisfies it and no trigger comparison is
/// unparsable. A non-conditional requirement has no
/// trigger to be absent. The provider entries are the
/// requirement's own lookup, which unions the trigger
/// name, grouped by binary.
pub(crate) fn conditional_trigger_absent(
    cell_arch: &str,
    req: &Requirement,
    grouped: &[(&Parsed<'_>, Vec<Capability>)],
) -> bool {
    let Some(trigger) = &req.trigger else {
        return false;
    };
    grouped.iter().all(|(provider, caps)| {
        !arch_in_cell(cell_arch, &provider.pkg.arch)
            || caps
                .iter()
                .all(|cap| trigger.satisfied_by(cap) == Some(false))
    })
}

/// Whether `requirer`'s requirement alternatives resolve
/// through a provider it can co-install with (or
/// itself). A sole
/// provider that conflicts with or obsoletes the requirer
/// does not make the requirement installable. A provider
/// from the candidate set itself is a sibling output of
/// the same source build: an intra-source requirement
/// still takes the version test, and skips only the
/// obsoletes half of co-installability for the
/// recorded published shapes (a dictionary sibling
/// requiring the base package that obsoletes a
/// virtual provide the sibling carries; a `-lang`
/// sibling's base-name equality against the sibling's
/// unversioned alias already satisfies by name). An
/// explicit Conflicts between siblings is not that
/// shape and still refuses. Sibling consistency beyond
/// that is the build's and staging's evidence; the
/// candidate against the target stays strict.
pub(crate) fn alternatives_satisfied(
    cell_arch: &str,
    requirer: &Parsed<'_>,
    req: &Requirement,
    providers: &[(&Parsed<'_>, Capability)],
    index: &TargetIndex,
) -> Option<bool> {
    let grouped = group_providers(providers);
    let mut unknown = false;
    for (provider, caps) in &grouped {
        if !std::ptr::eq(*provider, requirer) && !arch_in_cell(cell_arch, &provider.pkg.arch) {
            continue;
        }
        match req.satisfied_by_provider(caps) {
            Some(true) => {
                if std::ptr::eq(*provider, requirer) {
                    return Some(true);
                }
                if requirer.target_idx.is_none() && provider.target_idx.is_none() {
                    // Sibling outputs: obsoletes between them
                    // is the recorded dictionary shape, but
                    // an explicit Conflicts either way is
                    // not. Unparsable conflicts text is
                    // unknown, never a guessed pass.
                    let mut conflict_unknown = false;
                    let mut conflicts = false;
                    for (caps, owner, other) in [
                        (&requirer.conflicts, requirer, *provider),
                        (&provider.conflicts, *provider, requirer),
                    ] {
                        for conflict_cap in caps.iter() {
                            match cap_names(owner, conflict_cap, other, index) {
                                Some(true) => conflicts = true,
                                Some(false) => {}
                                None => conflict_unknown = true,
                            }
                        }
                    }
                    if conflicts {
                        continue;
                    }
                    if conflict_unknown {
                        unknown = true;
                        continue;
                    }
                    return Some(true);
                }
                match co_installable(requirer, provider, index) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(false) }
}

/// The capability an `otherproviders(<capability>)`
/// entry names: `None` when `cap` is not that shape,
/// `Some(None)` when the shape is unjudged (versioned,
/// empty, nested, or carrying whitespace or control
/// material), and `Some(Some(inner))` for the recorded
/// unversioned form. The inner text is a capability
/// name as recorded - a plain name, a parenthesised
/// generator name, or a file path.
pub(crate) fn otherproviders_inner(cap: &Capability) -> Option<Option<&str>> {
    let inner = cap
        .name
        .strip_prefix("otherproviders(")?
        .strip_suffix(')')?;
    if cap.op.is_some()
        || cap.evr.is_some()
        || inner.is_empty()
        || inner.starts_with("otherproviders(")
        || inner.chars().any(|c| c.is_whitespace() || c.is_control())
        || !balanced_parens(inner)
    {
        return Some(None);
    }
    Some(Some(inner))
}

/// Whether `cap` (a conflicts/obsoletes entry of
/// `owner`) names `other`: by package name with the
/// version test against the other's EVR, by a provide
/// the other carries, or - for the recorded
/// `Conflicts: otherproviders(<capability>)` form -
/// by the other being a different package providing
/// the named capability, by name, by a parsed or
/// recorded provide, or by owning the named file.
/// `None` when a version comparison that could name
/// it is unparsable, or the otherproviders shape is
/// unjudged.
pub(crate) fn cap_names(
    owner: &Parsed<'_>,
    cap: &Capability,
    other: &Parsed<'_>,
    index: &TargetIndex,
) -> Option<bool> {
    if let Some(inner) = otherproviders_inner(cap) {
        let inner = inner?;
        if owner.pkg.name == other.pkg.name {
            return Some(false);
        }
        if other.pkg.name == inner
            || other.provides.iter().any(|provide| provide.name == inner)
            || other
                .unparsable
                .iter()
                .chain(other.malformed_caps.iter())
                .any(|raw| {
                    raw.kind == "provides" && raw.text.split_whitespace().next() == Some(inner)
                })
        {
            return Some(true);
        }
        if inner.starts_with('/') {
            let owns = match other.target_idx {
                Some(idx) => index.owns_path(idx, inner),
                None => other.pkg.files.iter().any(|file| file.path == inner),
            };
            if owns {
                return Some(true);
            }
        }
        return Some(false);
    }
    let self_cap = Capability {
        name: other.pkg.name.clone(),
        op: Some(CapOp::Equal),
        evr: Some(other.pkg.evr.clone()),
    };
    let mut unknown = false;
    let mut judge = |result: Option<bool>| match result {
        Some(true) => true,
        Some(false) => false,
        None => {
            unknown = true;
            false
        }
    };
    let file_cap = Capability {
        name: cap.name.clone(),
        op: None,
        evr: None,
    };
    let owns_named_file = match other.target_idx {
        // One index lookup, never a scan of the target
        // binary's files: this runs per target binary
        // against every candidate obsolete.
        Some(idx) => index.owns_path(idx, &cap.name) && judge(cap.satisfied_by(&file_cap)),
        None => other
            .pkg
            .files
            .iter()
            .any(|file| file.path == cap.name && judge(cap.satisfied_by(&file_cap))),
    };
    if (cap.name == other.pkg.name && judge(cap.satisfied_by(&self_cap)))
        || other.provides.iter().any(|p| judge(cap.satisfied_by(p)))
        || owns_named_file
    {
        return Some(true);
    }
    if unknown { None } else { Some(false) }
}

/// Whether two packages can co-install: neither conflicts
/// with nor obsoletes the other. `None` when a naming
/// comparison is unparsable and none proves a clash.
pub(crate) fn co_installable(a: &Parsed<'_>, b: &Parsed<'_>, index: &TargetIndex) -> Option<bool> {
    let mut unknown = false;
    for cap in a.conflicts.iter().chain(a.obsoletes.iter()) {
        match cap_names(a, cap, b, index) {
            Some(true) => return Some(false),
            Some(false) => {}
            None => unknown = true,
        }
    }
    for cap in b.conflicts.iter().chain(b.obsoletes.iter()) {
        match cap_names(b, cap, a, index) {
            Some(true) => return Some(false),
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(true) }
}

/// One owned file in the snapshot index: the interned
/// directory, the interned basename (offset and length
/// into the basename arena), the owning binary row, and
/// the directory/ghost kind. Per-file digest, link
/// target, mode and owner ride in a sparse side table
/// (`meta`), present only where the source reported one:
/// repodata reports none, so a whole-distro index carries
/// no per-file strings at all.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FileEntry {
    pub(crate) dir: u32,
    pub(crate) base_off: u32,
    pub(crate) base_len: u32,
    pub(crate) pkg: u32,
    pub(crate) meta: u32,
    pub(crate) is_dir: bool,
    pub(crate) ghost: bool,
}

/// The sparse per-file metadata a source reported beyond
/// kind: digest, link target, mode, owner.
pub(crate) struct FileMeta {
    pub(crate) digest: Option<Box<str>>,
    pub(crate) link_target: Option<Box<str>>,
    pub(crate) mode: Option<Box<str>>,
    pub(crate) owner: Option<Box<str>>,
}

/// The whole target repository, indexed once per snapshot
/// identity: binaries with their files moved into the
/// dir-interned sorted file array, capabilities parsed
/// once, provides name-indexed. A candidate path, file
/// requirement or obsolete naming a path is a lookup in
/// this index, never a rescan of the distro; the only
/// per-submission target scans left are over capability
/// lists (one row per binary), never over owned files.
pub(crate) struct TargetIndex {
    pub(crate) identity: Option<SnapshotIdentity>,
    pub(crate) binaries: Vec<BinaryPackage>,
    pub(crate) caps: Vec<ParsedCaps>,
    /// Provide name to (binary row, provide row); a `None`
    /// provide row is the implicit self-provide at the
    /// binary's EVR. Malformed-identity binaries are
    /// absent: their evidence satisfies nothing.
    pub(crate) provides: HashMap<String, Vec<(u32, Option<u32>)>>,
    pub(crate) dirs: Vec<String>,
    pub(crate) dir_ids: HashMap<String, u32>,
    pub(crate) basenames: String,
    /// Every owned file, sorted by (directory, basename,
    /// owner): one binary-search range per path.
    pub(crate) files: Vec<FileEntry>,
    pub(crate) metas: Vec<FileMeta>,
    /// File entry indices grouped by owner row, in the
    /// order the snapshot recorded them, with each row's
    /// range: one package's paths without a distro scan.
    pub(crate) files_by_pkg: Vec<u32>,
    pub(crate) pkg_file_ranges: Vec<(u32, u32)>,
    /// Paths spelled so they only lexically name another
    /// path, keyed by the path they name: the malformed-
    /// spelling touch arms look candidate and required
    /// paths up here instead of scanning every file.
    pub(crate) normalized_files: HashMap<String, Vec<u32>>,
}

impl TargetIndex {
    pub(crate) fn build(
        identity: Option<SnapshotIdentity>,
        mut binaries: Vec<BinaryPackage>,
    ) -> Self {
        let caps: Vec<ParsedCaps> = binaries.iter().map(parse_pkg_lenient).collect();
        let mut provides: HashMap<String, Vec<(u32, Option<u32>)>> = HashMap::new();
        for (idx, pkg) in binaries.iter().enumerate() {
            if malformed_identity(pkg) {
                continue;
            }
            for (cap_at, cap) in caps[idx].provides.iter().enumerate() {
                provides
                    .entry(cap.name.clone())
                    .or_default()
                    .push((idx as u32, Some(cap_at as u32)));
            }
            provides
                .entry(pkg.name.clone())
                .or_default()
                .push((idx as u32, None));
        }
        // The parsed capabilities (and the recorded
        // unparsable/malformed raw texts) are what the
        // judge reads; the raw lists duplicate them string
        // for string in every resident index.
        for pkg in &mut binaries {
            std::mem::take(&mut pkg.provides);
            std::mem::take(&mut pkg.requires);
            std::mem::take(&mut pkg.conflicts);
            std::mem::take(&mut pkg.obsoletes);
        }
        let mut dirs: Vec<String> = Vec::new();
        let mut dir_ids: HashMap<String, u32> = HashMap::new();
        let mut basenames = String::new();
        let mut basename_ids: HashMap<String, (u32, u32)> = HashMap::new();
        let mut files: Vec<FileEntry> = Vec::new();
        let mut metas: Vec<FileMeta> = Vec::new();
        let mut normalized_files: HashMap<String, Vec<u32>> = HashMap::new();
        let mut files_by_pkg: Vec<u32> = Vec::new();
        let mut pkg_file_ranges: Vec<(u32, u32)> = Vec::with_capacity(binaries.len());
        for (idx, pkg) in binaries.iter_mut().enumerate() {
            let start = files_by_pkg.len() as u32;
            for file in std::mem::take(&mut pkg.files) {
                let (dir, base) = split_path(&file.path);
                let dir_id = match dir_ids.get(dir) {
                    Some(id) => *id,
                    None => {
                        let id = dirs.len() as u32;
                        dirs.push(dir.to_string());
                        dir_ids.insert(dir.to_string(), id);
                        id
                    }
                };
                let (base_off, base_len) = match basename_ids.get(base) {
                    Some(span) => *span,
                    None => {
                        let span = (basenames.len() as u32, base.len() as u32);
                        basenames.push_str(base);
                        basename_ids.insert(base.to_string(), span);
                        span
                    }
                };
                let meta = if file.digest.is_some()
                    || file.link_target.is_some()
                    || file.mode.is_some()
                    || file.owner.is_some()
                {
                    metas.push(FileMeta {
                        digest: file.digest.map(|value| value.into_boxed_str()),
                        link_target: file.link_target.map(|value| value.into_boxed_str()),
                        mode: file.mode.map(|value| value.into_boxed_str()),
                        owner: file.owner.map(|value| value.into_boxed_str()),
                    });
                    (metas.len() - 1) as u32
                } else {
                    u32::MAX
                };
                let entry_at = files.len() as u32;
                if !path_spelling_clean(&file.path) {
                    let normalized = normalized_path(&file.path);
                    if normalized != file.path {
                        normalized_files
                            .entry(normalized)
                            .or_default()
                            .push(entry_at);
                    }
                }
                files.push(FileEntry {
                    dir: dir_id,
                    base_off,
                    base_len,
                    pkg: idx as u32,
                    meta,
                    is_dir: file.is_dir,
                    ghost: file.ghost,
                });
                files_by_pkg.push(entry_at);
            }
            pkg_file_ranges.push((start, files_by_pkg.len() as u32));
        }
        // Sort a permutation, then apply it: entry indices
        // in `files_by_pkg` and `normalized_files` name
        // positions in the sorted array.
        let mut order: Vec<u32> = (0..files.len() as u32).collect();
        order.sort_by(|a, b| {
            let (a, b) = (&files[*a as usize], &files[*b as usize]);
            (a.dir, basename_of(&basenames, a), a.pkg).cmp(&(
                b.dir,
                basename_of(&basenames, b),
                b.pkg,
            ))
        });
        let mut position = vec![0u32; files.len()];
        let mut sorted = Vec::with_capacity(files.len());
        for (at, old) in order.iter().enumerate() {
            position[*old as usize] = at as u32;
            sorted.push(files[*old as usize]);
        }
        for at in files_by_pkg.iter_mut() {
            *at = position[*at as usize];
        }
        for entries in normalized_files.values_mut() {
            for at in entries.iter_mut() {
                *at = position[*at as usize];
            }
        }
        Self {
            identity,
            binaries,
            caps,
            provides,
            dirs,
            dir_ids,
            basenames,
            files: sorted,
            metas,
            files_by_pkg,
            pkg_file_ranges,
            normalized_files,
        }
    }

    pub(crate) fn parsed_views(&self) -> Vec<Parsed<'_>> {
        self.binaries
            .iter()
            .enumerate()
            .map(|(idx, pkg)| parsed_view(pkg, &self.caps[idx], Some(idx)))
            .collect()
    }

    pub(crate) fn basename(&self, entry: &FileEntry) -> &str {
        basename_of(&self.basenames, entry)
    }

    pub(crate) fn entry_path(&self, entry: &FileEntry) -> String {
        let mut path = self.dirs[entry.dir as usize].clone();
        path.push_str(self.basename(entry));
        path
    }

    pub(crate) fn entry_file(&self, entry: &FileEntry) -> PackageFile {
        let meta = (entry.meta != u32::MAX).then(|| &self.metas[entry.meta as usize]);
        PackageFile {
            path: self.entry_path(entry),
            is_dir: entry.is_dir,
            ghost: entry.ghost,
            digest: meta.and_then(|meta| meta.digest.as_deref().map(str::to_string)),
            link_target: meta.and_then(|meta| meta.link_target.as_deref().map(str::to_string)),
            mode: meta.and_then(|meta| meta.mode.as_deref().map(str::to_string)),
            owner: meta.and_then(|meta| meta.owner.as_deref().map(str::to_string)),
        }
    }

    /// Every entry owning exactly `path`: one binary
    /// search over the sorted file array.
    pub(crate) fn files_for_path(&self, path: &str) -> &[FileEntry] {
        let (dir, base) = split_path(path);
        let Some(dir_id) = self.dir_ids.get(dir) else {
            return &[];
        };
        let start = self
            .files
            .partition_point(|entry| (entry.dir, self.basename(entry)) < (*dir_id, base));
        let end = self
            .files
            .partition_point(|entry| (entry.dir, self.basename(entry)) <= (*dir_id, base));
        &self.files[start..end]
    }

    pub(crate) fn owns_path(&self, idx: usize, path: &str) -> bool {
        self.files_for_path(path)
            .iter()
            .any(|entry| entry.pkg as usize == idx)
    }

    pub(crate) fn pkg_file_paths(&self, idx: usize) -> Vec<String> {
        let (start, end) = self.pkg_file_ranges[idx];
        self.files_by_pkg[start as usize..end as usize]
            .iter()
            .map(|at| self.entry_path(&self.files[*at as usize]))
            .collect()
    }

    /// Entries whose recorded spelling only lexically
    /// names `normalized`.
    pub(crate) fn normalized_entries(&self, normalized: &str) -> &[u32] {
        self.normalized_files
            .get(normalized)
            .map(|entries| entries.as_slice())
            .unwrap_or(&[])
    }

    /// Resident bytes the index accounts for, for the
    /// scale measurement: every resident structure - file
    /// array and owner grouping, interned directories and
    /// basenames (and the directory lookup duplicating
    /// them), binary rows with their recorded source
    /// identities, parsed capabilities with their
    /// recorded raw texts, the provides name index,
    /// normalized-spelling index, per-file metadata and
    /// the identity. String and map overhead is counted
    /// at a flat per-entry allowance; allocator rounding
    /// is not.
    #[cfg(test)]
    pub(crate) fn index_bytes(&self) -> usize {
        fn string_bytes(value: &str) -> usize {
            value.len() + 24
        }
        fn cap_bytes(cap: &Capability) -> usize {
            string_bytes(&cap.name)
                + cap.evr.as_deref().map_or(0, string_bytes)
                + std::mem::size_of::<Capability>()
        }
        fn raw_bytes(raw: &RawCap) -> usize {
            string_bytes(&raw.text) + std::mem::size_of::<RawCap>()
        }
        let binaries: usize = self
            .binaries
            .iter()
            .map(|pkg| {
                std::mem::size_of::<BinaryPackage>()
                    + string_bytes(&pkg.name)
                    + string_bytes(&pkg.arch)
                    + string_bytes(&pkg.evr)
                    + pkg.source.as_ref().map_or(0, |source| {
                        string_bytes(&source.name)
                            + source.version.as_deref().map_or(0, string_bytes)
                            + source.release.as_deref().map_or(0, string_bytes)
                    })
            })
            .sum();
        let caps: usize = self
            .caps
            .iter()
            .map(|caps| {
                std::mem::size_of::<ParsedCaps>()
                    + caps.provides.iter().map(cap_bytes).sum::<usize>()
                    + caps
                        .requires
                        .iter()
                        .flat_map(|req| req.alternatives.iter().flatten())
                        .map(cap_bytes)
                        .sum::<usize>()
                    + caps.conflicts.iter().map(cap_bytes).sum::<usize>()
                    + caps.obsoletes.iter().map(cap_bytes).sum::<usize>()
                    + caps.unparsable.iter().map(raw_bytes).sum::<usize>()
                    + caps.malformed_caps.iter().map(raw_bytes).sum::<usize>()
            })
            .sum();
        let provides: usize = self
            .provides
            .iter()
            .map(|(name, rows)| {
                string_bytes(name)
                    + 24
                    + rows.capacity() * std::mem::size_of::<(u32, Option<u32>)>()
            })
            .sum();
        let normalized: usize = self
            .normalized_files
            .iter()
            .map(|(path, rows)| string_bytes(path) + 24 + rows.capacity() * 4)
            .sum();
        let metas: usize = self
            .metas
            .iter()
            .map(|meta| {
                std::mem::size_of::<FileMeta>()
                    + [&meta.digest, &meta.link_target, &meta.mode, &meta.owner]
                        .iter()
                        .filter_map(|value| value.as_deref())
                        .map(string_bytes)
                        .sum::<usize>()
            })
            .sum();
        let identity = self.identity.as_ref().map_or(0, |identity| {
            string_bytes(&identity.project)
                + string_bytes(&identity.repository)
                + string_bytes(&identity.arch)
                + identity
                    .sources
                    .iter()
                    .map(|source| {
                        string_bytes(&source.url)
                            + source.arch.as_deref().map_or(0, string_bytes)
                            + source.archfilter.as_deref().map_or(0, string_bytes)
                            + source.repomd_revision.as_deref().map_or(0, string_bytes)
                            + string_bytes(&source.primary_checksum.algorithm)
                            + string_bytes(&source.primary_checksum.value)
                            + string_bytes(&source.filelists_checksum.algorithm)
                            + string_bytes(&source.filelists_checksum.value)
                    })
                    .sum::<usize>()
        });
        self.files.capacity() * std::mem::size_of::<FileEntry>()
            + self.files_by_pkg.capacity() * std::mem::size_of::<u32>()
            + self.pkg_file_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.basenames.capacity()
            + self.dirs.iter().map(|dir| string_bytes(dir)).sum::<usize>()
            + self
                .dir_ids
                .keys()
                .map(|dir| string_bytes(dir) + 24)
                .sum::<usize>()
            + binaries
            + caps
            + provides
            + normalized
            + metas
            + identity
    }
}

pub(crate) fn basename_of<'a>(basenames: &'a str, entry: &FileEntry) -> &'a str {
    &basenames[entry.base_off as usize..(entry.base_off + entry.base_len) as usize]
}

/// A path split into its directory prefix (through the
/// final `/`, empty for a relative spelling) and its
/// basename: the pair the file array interns and sorts
/// by, reconstructing the recorded spelling exactly.
pub(crate) fn split_path(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(at) => path.split_at(at + 1),
        None => ("", path),
    }
}

/// Whether `normalized_path` is the identity on `path`:
/// an absolute spelling with no empty, `.` or `..`
/// segment, no trailing slash past the root, and no
/// control character. The index only normalizes
/// spellings this rejects.
pub(crate) fn path_spelling_clean(path: &str) -> bool {
    path.starts_with('/')
        && (path == "/" || !path.ends_with('/'))
        && !path.contains("//")
        && !path.contains("/./")
        && !path.ends_with("/.")
        && !path.contains("/../")
        && !path.ends_with("/..")
        && !path.chars().any(|c| c.is_control())
}

/// How many judged-cell snapshot indexes stay resident.
/// Judged cells are the Factory architectures and a
/// maintenance repository; anything beyond is evicted
/// least-recently-used and rebuilt on its next submission,
/// never judged stale.
pub(crate) const MAX_CACHED_SNAPSHOTS: usize = 4;

/// The bounded snapshot-index cache: one index per
/// snapshot identity, built once and reused by every
/// submission judged against that snapshot.
pub struct SnapshotCache {
    pub(crate) inner: Mutex<SnapshotCacheInner>,
    /// Signalled when an in-flight build lands (or is
    /// abandoned), so submissions naming the same new
    /// identity wait for the one build instead of each
    /// building a whole-distro index of their own.
    pub(crate) built: Condvar,
}

pub(crate) struct SnapshotCacheInner {
    /// Least-recently-used first.
    pub(crate) entries: Vec<Arc<TargetIndex>>,
    /// Identities with a build in flight outside the lock.
    pub(crate) building: Vec<SnapshotIdentity>,
    /// Most builds ever in flight at once, for tests.
    #[cfg(test)]
    pub(crate) max_building: usize,
    pub(crate) builds: u64,
    pub(crate) hits: u64,
}

/// Removes an in-flight identity and wakes its waiters
/// when dropped armed: a build that panics must not leave
/// later submissions waiting on an index that will never
/// land. Disarmed once the built index is resident.
pub(crate) struct BuildingGuard<'a> {
    pub(crate) cache: &'a SnapshotCache,
    pub(crate) identity: Option<SnapshotIdentity>,
}

impl Drop for BuildingGuard<'_> {
    fn drop(&mut self) {
        if let Some(identity) = &self.identity {
            let mut inner = self.cache.lock();
            inner.building.retain(|building| building != identity);
            drop(inner);
            self.cache.built.notify_all();
        }
    }
}

impl SnapshotCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SnapshotCacheInner {
                entries: Vec::new(),
                building: Vec::new(),
                #[cfg(test)]
                max_building: 0,
                builds: 0,
                hits: 0,
            }),
            built: Condvar::new(),
        }
    }

    pub(crate) fn global() -> &'static Self {
        static GLOBAL: OnceLock<SnapshotCache> = OnceLock::new();
        GLOBAL.get_or_init(SnapshotCache::new)
    }

    /// Builds, cache hits and resident indexes, for tests.
    #[cfg(test)]
    pub fn stats(&self) -> (u64, u64, usize) {
        let inner = self.lock();
        (inner.builds, inner.hits, inner.entries.len())
    }

    /// Most index builds ever in flight at once, for tests.
    #[cfg(test)]
    pub fn max_concurrent_builds(&self) -> usize {
        self.lock().max_building
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, SnapshotCacheInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The resident index for `identity`, pinned by the
    /// returned `Arc` so eviction cannot drop it before the
    /// judge runs: a hit touches the LRU order, an in-flight
    /// build is waited for, and anything else is `None` —
    /// that snapshot was not read, and the caller reads the
    /// target whole instead of judging unread.
    pub(crate) fn pinned(&self, identity: &SnapshotIdentity) -> Option<Arc<TargetIndex>> {
        let mut inner = self.lock();
        loop {
            if let Some(at) = inner
                .entries
                .iter()
                .position(|entry| entry.identity.as_ref() == Some(identity))
            {
                inner.hits += 1;
                let entry = inner.entries.remove(at);
                inner.entries.push(entry.clone());
                return Some(entry);
            }
            if inner.building.contains(identity) {
                inner = self
                    .built
                    .wait(inner)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                continue;
            }
            return None;
        }
    }

    /// The index for `identity`: the cached one on a hit
    /// (the supplied target, when present, is the same
    /// snapshot by identity and is not re-indexed), built
    /// from the supplied target on a miss. The flag says
    /// whether this call built the index from the supplied
    /// target: only a hit (or a waited-for build) can need
    /// the supplied target's per-file identity overlaid,
    /// a build from that same target already carries it.
    /// `None` on a miss with no supplied target: that
    /// snapshot was not read, and the cell reads Unknown.
    pub(crate) fn index_for(
        &self,
        identity: &SnapshotIdentity,
        target: &[BinaryPackage],
    ) -> Option<(Arc<TargetIndex>, bool)> {
        let mut guard = BuildingGuard {
            cache: self,
            identity: None,
        };
        {
            let mut inner = self.lock();
            loop {
                if let Some(at) = inner
                    .entries
                    .iter()
                    .position(|entry| entry.identity.as_ref() == Some(identity))
                {
                    inner.hits += 1;
                    let entry = inner.entries.remove(at);
                    inner.entries.push(entry.clone());
                    return Some((entry, false));
                }
                if inner.building.contains(identity) {
                    // Another submission is building this
                    // snapshot: wait for its index rather
                    // than building a second whole-distro
                    // index beside it.
                    inner = self
                        .built
                        .wait(inner)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                if target.is_empty() {
                    return None;
                }
                if inner.building.len() >= MAX_CACHED_SNAPSHOTS {
                    // Distinct identities in flight are
                    // bounded by the resident cap too: a
                    // roll across judged cells waits for a
                    // build slot instead of piling up
                    // transient whole-distro indexes.
                    inner = self
                        .built
                        .wait(inner)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    continue;
                }
                inner.building.push(identity.clone());
                #[cfg(test)]
                {
                    inner.max_building = inner.max_building.max(inner.building.len());
                }
                guard.identity = Some(identity.clone());
                break;
            }
        }
        // Build outside the lock: a whole-distro index
        // build must not stall submissions judging against
        // resident snapshots. The in-flight registry above
        // keeps the build single per identity, so the
        // resident bound also bounds transient builds.
        let built = Arc::new(TargetIndex::build(Some(identity.clone()), target.to_vec()));
        let mut inner = self.lock();
        inner.building.retain(|building| building != identity);
        inner.builds += 1;
        guard.identity = None;
        inner.entries.push(built.clone());
        while inner.entries.len() > MAX_CACHED_SNAPSHOTS {
            inner.entries.remove(0);
        }
        drop(inner);
        self.built.notify_all();
        Some((built, true))
    }
}
