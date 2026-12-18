//! Generator for man pages and shell completions.
//!
//! Built only with `--features gen`; it shares the clap `Command` definition
//! with the shipped binary (see [`freshcrab::cli::cli_command`]) so the two can
//! never drift. Output is written under `{man,completions}` at the repo root
//! and is checked in; CI fails if a clap change leaves the committed assets
//! stale (the assets-drift job).
//!
//! Layout: one man page per command in the tree (`freshcrab.1` plus one
//! page per subcommand, `freshcrab-<subcommand>.1`, recursing into
//! nested subcommands) — the root page plus a tree walk like geectl's.
//! Completions are generated for bash, zsh and fish only. Regeneration
//! prunes stale pages: a `freshcrab*.1` file
//! under `man/` with no corresponding page is removed, so a renamed
//! command leaves no orphan page behind, while man pages outside the
//! `freshcrab` namespace are left alone. Stale completions are pruned the
//! same way: a `freshcrab.*` file under `completions/` outside the
//! bash/zsh/fish set is removed, while files outside our namespace are
//! left alone. Symlinked `man/` or `completions/` directories are refused:
//! the generator only writes into real directories under the chosen root.
//!
//! Two geectl patterns are deliberately mirrored here. There is no
//! hidden-arg filter: freshcrab has no hidden args (verified by grep over
//! the CLI definition), so there is nothing to strip. There is no appended
//! `EXIT STATUS` section: freshcrab has no frozen exit-code contract, so
//! there is no frozen table to document.
//!
//! Usage: `cargo run --features gen --bin freshcrab-gen -- <out-dir>`
//! (defaults to `.` when run from the repo root).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use clap_complete::Shell;
use freshcrab::cli::{cli_command, ui_cli_command};

/// Render one man page. The file name is derived from the title here, so
/// the call site never re-derives it: the file is `{title}.1`. The
/// source line is set from the title and the crate version, so a leaf
/// page reads `freshcrab-hygiene <version>` instead of the default
/// `hygiene ` (a subcommand carries no version of its own).
fn render_man(man_dir: &Path, cmd: clap::Command, title: &str) -> Result<(), Box<dyn Error>> {
    let mut rendered = Vec::new();
    clap_mangen::Man::new(cmd)
        .title(title)
        .section("1")
        .source(format!("{title} {}", env!("CARGO_PKG_VERSION")))
        .render(&mut rendered)?;
    let page = String::from_utf8(rendered)?;
    fs::write(man_dir.join(format!("{title}.1")), page)?;
    Ok(())
}

/// Render a man page for `cmd` and one page per subcommand below it,
/// recursing into nested subcommands. The file name is derived from the
/// title: `freshcrab.1` at the root, `freshcrab-<subcommand>.1` below.
/// Every rendered page is recorded in `expected`, so the prune step
/// keeps exactly the generated set. The walk terminates: it recurses
/// over clap's finite owned tree, and each `help` expansion copies
/// strictly shallower subtrees, so no cycle is possible.
fn render_man_tree(
    man_dir: &Path,
    cmd: &clap::Command,
    title: &str,
    expected: &mut HashSet<String>,
    page_count: &mut usize,
) -> Result<(), Box<dyn Error>> {
    // Two commands must never render to the same page: a hyphenated
    // subcommand name and a nested path collide (`a-b` vs `a` -> `b`).
    // Check before rendering, so the colliding page never overwrites
    // the first one — and fail with a hard error, not a debug
    // assertion, so a release build fails loudly instead of silently
    // overwriting the page and miscounting.
    if !expected.insert(format!("{title}.1")) {
        return Err(format!("two commands render to the same page {title}.1").into());
    }
    render_man(man_dir, cmd.clone(), title)?;
    *page_count += 1;
    for sub in cmd.get_subcommands() {
        let sub_title = format!("{title}-{}", sub.get_name());
        render_man_tree(man_dir, sub, &sub_title, expected, page_count)?;
    }
    Ok(())
}

/// Remove `freshcrab*.1` files under `man_dir` with no page in `expected`,
/// so a renamed command leaves no orphan page behind. Man pages outside
/// the `freshcrab` namespace are left alone, as are non-files.
fn prune_stale_man_pages(man_dir: &Path, expected: &HashSet<String>) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(man_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_file()
            && name.starts_with("freshcrab")
            && name.ends_with(".1")
            && !expected.contains(&name)
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Remove `freshcrab.*` files under `completions_dir` with no entry in
/// `expected`, so a renamed shell leaves no orphan completion behind.
/// Files outside our namespace are left alone, as are non-files.
fn prune_stale_completions(
    completions_dir: &Path,
    expected: &HashSet<String>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(completions_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_file() && name.starts_with("freshcrab.") && !expected.contains(&name) {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Refuse a symlinked output directory: writes and pruning through it
/// would land outside the chosen root. Only real directories are written.
fn reject_symlinked_dir(dir: &Path) -> Result<(), Box<dyn Error>> {
    if fs::symlink_metadata(dir)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "refusing to write into symlinked directory {}",
            dir.display()
        )
        .into());
    }
    Ok(())
}

/// Correct clap_complete 4.6.12's zsh rendering of multi-value options.
///
/// The zsh generator takes only the first declared value name and repeats
/// its spec `min_values` times, so `--review-decide` (names INSTANCE, REF,
/// DECISION; three values) comes out as
/// `:INSTANCE:_default:INSTANCE:_default:INSTANCE:_default`. Rewrite each
/// repeat into one spec per declared value name, in declaration order:
/// `:INSTANCE:_default:REF:_default:DECISION:_default`.
///
/// Fail-closed: a spec line whose value specs do not match the exact
/// repeated shape (same name, same action, repeated `min_values` times)
/// is left untouched, so a future clap_complete that renders the names
/// correctly is never corrupted by this pass.
fn fix_zsh_repeated_value_names(cmd: &clap::Command, zsh: &str) -> String {
    let mut fixed = zsh.to_string();
    for opt in cmd.get_opts() {
        let Some(names) = opt.get_value_names() else {
            continue;
        };
        if names.len() < 2 {
            continue;
        }
        let min_values = opt.get_num_args().map(|n| n.min_values()).unwrap_or(0);
        if min_values < 2 {
            continue;
        }
        let first = names[0].as_str();
        for marker in option_spec_markers(opt) {
            fixed = fix_zsh_spec_lines(&fixed, &marker, names, min_values, first);
        }
    }
    fixed
}

/// The zsh spec-line markers for one option: `--long=[` for each visible
/// long, `-s+[` for each visible short.
fn option_spec_markers(opt: &clap::Arg) -> Vec<String> {
    let mut markers = Vec::new();
    if let Some(longs) = opt.get_long_and_visible_aliases() {
        for long in longs {
            markers.push(format!("--{long}=["));
        }
    }
    if let Some(shorts) = opt.get_short_and_visible_aliases() {
        for short in shorts {
            markers.push(format!("-{short}+["));
        }
    }
    markers
}

/// Rewrite the value-spec tail of every zsh spec line containing `marker`,
/// replacing the repeated first value name with the declared names in
/// order. Lines whose tail does not match the repeated shape are left
/// untouched.
fn fix_zsh_spec_lines(
    zsh: &str,
    marker: &str,
    names: &[clap::builder::Str],
    min_values: usize,
    first: &str,
) -> String {
    let mut out = String::with_capacity(zsh.len());
    for line in zsh.split_inclusive('\n') {
        if line.contains(marker) {
            out.push_str(&fix_zsh_line_tail(line, marker, names, min_values, first));
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Rewrite the value-spec tail of one zsh spec line. The tail follows the
/// help bracket (`--long=[help]:NAME:action...`) and ends before the
/// closing `' \`; the help bracket closes at the first unescaped `]` (the
/// generator escapes `]` inside help text). Returns the line unchanged
/// unless the tail is exactly the repeated first-name shape.
fn fix_zsh_line_tail(
    line: &str,
    marker: &str,
    names: &[clap::builder::Str],
    min_values: usize,
    first: &str,
) -> String {
    let Some(marker_at) = line.find(marker) else {
        return line.to_string();
    };
    let help_start = marker_at + marker.len();
    let bytes = line.as_bytes();
    let mut help_end = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate().skip(help_start) {
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b']' {
            help_end = Some(i);
            break;
        }
    }
    let Some(help_end) = help_end else {
        return line.to_string();
    };
    let suffix = &line[help_end + 1..];
    let suffix = suffix.strip_suffix('\n').unwrap_or(suffix);
    let Some(tail) = suffix.strip_suffix("' \\") else {
        return line.to_string();
    };
    let Some(action) = repeated_tail_action(tail, min_values, first) else {
        return line.to_string();
    };
    if names.len() != min_values {
        return line.to_string();
    }
    let mut rebuilt = String::with_capacity(line.len());
    rebuilt.push_str(&line[..=help_end]);
    for name in names.iter().take(min_values) {
        rebuilt.push_str(&format!(":{}:{action}", name.as_str()));
    }
    rebuilt.push_str("' \\");
    if line.ends_with('\n') {
        rebuilt.push('\n');
    }
    rebuilt
}

/// The shared completion action of a value-spec tail that is exactly the
/// first value name repeated `min_values` times (`:NAME:action` per
/// value), or `None` when the tail has any other shape.
fn repeated_tail_action<'a>(tail: &'a str, min_values: usize, first: &str) -> Option<&'a str> {
    let mut parts = tail.split(':');
    if parts.next() != Some("") {
        return None;
    }
    let parts: Vec<&str> = parts.collect();
    if parts.len() != 2 * min_values {
        return None;
    }
    let mut action = None;
    for pair in parts.as_chunks::<2>().0 {
        let (name, act) = (pair[0], pair[1]);
        if name != first || act.is_empty() {
            return None;
        }
        match action {
            None => action = Some(act),
            Some(a) if a != act => return None,
            _ => {}
        }
    }
    action
}

fn run(root: PathBuf) -> Result<(), Box<dyn Error>> {
    // Built before the tree walk so the walk also sees the automatic
    // `help` subcommand: its page resolves the root page's
    // SUBCOMMANDS cross-reference to `freshcrab-help(1)`.
    let mut cmd = cli_command();
    cmd.build();

    let man_dir = root.join("man");
    let completions_dir = root.join("completions");
    // Both dirs are checked before anything is written, so a symlinked
    // completions dir fails before the man page is written.
    reject_symlinked_dir(&man_dir)?;
    reject_symlinked_dir(&completions_dir)?;

    fs::create_dir_all(&man_dir)?;
    // The root command is cloned once here: the same tree feeds the
    // completions below, so it cannot be moved into the render. The
    // derive version flows into the `.TH` header and VERSION section.
    let mut expected: HashSet<String> = HashSet::new();
    let mut page_count = 0;
    // One page per command in the tree, recursing into nested
    // subcommands: the automatic `help` subcommand's own `hygiene` and
    // `help` children get pages too, so the `freshcrab-help.1`
    // SUBCOMMANDS cross-references resolve.
    render_man_tree(&man_dir, &cmd, "freshcrab", &mut expected, &mut page_count)?;
    // The second shipped binary gets its page from the same
    // definition site, so assets-drift covers it too.
    let mut ui_cmd = ui_cli_command();
    ui_cmd.build();
    render_man_tree(
        &man_dir,
        &ui_cmd,
        "freshcrab-ui",
        &mut expected,
        &mut page_count,
    )?;
    prune_stale_man_pages(&man_dir, &expected)?;

    fs::create_dir_all(&completions_dir)?;
    let mut comp_cmd = cmd;
    for (shell, ext) in [
        (Shell::Bash, "bash"),
        (Shell::Zsh, "zsh"),
        (Shell::Fish, "fish"),
    ] {
        let path = completions_dir.join(format!("freshcrab.{ext}"));
        if shell == Shell::Zsh {
            // clap_complete 4.6.12 repeats the first value name of a
            // multi-value option in zsh output (see
            // `fix_zsh_repeated_value_names`): generate into a buffer
            // first so the repeats can be corrected before writing.
            let mut rendered = Vec::new();
            clap_complete::generate(shell, &mut comp_cmd, "freshcrab", &mut rendered);
            let text = String::from_utf8(rendered)?;
            let fixed = fix_zsh_repeated_value_names(&comp_cmd, &text);
            fs::write(&path, fixed)?;
        } else {
            let mut file = fs::File::create(&path)?;
            clap_complete::generate(shell, &mut comp_cmd, "freshcrab", &mut file);
        }
    }
    for (shell, ext) in [
        (Shell::Bash, "bash"),
        (Shell::Zsh, "zsh"),
        (Shell::Fish, "fish"),
    ] {
        let path = completions_dir.join(format!("freshcrab-ui.{ext}"));
        let mut file = fs::File::create(&path)?;
        clap_complete::generate(shell, &mut ui_cmd, "freshcrab-ui", &mut file);
    }
    let expected_completions: HashSet<String> = [
        "freshcrab.bash",
        "freshcrab.zsh",
        "freshcrab.fish",
        "freshcrab-ui.bash",
        "freshcrab-ui.zsh",
        "freshcrab-ui.fish",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    prune_stale_completions(&completions_dir, &expected_completions)?;

    println!(
        "wrote {page_count} man pages and 6 completions under {}",
        root.display()
    );
    Ok(())
}

/// What the generator should do with its arguments.
#[derive(Debug, PartialEq)]
enum Args {
    /// Generate under this root (`.` when no directory is given).
    Run(PathBuf),
    /// Print usage and exit 0.
    Help,
}

/// Parse at most one positional argument: the output directory.
/// `-h`/`--help` prints usage; any other `-` argument, or a second
/// positional, is an error.
fn parse_args(args: &[String]) -> Result<Args, String> {
    match args {
        [] => Ok(Args::Run(PathBuf::from("."))),
        [arg] if arg == "-h" || arg == "--help" => Ok(Args::Help),
        [arg] if arg.starts_with('-') => Err(format!(
            "unexpected argument '{arg}'; expected at most one output directory"
        )),
        [arg] if arg.is_empty() => Err("output directory must not be empty".to_string()),
        [arg] => Ok(Args::Run(PathBuf::from(arg))),
        _ => Err("expected at most one argument: the output directory".to_string()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Args::Run(root)) => {
            if let Err(err) = run(root) {
                eprintln!("freshcrab-gen: {err}");
                std::process::exit(1);
            }
        }
        Ok(Args::Help) => {
            println!(
                "Usage: freshcrab-gen [out-dir]\n\nGenerate man pages and shell completions under [out-dir] (default: .)."
            );
        }
        Err(err) => {
            eprintln!("freshcrab-gen: {err}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn write_file(dir: &Path, name: &str) {
        fs::write(dir.join(name), "page").unwrap();
    }

    #[test]
    fn prune_removes_stale_man_pages_and_keeps_the_rest() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let man_dir = tmp.path().join("man");
        fs::create_dir_all(&man_dir).unwrap();
        write_file(&man_dir, "freshcrab.1");
        write_file(&man_dir, "freshcrab-old.1");
        write_file(&man_dir, "notes.txt");
        fs::create_dir(man_dir.join("stale.1")).unwrap();
        let expected: HashSet<String> = ["freshcrab.1"].iter().map(|s| s.to_string()).collect();
        prune_stale_man_pages(&man_dir, &expected).unwrap();
        assert!(!man_dir.join("freshcrab-old.1").exists());
        assert!(man_dir.join("freshcrab.1").exists());
        assert!(man_dir.join("notes.txt").exists());
        assert!(man_dir.join("stale.1").exists());
    }

    #[test]
    fn prune_keeps_man_pages_outside_the_freshcrab_namespace() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let man_dir = tmp.path().join("man");
        fs::create_dir_all(&man_dir).unwrap();
        write_file(&man_dir, "freshcrab.1");
        write_file(&man_dir, "freshcrab-old.1");
        write_file(&man_dir, "other-tool.1");
        let expected: HashSet<String> = ["freshcrab.1"].iter().map(|s| s.to_string()).collect();
        prune_stale_man_pages(&man_dir, &expected).unwrap();
        assert!(!man_dir.join("freshcrab-old.1").exists());
        assert!(man_dir.join("freshcrab.1").exists());
        assert!(man_dir.join("other-tool.1").exists());
    }

    #[test]
    #[cfg(unix)]
    fn run_rejects_a_symlinked_man_dir() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let target = tmp.path().join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, root.join("man")).unwrap();
        let err = run(root).unwrap_err();
        assert!(err.to_string().contains("symlinked"), "{err}");
        assert!(!target.join("freshcrab.1").exists());
    }

    #[test]
    #[cfg(unix)]
    fn run_rejects_a_symlinked_completions_dir() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let target = tmp.path().join("elsewhere");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, root.join("completions")).unwrap();
        let err = run(root.clone()).unwrap_err();
        assert!(err.to_string().contains("symlinked"), "{err}");
        assert!(!target.join("freshcrab.bash").exists());
        // Both dirs are checked before anything is written, so the man
        // page was never written either.
        assert!(!root.join("man").join("freshcrab.1").exists());
    }

    #[test]
    fn render_man_tree_rejects_a_title_collision_with_a_hard_error() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let man_dir = tmp.path().join("man");
        fs::create_dir_all(&man_dir).unwrap();
        // `a-b` and `a` -> `b` both render to `freshcrab-a-b.1`.
        let cmd = clap::Command::new("freshcrab")
            .subcommand(clap::Command::new("a-b"))
            .subcommand(clap::Command::new("a").subcommand(clap::Command::new("b")));
        let mut expected = HashSet::new();
        let mut page_count = 0;
        let err = render_man_tree(&man_dir, &cmd, "freshcrab", &mut expected, &mut page_count)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("two commands render to the same page freshcrab-a-b.1"),
            "{err}"
        );
        // The first page survives: the colliding render never ran.
        assert!(man_dir.join("freshcrab-a-b.1").exists());
        // Root, `a-b`, `a` rendered; the collision aborted the walk.
        assert_eq!(page_count, 3);
    }

    #[test]
    fn render_man_writes_a_page_named_after_the_title() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let man_dir = tmp.path().join("man");
        fs::create_dir_all(&man_dir).unwrap();
        render_man(&man_dir, cli_command(), "freshcrab").unwrap();
        let page = fs::read_to_string(man_dir.join("freshcrab.1")).unwrap();
        assert!(page.contains("freshcrab"));
        // The `.TH` header and the VERSION section stamp the version.
        assert!(page.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn prune_removes_stale_completions_and_keeps_other_files() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let completions_dir = tmp.path().join("completions");
        fs::create_dir_all(&completions_dir).unwrap();
        write_file(&completions_dir, "freshcrab.bash");
        write_file(&completions_dir, "freshcrab.zsh");
        write_file(&completions_dir, "freshcrab.fish");
        write_file(&completions_dir, "freshcrab.old.bash");
        write_file(&completions_dir, "other-tool.bash");
        fs::create_dir(completions_dir.join("freshcrab.el")).unwrap();
        let expected: HashSet<String> = ["freshcrab.bash", "freshcrab.zsh", "freshcrab.fish"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        prune_stale_completions(&completions_dir, &expected).unwrap();
        assert!(!completions_dir.join("freshcrab.old.bash").exists());
        assert!(completions_dir.join("freshcrab.bash").exists());
        assert!(completions_dir.join("freshcrab.zsh").exists());
        assert!(completions_dir.join("freshcrab.fish").exists());
        assert!(completions_dir.join("other-tool.bash").exists());
        assert!(completions_dir.join("freshcrab.el").exists());
    }

    #[test]
    fn parse_args_defaults_to_the_current_directory() {
        assert_eq!(parse_args(&[]), Ok(Args::Run(PathBuf::from("."))));
    }

    #[test]
    fn parse_args_help_flag() {
        assert_eq!(parse_args(&["--help".to_string()]), Ok(Args::Help));
        assert_eq!(parse_args(&["-h".to_string()]), Ok(Args::Help));
    }

    #[test]
    fn parse_args_rejects_unknown_flags_and_extra_arguments() {
        assert!(parse_args(&["--nope".to_string()]).is_err());
        let err = parse_args(&["out".to_string(), "extra".to_string()]).unwrap_err();
        assert!(err.contains("at most one"));
    }

    #[test]
    fn parse_args_rejects_empty_output_directory() {
        let err = parse_args(&["".to_string()]).unwrap_err();
        assert!(err.contains("must not be empty"));
    }

    /// Every `freshcrab-…(1)` cross-reference in the generated pages names
    /// a page the walk generated, so no `man` lookup lands on a missing
    /// page. References are roff-escaped (`freshcrab\-help\-hygiene(1)`)
    /// and sit on their own line in the SUBCOMMANDS section.
    fn assert_man_cross_references_resolve(man_dir: &Path, expected: &HashSet<String>) {
        // Non-files are skipped, as the prune step does: a directory
        // named `*.1` must not panic the check or mask a reference.
        let pages: HashSet<String> = fs::read_dir(man_dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".1"))
            .collect();
        // The generated set is exactly the expected one: a stale
        // orphan page left behind could otherwise resolve a reference
        // the walk never generated.
        assert_eq!(
            &pages, expected,
            "generated man pages differ from the expected set"
        );
        for name in &pages {
            let page = fs::read_to_string(man_dir.join(name)).unwrap();
            for line in page.lines() {
                let line = line.trim();
                if let Some(target) = line.strip_suffix("(1)") {
                    if let Some(rest) = target.strip_prefix("freshcrab") {
                        let target = format!("freshcrab{}.1", rest.replace("\\-", "-"));
                        assert!(
                            pages.contains(&target),
                            "page {name} references {target}, which was not generated"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn run_writes_a_page_per_command_and_six_completions_and_prunes_orphans_on_a_second_run() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        run(root.clone()).unwrap();
        // The walk recurses into the automatic `help` subcommand, so
        // its `hygiene`, `daemon`, `status`, `clear-backoff` and `help`
        // children get pages too, and `decide`, `record-verdict`,
        // `heartbeat`, `event`, `claim`, `forward-check` and
        // `record-tokens` each add their own page plus a help page:
        // twenty-five, plus the freshcrab-ui page: twenty-six.
        assert_eq!(fs::read_dir(root.join("man")).unwrap().count(), 26);
        assert_eq!(fs::read_dir(root.join("completions")).unwrap().count(), 6);
        assert!(root.join("man").join("freshcrab-ui.1").exists());
        assert!(root.join("completions").join("freshcrab-ui.bash").exists());
        let hygiene_page =
            fs::read_to_string(root.join("man").join("freshcrab-hygiene.1")).unwrap();
        assert!(hygiene_page.contains("hygiene"));
        let daemon_page = fs::read_to_string(root.join("man").join("freshcrab-daemon.1")).unwrap();
        assert!(daemon_page.contains("daemon"));
        let status_page = fs::read_to_string(root.join("man").join("freshcrab-status.1")).unwrap();
        assert!(status_page.contains("status"));
        let clear_backoff_page =
            fs::read_to_string(root.join("man").join("freshcrab-clear-backoff.1")).unwrap();
        assert!(clear_backoff_page.contains("clear-backoff"));
        let record_verdict_page =
            fs::read_to_string(root.join("man").join("freshcrab-record-verdict.1")).unwrap();
        assert!(record_verdict_page.contains("record-verdict"));
        let help_page = fs::read_to_string(root.join("man").join("freshcrab-help.1")).unwrap();
        assert!(help_page.contains("freshcrab-help"));
        // The help page's SUBCOMMANDS references resolve: the nested
        // pages exist and name their own command.
        for (name, needle) in [
            ("freshcrab-help-hygiene.1", "freshcrab-help-hygiene"),
            ("freshcrab-help-daemon.1", "freshcrab-help-daemon"),
            ("freshcrab-help-status.1", "freshcrab-help-status"),
            (
                "freshcrab-help-clear-backoff.1",
                "freshcrab-help-clear-backoff",
            ),
            ("freshcrab-help-help.1", "freshcrab-help-help"),
            ("freshcrab-help-decide.1", "freshcrab-help-decide"),
            (
                "freshcrab-help-record-verdict.1",
                "freshcrab-help-record-verdict",
            ),
            ("freshcrab-help-heartbeat.1", "freshcrab-help-heartbeat"),
            ("freshcrab-help-event.1", "freshcrab-help-event"),
            ("freshcrab-help-claim.1", "freshcrab-help-claim"),
            (
                "freshcrab-help-record-tokens.1",
                "freshcrab-help-record-tokens",
            ),
            (
                "freshcrab-help-forward-check.1",
                "freshcrab-help-forward-check",
            ),
        ] {
            let page = fs::read_to_string(root.join("man").join(name)).unwrap();
            assert!(page.contains(needle), "page {name} misses {needle}");
        }
        let expected: HashSet<String> = [
            "freshcrab.1",
            "freshcrab-ui.1",
            "freshcrab-hygiene.1",
            "freshcrab-daemon.1",
            "freshcrab-status.1",
            "freshcrab-clear-backoff.1",
            "freshcrab-help.1",
            "freshcrab-decide.1",
            "freshcrab-record-verdict.1",
            "freshcrab-heartbeat.1",
            "freshcrab-event.1",
            "freshcrab-claim.1",
            "freshcrab-forward-check.1",
            "freshcrab-record-tokens.1",
            "freshcrab-help-hygiene.1",
            "freshcrab-help-daemon.1",
            "freshcrab-help-status.1",
            "freshcrab-help-clear-backoff.1",
            "freshcrab-help-help.1",
            "freshcrab-help-decide.1",
            "freshcrab-help-record-verdict.1",
            "freshcrab-help-heartbeat.1",
            "freshcrab-help-event.1",
            "freshcrab-help-claim.1",
            "freshcrab-help-forward-check.1",
            "freshcrab-help-record-tokens.1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_man_cross_references_resolve(&root.join("man"), &expected);
        write_file(&root.join("man"), "freshcrab-old.1");
        write_file(&root.join("completions"), "freshcrab.old.bash");
        run(root.clone()).unwrap();
        assert!(!root.join("man").join("freshcrab-old.1").exists());
        assert!(!root.join("completions").join("freshcrab.old.bash").exists());
        assert_eq!(fs::read_dir(root.join("man")).unwrap().count(), 26);
        assert_eq!(fs::read_dir(root.join("completions")).unwrap().count(), 6);
    }

    #[test]
    fn zsh_fix_renders_each_value_name_once_for_a_three_value_option() {
        let mut cmd = clap::Command::new("freshcrab").arg(
            clap::Arg::new("review-decide")
                .long("review-decide")
                .value_names(["INSTANCE", "REF", "DECISION"])
                .num_args(3)
                .action(clap::ArgAction::Set),
        );
        cmd.build();
        let mut rendered = Vec::new();
        clap_complete::generate(
            clap_complete::Shell::Zsh,
            &mut cmd,
            "freshcrab",
            &mut rendered,
        );
        let text = String::from_utf8(rendered).unwrap();
        // Pins the clap_complete 4.6.12 shape this workaround corrects:
        // if a clap_complete upgrade renders the names itself, this
        // assertion fails and the workaround in `run` can be dropped.
        assert!(
            text.contains(":INSTANCE:_default:INSTANCE:_default:INSTANCE:_default"),
            "generator no longer repeats the first value name: {text}"
        );
        let fixed = fix_zsh_repeated_value_names(&cmd, &text);
        assert!(
            fixed.contains(":INSTANCE:_default:REF:_default:DECISION:_default"),
            "fixed output lacks one spec per value name: {fixed}"
        );
        assert!(
            !fixed.contains(":INSTANCE:_default:INSTANCE:_default"),
            "fixed output still repeats a value name: {fixed}"
        );
    }

    #[test]
    fn zsh_fix_leaves_an_already_correct_spec_untouched() {
        let mut cmd = clap::Command::new("freshcrab").arg(
            clap::Arg::new("review-decide")
                .long("review-decide")
                .value_names(["INSTANCE", "REF", "DECISION"])
                .num_args(3)
                .action(clap::ArgAction::Set),
        );
        cmd.build();
        let already =
            "'--review-decide=[decide]:INSTANCE:_default:REF:_default:DECISION:_default' \\\n";
        assert_eq!(fix_zsh_repeated_value_names(&cmd, already), already);
    }

    #[test]
    fn zsh_fix_leaves_a_short_tail_untouched() {
        let mut cmd = clap::Command::new("freshcrab").arg(
            clap::Arg::new("review-decide")
                .long("review-decide")
                .value_names(["INSTANCE", "REF", "DECISION"])
                .num_args(3)
                .action(clap::ArgAction::Set),
        );
        cmd.build();
        let short = "'--review-decide=[decide]:INSTANCE:_default:REF:_default' \\\n";
        assert_eq!(fix_zsh_repeated_value_names(&cmd, short), short);
    }

    #[test]
    fn zsh_fix_leaves_a_single_value_name_option_untouched() {
        let zsh = "'*--packages=[check only these packages]:pkg:_default' \\\n";
        assert_eq!(fix_zsh_repeated_value_names(&cli_command(), zsh), zsh);
    }

    #[test]
    fn run_writes_a_zsh_completion_with_one_spec_per_review_decide_value() {
        let tmp = freshcrab::test_support::test_tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        run(root.clone()).unwrap();
        let zsh = fs::read_to_string(root.join("completions").join("freshcrab.zsh")).unwrap();
        assert!(
            zsh.contains(":INSTANCE:_default:REF:_default:DECISION:_default"),
            "zsh completion lacks one spec per --review-decide value: {zsh}"
        );
        assert!(
            !zsh.contains(":INSTANCE:_default:INSTANCE:_default"),
            "zsh completion still repeats INSTANCE: {zsh}"
        );
    }
}
