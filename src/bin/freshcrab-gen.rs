//! Generator for man pages and shell completions.
//!
//! Built only with `--features gen`; it shares the clap `Command` definition
//! with the shipped binary (see [`freshcrab::cli::cli_command`]) so the two can
//! never drift. Output is written under `{man,completions}` at the repo root
//! and is checked in; CI fails if a clap change leaves the committed assets
//! stale (the assets-drift job).
//!
//! Layout: one man page (`freshcrab.1`) — the CLI is a single command with
//! no subcommands, so there is nothing to walk. When subcommands land,
//! this grows a leaf walk like geectl's. Completions cover bash, zsh,
//! and fish only. Regeneration prunes stale pages: a `freshcrab*.1` file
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
use freshcrab::cli::cli_command;

/// Render one man page. The file name is derived from the title here, so
/// the call site never re-derives it: the page is `freshcrab.1`.
fn render_man(man_dir: &Path, cmd: clap::Command, title: &str) -> Result<(), Box<dyn Error>> {
    let mut rendered = Vec::new();
    clap_mangen::Man::new(cmd)
        .title(title)
        .section("1")
        .render(&mut rendered)?;
    let page = String::from_utf8(rendered)?;
    fs::write(man_dir.join(format!("{title}.1")), page)?;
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
    let cmd = cli_command();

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
    render_man(&man_dir, cmd.clone(), "freshcrab")?;
    let page_count = 1;
    let mut expected: HashSet<String> = HashSet::with_capacity(page_count);
    expected.insert("freshcrab.1".to_string());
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
    let expected_completions: HashSet<String> =
        ["freshcrab.bash", "freshcrab.zsh", "freshcrab.fish"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    prune_stale_completions(&completions_dir, &expected_completions)?;

    println!(
        "wrote {page_count} man page and 3 completions under {}",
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
        let tmp = tempfile::tempdir().unwrap();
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
        let tmp = tempfile::tempdir().unwrap();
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
        let tmp = tempfile::tempdir().unwrap();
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
        let tmp = tempfile::tempdir().unwrap();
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
    fn render_man_writes_a_page_named_after_the_title() {
        let tmp = tempfile::tempdir().unwrap();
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
        let tmp = tempfile::tempdir().unwrap();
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

    #[test]
    fn run_writes_one_page_and_three_completions_and_prunes_orphans_on_a_second_run() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        run(root.clone()).unwrap();
        assert_eq!(fs::read_dir(root.join("man")).unwrap().count(), 1);
        assert_eq!(fs::read_dir(root.join("completions")).unwrap().count(), 3);
        write_file(&root.join("man"), "freshcrab-old.1");
        write_file(&root.join("completions"), "freshcrab.old.bash");
        run(root.clone()).unwrap();
        assert!(!root.join("man").join("freshcrab-old.1").exists());
        assert!(!root.join("completions").join("freshcrab.old.bash").exists());
        assert_eq!(fs::read_dir(root.join("man")).unwrap().count(), 1);
        assert_eq!(fs::read_dir(root.join("completions")).unwrap().count(), 3);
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
        let tmp = tempfile::tempdir().unwrap();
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
