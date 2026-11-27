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
        let mut file = fs::File::create(&path)?;
        clap_complete::generate(shell, &mut comp_cmd, "freshcrab", &mut file);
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
}
