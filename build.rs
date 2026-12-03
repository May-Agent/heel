//! Produces the `heel-shim` executable the library embeds.
//!
//! The `shim` feature gates everything here: without it the script does
//! nothing. With it, one file is written to `OUT_DIR`, the shim executable for
//! `TARGET`, which `src/ipc/shim.rs` includes with `include_bytes!`. It comes,
//! in this order, from
//!
//! 1. the shim's source, when this package is a checkout that contains
//!    `shim/` (a prebuilt executable would not match that source);
//! 2. the prebuilt executable of exactly the shim version this package depends
//!    on, published as an asset of the shim's GitHub release;
//! 3. `cargo install` of that version, when the target has no prebuilt or the
//!    download failed.
//!
//! The download is a `curl` subprocess rather than an HTTP client: this
//! package's dependency tree has no TLS stack, and adding one would compile it
//! in every consumer's build.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the shim's release assets are published.
const RELEASE_DOWNLOAD_URL: &str = "https://github.com/May-Agent/heel/releases/download";

/// The longest `curl` may spend on the whole transfer, in seconds: the
/// executable is a few megabytes, so this allows a slow link while still
/// failing a stalled connection.
const FETCH_TIME_LIMIT_SECONDS: &str = "120";

/// Name of the file written to `OUT_DIR`.
const OUTPUT_NAME: &str = "heel-shim";

/// Name of the persistent in-sandbox Unix runner written to `OUT_DIR`.
const RUNNER_OUTPUT_NAME: &str = "heel-unix-runner";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DOCS_RS");
    println!("cargo::rustc-check-cfg=cfg(heel_static_unix_runner)");
    println!("cargo::rustc-check-cfg=cfg(heel_static_shim)");

    let out_dir = PathBuf::from(required_env("OUT_DIR"));
    let manifest_dir = PathBuf::from(required_env("CARGO_MANIFEST_DIR"));
    let target = required_env("TARGET");
    let target_os = required_env("CARGO_CFG_TARGET_OS");

    if matches!(target_os.as_str(), "macos" | "linux") {
        build_unix_runner(&manifest_dir, &out_dir, &target);
    }

    if std::env::var_os("CARGO_FEATURE_SHIM").is_none() {
        return;
    }

    let output = out_dir.join(OUTPUT_NAME);
    if std::env::var_os("DOCS_RS").is_some() {
        // Nothing runs on docs.rs and its sandbox has no network.
        std::fs::write(&output, []).expect("writes the placeholder shim");
        return;
    }

    let windows = target_os == "windows";
    let executable = if windows {
        format!("{OUTPUT_NAME}.exe")
    } else {
        OUTPUT_NAME.to_owned()
    };

    let (built, static_shim) = if manifest_dir.join("shim/Cargo.toml").is_file() {
        build_checkout(&manifest_dir, &out_dir, &target, &executable)
            .unwrap_or_else(|error| panic!("building the shim from this checkout failed: {error}"))
    } else {
        fetch_or_install(&out_dir, &target, &executable)
    };
    std::fs::copy(&built, &output)
        .unwrap_or_else(|error| panic!("copying {} failed: {error}", built.display()));
    if static_shim {
        println!("cargo::rustc-cfg=heel_static_shim");
    }
}

/// Static musl target corresponding to a Linux build target, when one exists.
fn linux_musl_target(target: &str) -> Option<&'static str> {
    match target {
        "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => {
            Some("x86_64-unknown-linux-musl")
        }
        "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => {
            Some("aarch64-unknown-linux-musl")
        }
        _ => None,
    }
}

/// Whether `rustc` has the standard library installed for `target`.
fn has_target_std(rustc: &str, target: &str) -> bool {
    let Ok(output) = Command::new(rustc)
        .args(["--print", "target-libdir", "--target", target])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let libdir = String::from_utf8_lossy(&output.stdout);
    let Ok(entries) = std::fs::read_dir(Path::new(libdir.trim())) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        name.starts_with("libstd-") && name.ends_with(".rlib")
    })
}

/// Choose the build target and static-CRT mode for an embedded helper binary.
///
/// On Linux (`x86_64` and `aarch64`), prefer a statically linked musl binary so
/// embedded helpers carry no host glibc symbol-version dependency (such as
/// `GLIBC_2.39` from newer build hosts) when executed on older Linux systems.
fn static_linux_target<'a>(rustc: &str, target: &'a str, artifact: &str) -> (&'a str, bool) {
    match linux_musl_target(target) {
        Some(musl_target) if musl_target == target => (musl_target, true),
        Some(musl_target) if has_target_std(rustc, musl_target) => (musl_target, true),
        Some(musl_target) => {
            println!(
                "cargo::warning=target {musl_target} is not installed; building \
                 {artifact} for {target} instead (install with \
                 `rustup target add {musl_target}` for a static glibc-independent binary)"
            );
            (target, false)
        }
        None => (target, target.ends_with("-musl")),
    }
}

/// Compile the standalone zero-dependency Unix sandbox runner with `RUSTC`.
fn build_unix_runner(manifest_dir: &Path, out_dir: &Path, target: &str) {
    let source = manifest_dir.join("src/platform/runner_bin.rs");
    println!("cargo::rerun-if-changed={}", source.display());
    let output = out_dir.join(RUNNER_OUTPUT_NAME);
    if std::env::var_os("DOCS_RS").is_some() {
        std::fs::write(&output, []).expect("writes the placeholder unix runner");
        return;
    }

    let rustc_bin = required_env("RUSTC");
    let (runner_target, static_crt) = static_linux_target(&rustc_bin, target, RUNNER_OUTPUT_NAME);

    let linker_env = format!(
        "CARGO_TARGET_{}_LINKER",
        runner_target.to_ascii_uppercase().replace('-', "_")
    );
    println!("cargo::rerun-if-env-changed={linker_env}");

    let mut rustc = Command::new(&rustc_bin);
    rustc
        .args([
            "--edition=2024",
            "-O",
            "-D",
            "warnings",
            "--crate-name",
            "heel_unix_runner",
        ])
        .arg("--target")
        .arg(runner_target);
    if static_crt {
        rustc.args(["-C", "target-feature=+crt-static"]);
    }
    if let Ok(linker) = std::env::var(&linker_env)
        && !linker.is_empty()
    {
        rustc.arg("-C").arg(format!("linker={linker}"));
    }
    rustc.arg(&source).arg("-o").arg(&output);
    run(rustc).unwrap_or_else(|error| {
        panic!("building the unix sandbox runner for {runner_target} failed: {error}")
    });
    if static_crt {
        println!("cargo::rustc-cfg=heel_static_unix_runner");
    }
}

/// Build the shim from the source beside this package.
fn build_checkout(
    manifest_dir: &Path,
    out_dir: &Path,
    target: &str,
    executable: &str,
) -> Result<(PathBuf, bool), String> {
    let shim_dir = manifest_dir.join("shim");
    println!(
        "cargo::rerun-if-changed={}",
        shim_dir.join("Cargo.toml").display()
    );
    println!("cargo::rerun-if-changed={}", shim_dir.join("src").display());
    println!(
        "cargo::rerun-if-changed={}",
        manifest_dir.join("Cargo.lock").display()
    );

    let rustc_bin = required_env("RUSTC");
    let (shim_target, static_crt) = static_linux_target(&rustc_bin, target, OUTPUT_NAME);

    let target_dir = out_dir.join("shim-build");
    let release = required_env("PROFILE") == "release";
    let mut cargo = cargo();
    cargo
        .arg("build")
        .arg("--manifest-path")
        .arg(shim_dir.join("Cargo.toml"))
        .args(["--bin", OUTPUT_NAME, "--locked", "--target", shim_target])
        .arg("--target-dir")
        .arg(&target_dir)
        // Override any global `build.build-dir` so this nested Cargo does not
        // deadlock on the outer workspace's build-dir lock.
        .env("CARGO_BUILD_BUILD_DIR", &target_dir);
    apply_static_crt_flag(&mut cargo, shim_target, static_crt);
    if release {
        cargo.arg("--release");
    }
    run(cargo)?;
    Ok((
        target_dir
            .join(shim_target)
            .join(if release { "release" } else { "debug" })
            .join(executable),
        static_crt,
    ))
}

/// Download the prebuilt executable, or build the published crate when there
/// is none for `target` or the download fails.
fn fetch_or_install(out_dir: &Path, target: &str, executable: &str) -> (PathBuf, bool) {
    let fetch_error = match fetch(out_dir, target, executable) {
        Ok(res) => return res,
        Err(error) => error,
    };
    // Keep the warning free of raw `curl` stderr (which contains `error: 404`
    // when a sibling `heel-shim` release has not uploaded its assets yet and
    // trips release-plz's `cargo publish` stderr scan); the full `fetch_error`
    // is still reported below if `cargo install` also fails.
    println!(
        "cargo::warning=no prebuilt heel-shim {version} for {target}; \
         building it with cargo install",
        version = heel_shim::VERSION,
    );
    match install(out_dir, target, executable) {
        Ok(res) => res,
        Err(install_error) => panic!(
            "no heel-shim {version} executable for {target}\n\
             fetching the prebuilt executable failed: {fetch_error}\n\
             building it with cargo install failed: {install_error}",
            version = heel_shim::VERSION,
        ),
    }
}

/// The release asset target a prebuilt executable exists for, if any.
///
/// Linux prebuilts are static musl builds, so they serve the gnu and musl
/// targets of their architecture alike.
fn prebuilt_target(target: &str) -> Option<&'static str> {
    match target {
        "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => {
            Some("x86_64-unknown-linux-musl")
        }
        "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => {
            Some("aarch64-unknown-linux-musl")
        }
        "aarch64-apple-darwin" => Some("aarch64-apple-darwin"),
        "x86_64-pc-windows-msvc" => Some("x86_64-pc-windows-msvc"),
        "aarch64-pc-windows-msvc" => Some("aarch64-pc-windows-msvc"),
        _ => None,
    }
}

/// Download the prebuilt executable of this shim version.
fn fetch(out_dir: &Path, target: &str, executable: &str) -> Result<(PathBuf, bool), String> {
    let asset_target = prebuilt_target(target)
        .ok_or_else(|| format!("the release publishes no executable for {target}"))?;
    let suffix = executable.strip_prefix(OUTPUT_NAME).unwrap_or_default();
    let url = format!(
        "{RELEASE_DOWNLOAD_URL}/shim/v{version}/{OUTPUT_NAME}-{asset_target}{suffix}",
        version = heel_shim::VERSION,
    );
    let downloaded = out_dir.join("shim-download").join(executable);
    std::fs::create_dir_all(downloaded.parent().expect("a file has a parent"))
        .map_err(|error| error.to_string())?;
    let mut curl = Command::new("curl");
    curl.args([
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        FETCH_TIME_LIMIT_SECONDS,
        "--output",
    ])
    .arg(&downloaded)
    .arg(&url);
    run(curl).map_err(|error| format!("fetching {url}: {error}"))?;
    let size = std::fs::metadata(&downloaded)
        .map_err(|error| error.to_string())?
        .len();
    if size == 0 {
        return Err(format!("{url} is empty"));
    }
    Ok((downloaded, asset_target.ends_with("-musl")))
}

/// Build the published crate of this shim version.
fn install(out_dir: &Path, target: &str, executable: &str) -> Result<(PathBuf, bool), String> {
    let rustc_bin = required_env("RUSTC");
    let (shim_target, static_crt) = static_linux_target(&rustc_bin, target, OUTPUT_NAME);

    let root = out_dir.join("shim-install");
    let install_build_dir = out_dir.join("shim-install-build");
    let mut cargo = cargo();
    cargo
        .arg("install")
        .arg(OUTPUT_NAME)
        .arg("--version")
        .arg(format!("={}", heel_shim::VERSION))
        .args(["--locked", "--bin", OUTPUT_NAME, "--target", shim_target])
        .arg("--root")
        .arg(&root)
        .arg("--target-dir")
        .arg(&install_build_dir)
        // Override any global `build.build-dir` so this nested Cargo does not
        // deadlock on the outer workspace's build-dir lock.
        .env("CARGO_BUILD_BUILD_DIR", &install_build_dir);
    apply_static_crt_flag(&mut cargo, shim_target, static_crt);
    run(cargo)?;
    Ok((root.join("bin").join(executable), static_crt))
}

/// Pass `-C target-feature=+crt-static` scoped strictly to `target` so host
/// proc-macros and build scripts compile with their default CRT.
fn apply_static_crt_flag(cargo: &mut Command, target: &str, static_crt: bool) {
    if !static_crt {
        return;
    }
    let key = format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        target.to_ascii_uppercase().replace('-', "_")
    );
    let value = match std::env::var(&key) {
        Ok(existing) if !existing.trim().is_empty() => {
            format!("{existing} -C target-feature=+crt-static")
        }
        _ => "-C target-feature=+crt-static".to_owned(),
    };
    cargo.env(key, value);
}

/// The cargo that runs this build, for a build of its own.
fn cargo() -> Command {
    let mut cargo = Command::new(required_env("CARGO"));
    // A lint wrapper or target-specific flags the outer build runs over this
    // package's crates must not leak into the embedded shim build, and the
    // outer build's `OUT_DIR` must not leak into nested Cargo invocations.
    cargo.env_remove("RUSTC_WORKSPACE_WRAPPER");
    cargo.env_remove("RUSTFLAGS");
    cargo.env_remove("CARGO_ENCODED_RUSTFLAGS");
    cargo.env_remove("OUT_DIR");
    cargo
}

/// Run `command`, naming its standard error when it fails.
fn run(mut command: Command) -> Result<(), String> {
    let output = command
        .output()
        .map_err(|error| format!("cannot run {:?}: {error}", command.get_program()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{:?} exited with {}: {}",
        command.get_program(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

/// A variable cargo always sets for a build script.
fn required_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("cargo did not set {name}"))
}
