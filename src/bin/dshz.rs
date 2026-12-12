//! DSHZ command line tool.

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use dshz::{create_archive, create_archive_stream, repair, Archive, CreateOptions, TestStats};

#[derive(Parser)]
#[command(name = "dshz", version, about = "DSHZ archive tool — Deepseek Strata Hang Zip")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an archive (zstd-compressed, optionally encrypted / split / protected)
    Create(CreateArgs),
    /// Extract an archive
    Extract(ExtractArgs),
    /// List archive contents
    List(ListArgs),
    /// Verify archive integrity
    Test(TestArgs),
    /// Repair a damaged archive (uses recovery records / recovery volumes)
    Repair(RepairArgs),
    /// Show archive structure information
    Info(InfoArgs),
}

#[derive(ValueEnum, Clone, Copy)]
enum MethodArg {
    Store,
    Zstd,
}

#[derive(clap::Args)]
struct CreateArgs {
    /// Output archive (name.dshz); "-" for stdout (requires --stream)
    archive: String,
    /// Input files or directories
    paths: Vec<String>,
    #[arg(short, long, value_enum, default_value = "zstd")]
    method: MethodArg,
    /// zstd level 1..22
    #[arg(long, default_value_t = dshz::DEFAULT_LEVEL)]
    level: u8,
    /// Password; "-p" without value prompts twice (or use $DSHZ_PASSWORD)
    #[arg(short = 'p', long = "password", num_args = 0..=1, default_missing_value = "-")]
    password: Option<String>,
    /// Keep file names visible in listings
    #[arg(long)]
    no_encrypt_names: bool,
    /// Split into volumes of this size (e.g. 100M, 2G); 0 = single volume
    #[arg(short = 'v', long = "volume-size", default_value = "0")]
    volume_size: String,
    /// Recovery record percentage 1..100 (RAR-style -rr)
    #[arg(long, default_value_t = 0)]
    rr: u8,
    /// Number of recovery volumes (RAR-style -rv)
    #[arg(long, default_value_t = 0)]
    rv: u8,
    /// Stream mode (no volume split, no recovery; use with pipes / tar)
    #[arg(long)]
    stream: bool,
    /// Compression block size, power of two from 1M to 64M
    #[arg(long, default_value = "4M")]
    block: String,
}

#[derive(clap::Args)]
struct ExtractArgs {
    archive: String,
    /// Destination directory (default: current directory)
    dest: Option<String>,
    #[arg(short = 'p', long = "password", num_args = 0..=1, default_missing_value = "-")]
    password: Option<String>,
    /// Do not restore mtime / permissions
    #[arg(long)]
    no_meta: bool,
    /// Write file data to stdout (tar-like; pipe to `tar -x` for tar.dshz)
    #[arg(long)]
    stdout: bool,
}

#[derive(clap::Args)]
struct ListArgs {
    archive: String,
    #[arg(short = 'p', long = "password", num_args = 0..=1, default_missing_value = "-")]
    password: Option<String>,
    #[arg(short = 'v', long)]
    verbose: bool,
}

#[derive(clap::Args)]
struct TestArgs {
    archive: String,
    #[arg(short = 'p', long = "password", num_args = 0..=1, default_missing_value = "-")]
    password: Option<String>,
}

#[derive(clap::Args)]
struct RepairArgs {
    archive: String,
}

#[derive(clap::Args)]
struct InfoArgs {
    archive: String,
    #[arg(short = 'p', long = "password", num_args = 0..=1, default_missing_value = "-")]
    password: Option<String>,
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size");
    }
    let (num, mult) = match s.as_bytes().last().copied().unwrap() {
        b'k' | b'K' => (&s[..s.len() - 1], 1u64 << 10),
        b'm' | b'M' => (&s[..s.len() - 1], 1u64 << 20),
        b'g' | b'G' => (&s[..s.len() - 1], 1u64 << 30),
        b't' | b'T' => (&s[..s.len() - 1], 1u64 << 40),
        c if c.is_ascii_digit() => (s, 1),
        _ => bail!("bad size {s}"),
    };
    let n: u64 = num.parse().context("bad size")?;
    Ok(n * mult)
}

fn block_exp_of(s: &str) -> Result<u8> {
    let b = parse_size(s)?;
    if b < (1 << 20) || b > (1 << 26) || !b.is_power_of_two() {
        bail!("block size must be a power of two between 1M and 64M");
    }
    Ok(b.trailing_zeros() as u8 - 20)
}

fn resolve_password(arg: Option<String>) -> Result<Option<String>> {
    if let Some(pw) = arg {
        if pw != "-" {
            return Ok(Some(pw));
        }
        let pw = rpassword::prompt_password("Password: ")?;
        let again = rpassword::prompt_password("Confirm password: ")?;
        if pw != again {
            bail!("passwords differ");
        }
        return Ok(Some(pw));
    }
    if let Ok(pw) = std::env::var("DSHZ_PASSWORD") {
        if !pw.is_empty() {
            return Ok(Some(pw));
        }
    }
    Ok(None)
}

fn human(n: u64) -> String {
    if n >= 1 << 30 {
        format!("{:.2} GiB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.2} MiB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.2} KiB", n as f64 / (1u64 << 10) as f64)
    } else {
        format!("{n} B")
    }
}

fn method_name(m: u8) -> &'static str {
    match m {
        dshz::METHOD_ZSTD => "zstd",
        dshz::METHOD_STORE => "store",
        _ => "?",
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Create(args) => {
            let vol = parse_size(&args.volume_size)?;
            if vol > 0 && !args.archive.ends_with(".dshz") {
                bail!(
                    "multi-volume archives must end in .dshz (got {})",
                    args.archive
                );
            }
            let opts = CreateOptions {
                method: match args.method {
                    MethodArg::Store => dshz::METHOD_STORE,
                    MethodArg::Zstd => dshz::METHOD_ZSTD,
                },
                level: args.level,
                password: resolve_password(args.password)?,
                encrypt_names: !args.no_encrypt_names,
                volume_size: vol,
                recovery_pct: args.rr,
                recovery_vols: args.rv,
                stream: args.stream,
                block_exp: block_exp_of(&args.block)?,
            };
            let inputs: Vec<PathBuf> = args.paths.iter().map(PathBuf::from).collect();
            if inputs.is_empty() {
                bail!("no input paths");
            }
            if args.archive == "-" {
                let mut out = io::stdout();
                let stats = create_archive_stream(&mut out, &inputs, &opts, &mut |m| eprintln!("{m}"))?;
                eprintln!(
                    "stream: {} entries, {} -> {}",
                    stats.entries,
                    human(stats.raw_size),
                    human(stats.stored_size)
                );
            } else {
                let stats =
                    create_archive(&inputs, Path::new(&args.archive), &opts, &mut |m| eprintln!("{m}"))?;
                if stats.volume_paths.len() > 1 {
                    println!(
                        "volumes: {}",
                        stats
                            .volume_paths
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if !stats.recovery_paths.is_empty() {
                    println!(
                        "recovery volumes: {}",
                        stats
                            .recovery_paths
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                println!(
                    "{} entries ({} dirs, {} links), {} -> {} ({:.1}%){}",
                    stats.entries,
                    stats.dirs,
                    stats.symlinks,
                    human(stats.raw_size),
                    human(stats.stored_size),
                    stats.stored_size as f64 / stats.raw_size.max(1) as f64 * 100.0,
                    if stats.ecc_size > 0 {
                        format!(", ecc {}", human(stats.ecc_size))
                    } else {
                        String::new()
                    }
                );
            }
        }
        Cmd::Extract(args) => {
            let pw = resolve_password(args.password)?;
            let mut ar = Archive::open(Path::new(&args.archive), pw.as_deref())?;
            if args.stdout {
                let mut out = io::stdout();
                ar.extract_stream(&mut out)?;
            } else {
                let dest = args
                    .dest
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                ar.extract(&dest, None, !args.no_meta, &mut |m| eprintln!("{m}"))?;
            }
        }
        Cmd::List(args) => {
            let pw = resolve_password(args.password)?;
            let ar = Archive::open(Path::new(&args.archive), pw.as_deref())?;
            if ar.cd_locked {
                println!("(central directory encrypted — provide the password to list entries)");
                return Ok(());
            }
            let mut raw = 0u64;
            let mut stored = 0u64;
            for e in &ar.entries {
                raw += e.raw_size;
                stored += e.stored_size;
                let kind = if e.is_dir() {
                    "/"
                } else if e.is_symlink() {
                    " →"
                } else {
                    ""
                };
                if args.verbose {
                    let ratio = if e.raw_size > 0 {
                        e.stored_size as f64 / e.raw_size as f64 * 100.0
                    } else {
                        0.0
                    };
                    println!(
                        "{:>10} {:>10} {:>6} {:>6.1}%  {}{}",
                        human(e.raw_size),
                        human(e.stored_size),
                        method_name(e.method),
                        ratio,
                        e.path,
                        kind
                    );
                } else {
                    println!("{}{}", e.path, kind);
                }
            }
            println!(
                "{} entries, {} -> {}",
                ar.entries.len(),
                human(raw),
                human(stored)
            );
        }
        Cmd::Test(args) => {
            let pw = resolve_password(args.password)?;
            let mut ar = Archive::open(Path::new(&args.archive), pw.as_deref())?;
            let stats: TestStats = ar.test(&mut |m| eprintln!("{m}"))?;
            if stats.bad_volumes.is_empty() {
                println!(
                    "OK: {} entries verified, {} of data",
                    stats.entries,
                    human(stats.bytes)
                );
            } else {
                println!("FAILED: bad volumes {:?}", stats.bad_volumes);
                std::process::exit(1);
            }
        }
        Cmd::Repair(args) => {
            let stats = repair(Path::new(&args.archive), &mut |m| eprintln!("{m}"))?;
            if stats.volumes_rebuilt > 0 {
                println!("rebuilt {} volume(s)", stats.volumes_rebuilt);
            }
            if stats.ecc_used {
                println!("recovery record fixed {} byte(s)", stats.ecc_bytes_fixed);
            }
            if stats.bad_ranges.is_empty() && stats.volumes_rebuilt == 0 {
                println!("no damage detected");
            } else if !stats.ecc_used && stats.volumes_rebuilt == 0 {
                println!(
                    "damage detected ({} range(s)) but not repairable with available recovery data",
                    stats.bad_ranges.len()
                );
                std::process::exit(1);
            }
        }
        Cmd::Info(args) => {
            let pw = resolve_password(args.password)?;
            let ar = Archive::open(Path::new(&args.archive), pw.as_deref())?;
            let sh = &ar.stream_header;
            println!("format:      DSHZ v{}", dshz::FORMAT_VERSION);
            println!("method:      {} level {}", method_name(sh.method), sh.level);
            println!("block:       {}", human(dshz::block_size(sh.block_exp)));
            println!(
                "encrypted:   {} (names: {})",
                if sh.kdf != dshz::KDF_NONE { "yes" } else { "no" },
                if sh.names_encrypted() { "yes" } else { "no" }
            );
            println!(
                "stream mode: {}",
                if sh.stream_mode() { "yes" } else { "no" }
            );
            println!(
                "recovery:    rr {}%  rv {}",
                sh.recovery_pct, sh.recovery_vols
            );
            println!(
                "volumes:     {} data, {} recovery",
                ar.set.data.len(),
                ar.set.recovery.len()
            );
            println!("stream size: {}", human(ar.total_stream_len));
            if ar.cd_locked {
                println!("entries:     (encrypted)");
            } else {
                println!("entries:     {}", ar.entries.len());
            }
            println!("uuid:        {}", hex(&sh.archive_uuid));
        }
    }
    Ok(())
}
