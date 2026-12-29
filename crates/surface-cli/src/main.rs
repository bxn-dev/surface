mod lookup;
mod tui;

use std::fmt;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use clap_complete::Shell;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use surface_core::{
    IntelligenceObservation, ScanConfiguration, ScanProgress, ScanReport, ScanSelection, ScanStage,
    ScanStatus, Severity, SkippedCheck, analyze_bgp_routes, analyze_certificate_transparency,
    analyze_intelligence, analyze_network_registrations, analyze_related_domains, finalize_report,
    normalize_target, parse_bundle, parse_ports, parse_udp_ports,
    run_scan_selected_until_with_progress_deferred,
};
use surface_report::{
    decode_key, diff_reports, render_cyclonedx, render_diff_html, render_diff_json,
    render_diff_terminal, render_html, render_json, render_sarif, render_terminal, sign_bytes,
    verify_bytes,
};
use surface_storage::{
    HistoryFilter, RetentionPolicy, Storage, backup_database, restore_database, verify_database,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

// Rust guideline compliant 2026-02-21

const AUTHORIZED_USE_NOTICE: &str =
    "Use Surface only on systems you own or are explicitly authorized to assess.";
const EXIT_INVALID_INPUT: u8 = 1;
const EXIT_HIGH_FINDINGS: u8 = 2;
const EXIT_SCAN_FAILED: u8 = 3;

/// Inspect a domain, URL or IP. Run without a target to open the prompt.
#[derive(Debug, Parser)]
#[command(name = "surface", version, propagate_version = true, args_conflicts_with_subcommands = true, after_help = AUTHORIZED_USE_NOTICE)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    lookup: lookup::Options,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(flatten)]
    Lookup(lookup::Command),
    /// Browses a saved JSON report offline.
    View { report: PathBuf },
    /// Runs an authorized external exposure assessment.
    Scan(ScanArgs),
    /// Compares two report files or persisted scans.
    Diff(DiffArgs),
    /// Lists, retrieves, deletes, or prunes persisted scans.
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    /// Signs or verifies exact report bytes.
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    /// Backs up, verifies, or restores a Surface database.
    Database {
        #[command(subcommand)]
        command: DatabaseCommand,
    },
    /// Prints the Surface version.
    Version,
    /// Generates a shell-completion script on stdout.
    Completion {
        /// Shell receiving the completion script.
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent CLI flags map directly to user choices"
)]
struct ScanArgs {
    /// Domain, hostname, HTTP(S) URL, or IP address to assess.
    target: String,
    /// TCP preset (`common` or `all`), comma-separated ports, or ranges.
    #[arg(long, default_value = "common")]
    ports: String,
    /// UDP preset (`common` or `all`), comma-separated ports, or ranges.
    #[arg(long, default_value = "common")]
    udp_ports: String,
    /// Maximum simultaneous network probes.
    #[arg(long, default_value_t = 64)]
    concurrency: usize,
    /// Per-connection timeout, such as 1500ms or 2s.
    #[arg(long, default_value = "1500ms", value_parser = parse_duration)]
    connect_timeout: Duration,
    /// Per-request timeout, such as 5s.
    #[arg(long, default_value = "5s", value_parser = parse_duration)]
    request_timeout: Duration,
    /// Whole-scan timeout, such as 5m.
    #[arg(long, default_value = "5m", value_parser = parse_duration)]
    global_timeout: Duration,
    /// Writes additional reports; format is inferred from each filename.
    #[arg(short = 'o', long)]
    output: Vec<PathBuf>,
    /// Browses the finished report in a terminal, without changing file output.
    #[arg(long)]
    tui: bool,
    /// Enables diagnostic logging in later scanning phases.
    #[arg(long, conflicts_with = "quiet")]
    verbose: bool,
    /// Suppresses non-report diagnostics.
    #[arg(long, conflicts_with = "verbose")]
    quiet: bool,
    /// Restricts future address discovery to IPv4.
    #[arg(long, conflicts_with = "ipv6_only")]
    ipv4_only: bool,
    /// Restricts future address discovery to IPv6.
    #[arg(long, conflicts_with = "ipv4_only")]
    ipv6_only: bool,
    /// `SQLite` database path used when persistence is enabled.
    #[arg(long, requires = "persist")]
    database: Option<PathBuf>,
    /// Persists the complete immutable report after scanning.
    #[arg(long)]
    persist: bool,
    /// Passively observes an explicitly supplied child subdomain (repeatable).
    #[arg(long = "subdomain")]
    subdomains: Vec<String>,
    /// Queries an explicitly supplied DKIM selector (repeatable).
    #[arg(long = "dkim-selector")]
    dkim_selectors: Vec<String>,
    /// Optional bounded offline network/CVE intelligence bundle.
    #[arg(long)]
    intelligence_bundle: Option<PathBuf>,
    /// Restricts the default full scan to selected groups (repeatable or comma-separated).
    #[arg(long, value_enum, value_delimiter = ',')]
    only: Vec<ScanPart>,
}

#[derive(Debug, clap::Args)]
struct DiffArgs {
    /// Earlier report file or scan identifier.
    old: String,
    /// Later report file or scan identifier.
    new: String,
    /// Loads both arguments as scan identifiers from this `SQLite` database.
    #[arg(long)]
    database: Option<PathBuf>,
    /// Writes additional diffs; format is inferred from each filename.
    #[arg(short = 'o', long)]
    output: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum ReportCommand {
    /// Creates a detached Ed25519 signature.
    Sign {
        report: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        signature: PathBuf,
    },
    /// Verifies a detached Ed25519 signature.
    Verify {
        report: PathBuf,
        #[arg(long)]
        signature: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum DatabaseCommand {
    /// Creates an integrity-checked online backup.
    Backup {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Runs integrity and schema checks.
    Verify {
        #[arg(long)]
        database: PathBuf,
    },
    /// Atomically restores a verified backup while no process uses the database.
    Restore {
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum HistoryCommand {
    /// Lists persisted scans newest first.
    List {
        /// `SQLite` database path.
        #[arg(long)]
        database: PathBuf,
        /// Exact normalized target filter.
        #[arg(long)]
        target: Option<String>,
        /// Exact scan status filter.
        #[arg(long)]
        status: Option<String>,
        /// Minimum finding severity filter.
        #[arg(long, value_enum)]
        severity: Option<SeverityFilter>,
        /// Include scans started at or after this Unix timestamp.
        #[arg(long)]
        started_after: Option<i64>,
        /// Include scans started at or before this Unix timestamp.
        #[arg(long)]
        started_before: Option<i64>,
        /// Maximum records returned.
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// Zero-based record offset.
        #[arg(long, default_value_t = 0)]
        offset: u32,
        /// Emits machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Shows one complete persisted report.
    Show {
        /// Persisted scan identifier.
        scan_id: Uuid,
        /// `SQLite` database path.
        #[arg(long)]
        database: PathBuf,
        /// Writes additional reports; format is inferred from each filename.
        #[arg(short = 'o', long)]
        output: Vec<PathBuf>,
    },
    /// Deletes one persisted report and dependent metadata.
    Delete {
        /// Persisted scan identifier.
        scan_id: Uuid,
        /// `SQLite` database path.
        #[arg(long)]
        database: PathBuf,
    },
    /// Applies retention to persisted reports.
    Prune {
        /// `SQLite` database path.
        #[arg(long)]
        database: PathBuf,
        /// Retains this many newest scans for each target.
        #[arg(long)]
        keep_last: Option<u32>,
        /// Deletes scans older than this duration, such as 180d.
        #[arg(long, value_parser = parse_retention_duration)]
        older_than: Option<time::Duration>,
        /// Preserves scans containing high or critical findings.
        #[arg(long)]
        preserve_high: bool,
        /// Reports candidates without deleting them.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityFilter {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityFilter> for Severity {
    fn from(value: SeverityFilter) -> Self {
        match value {
            SeverityFilter::Info => Self::Info,
            SeverityFilter::Low => Self::Low,
            SeverityFilter::Medium => Self::Medium,
            SeverityFilter::High => Self::High,
            SeverityFilter::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScanPart {
    Dns,
    Ports,
    Services,
    Http,
    Tls,
    Intelligence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportFormat {
    Json,
    Html,
    Sarif,
    CyclonedxJson,
}

#[derive(Debug)]
struct AppError {
    message: String,
    exit_code: u8,
}

impl AppError {
    fn new(message: impl Into<String>, exit_code: u8) -> Self {
        Self {
            message: message.into(),
            exit_code,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let informational = matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            );
            let _ = error.print();
            return ExitCode::from(if informational { 0 } else { EXIT_INVALID_INPUT });
        }
    };

    init_logging(cli.command.as_ref());
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "surface: {}",
                surface_report::clean_terminal(&error.message)
            );
            ExitCode::from(error.exit_code)
        }
    }
}

async fn run(cli: Cli) -> Result<(), AppError> {
    let Some(command) = cli.command else {
        return cli.lookup.run().await;
    };
    match command {
        Command::Lookup(command) => command.run().await,
        Command::View { report } => {
            let report = load_report_file(report).await?;
            if tui::available() {
                tui::view(&report).await
            } else {
                lookup::print_text(&surface_report::render_lookup_text(&report))
            }
        }
        Command::Scan(arguments) => run_scan_command(arguments).await,
        Command::Diff(arguments) => run_diff_command(arguments).await,
        Command::History { command } => run_history_command(command).await,
        Command::Report { command } => run_report_command(command).await,
        Command::Database { command } => run_database_command(command),
        Command::Version => {
            println!("surface {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Completion { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "surface", &mut io::stdout());
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "linear CLI orchestration preserves cancellation, intelligence, and output ordering"
)]
async fn run_scan_command(arguments: ScanArgs) -> Result<(), AppError> {
    let output_specs = build_output_specs(&arguments.output, OutputCommand::Scan)?;
    let scan_deadline = tokio::time::Instant::now() + arguments.global_timeout;
    let target = normalize_target(&arguments.target)
        .map_err(|error| AppError::new(error.to_string(), EXIT_INVALID_INPUT))?;
    let full_scan = arguments.only.is_empty();
    let intelligence_selected = full_scan || arguments.only.contains(&ScanPart::Intelligence);
    let selected_stages = arguments
        .only
        .iter()
        .filter_map(|part| match part {
            ScanPart::Dns | ScanPart::Intelligence => None,
            ScanPart::Ports => Some(ScanStage::Ports),
            ScanPart::Services => Some(ScanStage::Services),
            ScanPart::Http => Some(ScanStage::Http),
            ScanPart::Tls => Some(ScanStage::Tls),
        })
        .collect::<Vec<_>>();
    let selection = if full_scan {
        ScanSelection::all()
    } else {
        ScanSelection::only(&selected_stages)
    };
    let reverse_ns_api_key = intelligence_selected
        .then(|| std::env::var("SURFACE_WHOISXML_API_KEY").ok())
        .flatten()
        .filter(|value| !value.trim().is_empty());
    if target.explicit_ip.is_some_and(|ip| {
        (arguments.ipv4_only && ip.is_ipv6()) || (arguments.ipv6_only && ip.is_ipv4())
    }) {
        return Err(AppError::new(
            "explicit IP conflicts with the selected address family",
            EXIT_INVALID_INPUT,
        ));
    }
    if arguments.concurrency == 0 || arguments.concurrency > 4_096 {
        return Err(AppError::new(
            "concurrency must be between 1 and 4096",
            EXIT_INVALID_INPUT,
        ));
    }
    let ports = parse_ports(&arguments.ports)
        .map_err(|error| AppError::new(error.to_string(), EXIT_INVALID_INPUT))?;
    let udp_ports = parse_udp_ports(&arguments.udp_ports)
        .map_err(|error| AppError::new(error.to_string(), EXIT_INVALID_INPUT))?;
    let configuration = ScanConfiguration {
        ports: ports.as_slice().to_vec(),
        udp_ports: udp_ports.as_slice().to_vec(),
        concurrency: arguments.concurrency,
        connect_timeout_ms: duration_millis(arguments.connect_timeout)?,
        request_timeout_ms: duration_millis(arguments.request_timeout)?,
        global_timeout_ms: duration_millis(arguments.global_timeout)?,
        ipv4_only: arguments.ipv4_only,
        ipv6_only: arguments.ipv6_only,
        authorization_acknowledged: true,
    };
    let cancellation = CancellationToken::new();
    let signal_cancellation = cancellation.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_cancellation.cancel();
        }
    });
    let progress = progress_bar(arguments.quiet);
    let scan_progress = progress.clone();
    let mut report = run_scan_selected_until_with_progress_deferred(
        target,
        configuration,
        cancellation.clone(),
        selection,
        scan_deadline,
        move |event| match event {
            ScanProgress::Started(stage) => scan_progress.set_message(format!("{stage:?}")),
            ScanProgress::Completed {
                stage,
                observations,
            } => scan_progress.set_message(format!("{stage:?}: {observations}")),
        },
    )
    .await;
    progress.finish_and_clear();
    if intelligence_selected
        && (!arguments.subdomains.is_empty()
            || !arguments.dkim_selectors.is_empty()
            || arguments.intelligence_bundle.is_some())
    {
        let explicit_intelligence = tokio::select! {
            biased;
            () = cancellation.cancelled() => None,
            result = tokio::time::timeout_at(scan_deadline, async {
                let bundle = if let Some(path) = &arguments.intelligence_bundle {
                    let bytes = read_bounded(path, 16 * 1024 * 1024).await?;
                    Some(parse_bundle(&bytes).map_err(|error| {
                        AppError::new(error, EXIT_INVALID_INPUT)
                    })?)
                } else {
                    None
                };
                analyze_intelligence(
                    &report,
                    &arguments.subdomains,
                    &arguments.dkim_selectors,
                    bundle.as_ref(),
                    arguments.request_timeout,
                    scan_deadline,
                    &cancellation,
                )
                .await
                .map_err(|error| AppError::new(error, EXIT_INVALID_INPUT))
            }) => result.ok(),
        };
        if let Some(result) = explicit_intelligence {
            match result {
                Ok(observation) => {
                    if !observation.complete {
                        mark_intelligence_partial(&mut report);
                    }
                    report.intelligence = Some(observation);
                }
                Err(error) => {
                    signal_task.abort();
                    return Err(error);
                }
            }
        } else {
            mark_intelligence_stopped(
                &mut report,
                cancellation.is_cancelled(),
                &[
                    ("subdomain_dns", !arguments.subdomains.is_empty()),
                    ("dkim", !arguments.dkim_selectors.is_empty()),
                    (
                        "offline_network_metadata",
                        arguments.intelligence_bundle.is_some(),
                    ),
                    (
                        "offline_cve_correlation",
                        arguments.intelligence_bundle.is_some(),
                    ),
                ],
            );
        }
    }
    if intelligence_selected {
        analyze_network_registrations(
            &mut report,
            arguments.request_timeout,
            scan_deadline,
            &cancellation,
        )
        .await;
        analyze_bgp_routes(
            &mut report,
            arguments.request_timeout,
            scan_deadline,
            &cancellation,
        )
        .await;
    }
    let related_configured = reverse_ns_api_key.is_some();
    let ct_applicable = intelligence_selected && report.target.hostname.is_some();
    let certspotter_api_key = std::env::var("SURFACE_CERTSPOTTER_API_KEY")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let passive_results = if ct_applicable || related_configured {
        let passive_progress = progress_bar(arguments.quiet);
        passive_progress.set_message("Passive intelligence");
        let results = Some(tokio::join!(
            async {
                if ct_applicable {
                    Some(
                        analyze_certificate_transparency(
                            &report,
                            certspotter_api_key.as_deref(),
                            arguments.request_timeout,
                            scan_deadline,
                            &cancellation,
                        )
                        .await,
                    )
                } else {
                    None
                }
            },
            async {
                if let Some(api_key) = reverse_ns_api_key.as_deref() {
                    Some(
                        analyze_related_domains(
                            &report,
                            api_key,
                            arguments.request_timeout,
                            scan_deadline,
                            &cancellation,
                        )
                        .await,
                    )
                } else {
                    None
                }
            }
        ));
        passive_progress.finish_and_clear();
        results
    } else {
        Some((None, None))
    };
    if let Some((certificate_transparency, related_domains)) = passive_results {
        if let Some(result) = certificate_transparency {
            match result {
                Ok(observation) => {
                    let intelligence =
                        report
                            .intelligence
                            .get_or_insert_with(|| IntelligenceObservation {
                                complete: true,
                                ..IntelligenceObservation::default()
                            });
                    let complete = observation.complete;
                    intelligence.complete &= complete;
                    intelligence.certificate_transparency = Some(observation);
                    if !complete {
                        mark_intelligence_partial(&mut report);
                    }
                }
                Err(reason) => {
                    mark_intelligence_source_error(
                        &mut report,
                        "certificate_transparency",
                        &reason,
                    );
                }
            }
        }
        if let Some(result) = related_domains {
            match result {
                Ok(related) => {
                    let intelligence =
                        report
                            .intelligence
                            .get_or_insert_with(|| IntelligenceObservation {
                                complete: true,
                                ..IntelligenceObservation::default()
                            });
                    let complete = related.complete;
                    intelligence.complete &= complete;
                    intelligence.related_domains = Some(related);
                    if !complete {
                        mark_intelligence_partial(&mut report);
                    }
                }
                Err(reason) => {
                    mark_intelligence_source_error(&mut report, "related_domains", &reason);
                }
            }
        }
    } else {
        mark_intelligence_stopped(
            &mut report,
            cancellation.is_cancelled(),
            &[
                ("certificate_transparency", ct_applicable),
                ("related_domains", related_configured),
            ],
        );
    }
    if cancellation.is_cancelled() {
        report.status = ScanStatus::Interrupted;
        "scan interrupted".clone_into(&mut report.message);
    }
    if intelligence_selected && !ct_applicable {
        report.skipped_checks.push(SkippedCheck {
            check: "certificate_transparency".to_owned(),
            reason: "certificate transparency discovery requires a hostname target".to_owned(),
        });
    }
    record_intelligence_skips(
        &mut report,
        &arguments,
        intelligence_selected,
        related_configured,
    );
    finalize_report(&mut report, &cancellation, scan_deadline, |_| {});
    signal_task.abort();
    if arguments.persist {
        let database = arguments.database.as_ref().ok_or_else(|| {
            AppError::new("--database is required with --persist", EXIT_INVALID_INPUT)
        })?;
        let mut storage = open_storage(database)?;
        storage
            .persist_report(&report, "cli")
            .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?;
    }
    tracing::info!(
        name: "surface.scan.completed",
        scan_id = %report.scan_id,
        scan_status = ?report.status,
        finding_count = report.findings.len(),
        "scan completed"
    );
    let rendered_outputs = output_specs
        .iter()
        .map(|output| render_report(&report, output.format))
        .collect::<Result<Vec<_>, _>>()?;
    let default_html = if output_specs.is_empty() {
        Some(render_html(&report))
    } else {
        None
    };
    let browse = arguments.tui && tui::available();
    if !browse {
        print!("{}", render_terminal(&report));
    }
    if let Some(rendered) = default_html {
        let path = write_default_html_file(
            &safe_filename_component(&report.target.identity()),
            rendered,
        )
        .await?;
        if !arguments.quiet {
            eprintln!("HTML report: {}", path.display());
        }
    } else {
        for (output, rendered) in output_specs.iter().zip(rendered_outputs) {
            warn_unrecognized_extension(output);
            write_output_file(&output.path, rendered).await?;
        }
    }

    if browse {
        tui::view(&report).await?;
    }
    if let Some(error) = report_exit_error(&report) {
        return Err(error);
    }
    Ok(())
}

async fn run_report_command(command: ReportCommand) -> Result<(), AppError> {
    match command {
        ReportCommand::Sign {
            report,
            key,
            signature,
        } => {
            ensure_private_key_permissions(&key)?;
            let report_bytes = read_bounded(&report, 16 * 1024 * 1024).await?;
            let key_bytes = read_bounded(&key, 4_096).await?;
            let key = decode_key::<32>(&key_bytes).ok_or_else(|| {
                AppError::new(
                    "private key must be 32 raw bytes encoded as hexadecimal",
                    EXIT_INVALID_INPUT,
                )
            })?;
            let envelope = sign_bytes(&report_bytes, &key)
                .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?;
            tokio::fs::write(&signature, envelope)
                .await
                .map_err(|error| {
                    AppError::new(
                        format!("could not write '{}': {error}", signature.display()),
                        EXIT_SCAN_FAILED,
                    )
                })
        }
        ReportCommand::Verify {
            report,
            signature,
            public_key,
        } => {
            let report_bytes = read_bounded(&report, 16 * 1024 * 1024).await?;
            let envelope = read_bounded(&signature, 64 * 1024).await?;
            let key_bytes = read_bounded(&public_key, 4_096).await?;
            let key = decode_key::<32>(&key_bytes).ok_or_else(|| {
                AppError::new(
                    "public key must be 32 raw bytes encoded as hexadecimal",
                    EXIT_INVALID_INPUT,
                )
            })?;
            verify_bytes(&report_bytes, &envelope, &key)
                .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?;
            println!("signature valid");
            Ok(())
        }
    }
}

fn run_database_command(command: DatabaseCommand) -> Result<(), AppError> {
    match command {
        DatabaseCommand::Backup { database, output } => backup_database(&database, &output),
        DatabaseCommand::Verify { database } => verify_database(&database),
        DatabaseCommand::Restore { database, input } => restore_database(&database, &input),
    }
    .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))
}

async fn read_bounded(path: &PathBuf, maximum: u64) -> Result<Vec<u8>, AppError> {
    let metadata = tokio::fs::metadata(path).await.map_err(|error| {
        AppError::new(
            format!("could not inspect '{}': {error}", path.display()),
            EXIT_INVALID_INPUT,
        )
    })?;
    if metadata.len() > maximum {
        return Err(AppError::new(
            format!("'{}' exceeds the {} byte limit", path.display(), maximum),
            EXIT_INVALID_INPUT,
        ));
    }
    tokio::fs::read(path).await.map_err(|error| {
        AppError::new(
            format!("could not read '{}': {error}", path.display()),
            EXIT_INVALID_INPUT,
        )
    })
}

#[cfg(unix)]
fn ensure_private_key_permissions(path: &PathBuf) -> Result<(), AppError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(path)
        .map_err(|error| {
            AppError::new(
                format!("could not inspect '{}': {error}", path.display()),
                EXIT_INVALID_INPUT,
            )
        })?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(AppError::new(
            "private key permissions must not grant group or other access",
            EXIT_INVALID_INPUT,
        ));
    }
    Ok(())
}
#[cfg(not(unix))]
fn ensure_private_key_permissions(_path: &PathBuf) -> Result<(), AppError> {
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one match keeps each history subcommand's linear CLI behavior together"
)]
async fn run_history_command(command: HistoryCommand) -> Result<(), AppError> {
    match command {
        HistoryCommand::List {
            database,
            target,
            status,
            severity,
            started_after,
            started_before,
            limit,
            offset,
            json,
        } => {
            let storage = open_storage(&database)?;
            let history = storage
                .history(&HistoryFilter {
                    target,
                    status,
                    minimum_severity: severity.map(Into::into),
                    started_after,
                    started_before,
                    offset,
                    limit,
                })
                .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&history).map_err(|error| AppError::new(
                        format!("could not serialize history: {error}"),
                        EXIT_SCAN_FAILED,
                    ))?
                );
            } else {
                for scan in history {
                    println!(
                        "{}  {}  {}  {}  high={} critical={}",
                        scan.scan_id,
                        scan.started_at,
                        scan.status,
                        scan.normalized_target,
                        scan.high_findings,
                        scan.critical_findings
                    );
                }
            }
            Ok(())
        }
        HistoryCommand::Show {
            scan_id,
            database,
            output,
        } => {
            let output_specs = build_output_specs(&output, OutputCommand::HistoryShow)?;
            let storage = open_storage(&database)?;
            let report = storage
                .report(scan_id)
                .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?
                .ok_or_else(|| {
                    AppError::new(format!("scan {scan_id} was not found"), EXIT_INVALID_INPUT)
                })?;
            let rendered_outputs = output_specs
                .iter()
                .map(|output| render_report(&report, output.format))
                .collect::<Result<Vec<_>, _>>()?;
            let default_html = if output_specs.is_empty() {
                Some(render_html(&report))
            } else {
                None
            };
            let terminal = render_terminal(&report);
            print!("{terminal}");
            if let Some(rendered) = default_html {
                write_default_html_file(&format!("scan-{scan_id}"), rendered).await?;
            } else {
                for (output, rendered) in output_specs.iter().zip(rendered_outputs) {
                    warn_unrecognized_extension(output);
                    write_output_file(&output.path, rendered).await?;
                }
            }
            Ok(())
        }
        HistoryCommand::Delete { scan_id, database } => {
            let mut storage = open_storage(&database)?;
            if !storage
                .delete_scan(scan_id)
                .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?
            {
                return Err(AppError::new(
                    format!("scan {scan_id} was not found"),
                    EXIT_INVALID_INPUT,
                ));
            }
            println!("deleted {scan_id}");
            Ok(())
        }
        HistoryCommand::Prune {
            database,
            keep_last,
            older_than,
            preserve_high,
            dry_run,
        } => {
            let mut storage = open_storage(&database)?;
            let result = storage
                .prune(&RetentionPolicy {
                    keep_last,
                    older_than,
                    preserve_high,
                    dry_run,
                })
                .map_err(|error| AppError::new(error.to_string(), EXIT_INVALID_INPUT))?;
            for scan_id in &result.scan_ids {
                println!("{scan_id}");
            }
            eprintln!(
                "surface: {} {} scan(s)",
                if result.deleted {
                    "deleted"
                } else {
                    "would delete"
                },
                result.scan_ids.len()
            );
            Ok(())
        }
    }
}

async fn run_diff_command(arguments: DiffArgs) -> Result<(), AppError> {
    let output_specs = build_output_specs(&arguments.output, OutputCommand::Diff)?;
    let (old, new) = if let Some(database) = &arguments.database {
        let old_id = Uuid::parse_str(&arguments.old)
            .map_err(|_| AppError::new("old scan ID is invalid", EXIT_INVALID_INPUT))?;
        let new_id = Uuid::parse_str(&arguments.new)
            .map_err(|_| AppError::new("new scan ID is invalid", EXIT_INVALID_INPUT))?;
        let storage = open_storage(database)?;
        let old = storage
            .report(old_id)
            .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?
            .ok_or_else(|| {
                AppError::new(format!("scan {old_id} was not found"), EXIT_INVALID_INPUT)
            })?;
        let new = storage
            .report(new_id)
            .map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))?
            .ok_or_else(|| {
                AppError::new(format!("scan {new_id} was not found"), EXIT_INVALID_INPUT)
            })?;
        (old, new)
    } else {
        (
            load_report_file(PathBuf::from(&arguments.old)).await?,
            load_report_file(PathBuf::from(&arguments.new)).await?,
        )
    };
    let diff = diff_reports(&old, &new)
        .map_err(|error| AppError::new(error.to_string(), EXIT_INVALID_INPUT))?;
    let rendered_outputs = output_specs
        .iter()
        .map(|output| render_diff_output(&diff, output.format))
        .collect::<Result<Vec<_>, _>>()?;
    let default_html = if output_specs.is_empty() {
        Some(render_diff_html(&diff))
    } else {
        None
    };
    let terminal = render_diff_terminal(&diff);
    print!("{terminal}");
    if let Some(rendered) = default_html {
        write_default_html_file("diff", rendered).await?;
    } else {
        for (output, rendered) in output_specs.iter().zip(rendered_outputs) {
            warn_unrecognized_extension(output);
            write_output_file(&output.path, rendered).await?;
        }
    }
    Ok(())
}

async fn load_report_file(path: PathBuf) -> Result<ScanReport, AppError> {
    const MAX_REPORT_BYTES: u64 = 16 * 1_024 * 1_024;
    let file = tokio::fs::File::open(&path).await.map_err(|error| {
        AppError::new(
            format!("could not open '{}': {error}", path.display()),
            EXIT_SCAN_FAILED,
        )
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| {
            AppError::new(
                format!("could not read '{}': {error}", path.display()),
                EXIT_SCAN_FAILED,
            )
        })?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err(AppError::new(
            format!("report '{}' exceeds 16 MiB", path.display()),
            EXIT_INVALID_INPUT,
        ));
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        AppError::new(
            format!("report '{}' is invalid: {error}", path.display()),
            EXIT_INVALID_INPUT,
        )
    })
}

fn render_report(report: &ScanReport, format: ReportFormat) -> Result<String, AppError> {
    match format {
        ReportFormat::Json => render_json(report),
        ReportFormat::Html => Ok(render_html(report)),
        ReportFormat::Sarif => render_sarif(report),
        ReportFormat::CyclonedxJson => render_cyclonedx(report),
    }
    .map_err(|error| {
        AppError::new(
            format!("could not serialize report: {error}"),
            EXIT_SCAN_FAILED,
        )
    })
}

fn render_diff_output(
    diff: &surface_report::ScanDiff,
    format: ReportFormat,
) -> Result<String, AppError> {
    match format {
        ReportFormat::Json => render_diff_json(diff).map_err(|error| {
            AppError::new(
                format!("could not serialize diff: {error}"),
                EXIT_SCAN_FAILED,
            )
        }),
        ReportFormat::Html => Ok(render_diff_html(diff)),
        ReportFormat::Sarif | ReportFormat::CyclonedxJson => {
            unreachable!("unsupported diff output was rejected while building output specs")
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct OutputSpec {
    path: PathBuf,
    format: ReportFormat,
    warn_unrecognized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputCommand {
    Scan,
    Diff,
    HistoryShow,
}

fn build_output_specs(
    paths: &[PathBuf],
    command: OutputCommand,
) -> Result<Vec<OutputSpec>, AppError> {
    let specs = paths
        .iter()
        .map(|path| output_spec(path))
        .collect::<Vec<_>>();
    if matches!(command, OutputCommand::Diff) {
        for output in &specs {
            ensure_diff_output_format(output.format)?;
        }
    }
    Ok(specs)
}

fn output_spec(path: &Path) -> OutputSpec {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let (format, path, warn_unrecognized) = if file_name.ends_with(".sarif.json") {
        (ReportFormat::Sarif, path.to_owned(), false)
    } else if file_name.ends_with(".cdx.json")
        || file_name.ends_with(".cyclonedx.json")
        || file_name.ends_with(".cyclonedx")
    {
        (ReportFormat::CyclonedxJson, path.to_owned(), false)
    } else {
        let extension = path
            .extension()
            .map(|extension| extension.to_string_lossy().to_ascii_lowercase());
        match extension.as_deref() {
            Some("html" | "htm") => (ReportFormat::Html, path.to_owned(), false),
            Some("json") => (ReportFormat::Json, path.to_owned(), false),
            Some("sarif") => (ReportFormat::Sarif, path.to_owned(), false),
            None | Some("") => (ReportFormat::Html, path.with_extension("html"), false),
            Some(_) => (ReportFormat::Html, path.to_owned(), true),
        }
    };
    OutputSpec {
        path,
        format,
        warn_unrecognized,
    }
}

fn ensure_diff_output_format(format: ReportFormat) -> Result<(), AppError> {
    if matches!(format, ReportFormat::Sarif | ReportFormat::CyclonedxJson) {
        return Err(AppError::new(
            format!(
                "diff does not support {} output",
                output_format_name(format)
            ),
            EXIT_INVALID_INPUT,
        ));
    }
    Ok(())
}

const fn output_format_name(format: ReportFormat) -> &'static str {
    match format {
        ReportFormat::Json => "JSON",
        ReportFormat::Html => "HTML",
        ReportFormat::Sarif => "SARIF",
        ReportFormat::CyclonedxJson => "CycloneDX",
    }
}

fn warn_unrecognized_extension(output: &OutputSpec) {
    if let Some(warning) = unrecognized_extension_warning(output) {
        eprintln!("{warning}");
    }
}

fn unrecognized_extension_warning(output: &OutputSpec) -> Option<String> {
    output.warn_unrecognized.then(|| {
        format!(
            "surface: unrecognized output extension for '{}'; writing HTML",
            output.path.display()
        )
    })
}

async fn write_output_file(path: &Path, rendered: String) -> Result<(), AppError> {
    tokio::fs::write(path, rendered).await.map_err(|error| {
        AppError::new(
            format!("could not write '{}': {error}", path.display()),
            EXIT_SCAN_FAILED,
        )
    })
}

fn safe_filename_component(value: &str) -> String {
    let mut safe = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    safe = safe
        .trim_matches(|character| character == '.' || character == ' ')
        .to_owned();
    if safe.is_empty() {
        safe.push_str("target");
    }
    if is_windows_reserved_name(&safe) {
        safe.push_str("-target");
    }
    safe
}

fn is_windows_reserved_name(value: &str) -> bool {
    let base = value.split('.').next().unwrap_or_default();
    let upper = base.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
}

fn local_date_string() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{:04}-{:02}-{:02}",
        now.year(),
        now.month() as u8,
        now.day()
    )
}

fn default_html_path_for_suffix(
    directory: &Path,
    stem: &str,
    date: &str,
    suffix: usize,
) -> PathBuf {
    let suffix = if suffix == 0 {
        String::new()
    } else {
        format!("-{}", suffix + 1)
    };
    directory.join(format!("{stem}-{date}{suffix}.html"))
}

async fn write_default_html_file(stem: &str, rendered: String) -> Result<PathBuf, AppError> {
    write_default_html_file_at(Path::new("."), stem, &local_date_string(), rendered).await
}

async fn write_default_html_file_at(
    directory: &Path,
    stem: &str,
    date: &str,
    rendered: String,
) -> Result<PathBuf, AppError> {
    for suffix in 0.. {
        let path = default_html_path_for_suffix(directory, stem, date, suffix);
        let mut file = match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(AppError::new(
                    format!("could not create '{}': {error}", path.display()),
                    EXIT_SCAN_FAILED,
                ));
            }
        };
        let write_error = match file.write_all(rendered.as_bytes()).await {
            Ok(()) => file.flush().await.err(),
            Err(error) => Some(error),
        };
        if let Some(error) = write_error {
            drop(file);
            let _ = tokio::fs::remove_file(&path).await;
            return Err(AppError::new(
                format!("could not write '{}': {error}", path.display()),
                EXIT_SCAN_FAILED,
            ));
        }
        return Ok(path);
    }
    unreachable!("suffix range is unbounded")
}

fn open_storage(path: &PathBuf) -> Result<Storage, AppError> {
    Storage::open(path).map_err(|error| AppError::new(error.to_string(), EXIT_SCAN_FAILED))
}

fn report_exit_error(report: &ScanReport) -> Option<AppError> {
    if report.status != ScanStatus::Completed {
        return Some(AppError::new(
            "scan incomplete; inspect the partial report",
            EXIT_SCAN_FAILED,
        ));
    }
    report
        .findings
        .iter()
        .any(|finding| finding.severity >= Severity::High)
        .then(|| {
            AppError::new(
                "scan completed with high-severity findings",
                EXIT_HIGH_FINDINGS,
            )
        })
}

#[cfg(test)]
fn refresh_exposure_score(report: &mut ScanReport) {
    report.exposure_score = Some(surface_core::calculate_exposure(report));
}

fn mark_intelligence_partial(report: &mut ScanReport) {
    if report.status == ScanStatus::Completed {
        report.status = ScanStatus::Partial;
        "Scan completed with incomplete intelligence.".clone_into(&mut report.message);
    }
}

fn mark_intelligence_source_error(report: &mut ScanReport, check: &str, reason: &str) {
    let intelligence = report
        .intelligence
        .get_or_insert_with(|| IntelligenceObservation {
            complete: true,
            ..IntelligenceObservation::default()
        });
    intelligence.complete = false;
    let error = format!("{check}: {reason}");
    if !intelligence.errors.contains(&error) {
        intelligence.errors.push(error);
    }
    if !report
        .skipped_checks
        .iter()
        .any(|skipped| skipped.check == check)
    {
        report.skipped_checks.push(SkippedCheck {
            check: check.to_owned(),
            reason: reason.to_owned(),
        });
    }
    mark_intelligence_partial(report);
}

fn mark_intelligence_stopped(report: &mut ScanReport, cancelled: bool, checks: &[(&str, bool)]) {
    let reason = if cancelled {
        report.status = ScanStatus::Interrupted;
        "scan interrupted"
    } else {
        if report.status != ScanStatus::Interrupted {
            report.status = ScanStatus::Partial;
        }
        "global timeout expired"
    };
    reason.clone_into(&mut report.message);
    for (check, applicable) in checks {
        if *applicable
            && !report
                .skipped_checks
                .iter()
                .any(|skipped| skipped.check == *check)
        {
            report.skipped_checks.push(SkippedCheck {
                check: (*check).to_owned(),
                reason: reason.to_owned(),
            });
        }
    }
}

fn record_intelligence_skips(
    report: &mut ScanReport,
    arguments: &ScanArgs,
    intelligence_selected: bool,
    related_configured: bool,
) {
    let mut skip = |check: &str, reason: &str| {
        report.skipped_checks.push(SkippedCheck {
            check: check.to_owned(),
            reason: reason.to_owned(),
        });
    };
    if !intelligence_selected {
        skip("intelligence", "excluded by --only");
        return;
    }
    if arguments.subdomains.is_empty() {
        skip("subdomain_dns", "no child domains supplied");
    }
    if arguments.dkim_selectors.is_empty() {
        skip("dkim", "no selectors supplied");
    }
    if arguments.intelligence_bundle.is_none() {
        skip(
            "offline_network_metadata",
            "no intelligence bundle supplied",
        );
        skip("offline_cve_correlation", "no intelligence bundle supplied");
    }
    if !related_configured {
        skip(
            "related_domains",
            "SURFACE_WHOISXML_API_KEY is not configured",
        );
    }
}

fn progress_visible(quiet: bool, stderr_is_terminal: bool) -> bool {
    !quiet && stderr_is_terminal
}

fn progress_bar(quiet: bool) -> ProgressBar {
    let draw_target = if progress_visible(quiet, io::stderr().is_terminal()) {
        ProgressDrawTarget::stderr_with_hz(15)
    } else {
        ProgressDrawTarget::hidden()
    };
    let progress = ProgressBar::with_draw_target(None, draw_target);
    progress.set_style(ProgressStyle::default_spinner());
    progress.enable_steady_tick(Duration::from_millis(100));
    progress
}

fn init_logging(command: Option<&Command>) {
    let level = match command {
        Some(Command::Scan(arguments)) if arguments.quiet => {
            tracing_subscriber::filter::LevelFilter::OFF
        }
        Some(Command::Scan(arguments)) if arguments.verbose => {
            tracing_subscriber::filter::LevelFilter::DEBUG
        }
        _ => tracing_subscriber::filter::LevelFilter::ERROR,
    };
    let filter = EnvFilter::builder()
        .with_default_directive(level.into())
        .from_env_lossy();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_target(false)
        .try_init();
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    let (number, multiplier) = if let Some(number) = value.strip_suffix("ms") {
        (number, 1_u64)
    } else if let Some(number) = value.strip_suffix('s') {
        (number, 1_000)
    } else if let Some(number) = value.strip_suffix('m') {
        (number, 60_000)
    } else {
        return Err("duration must end in ms, s, or m".to_owned());
    };
    let amount = number
        .parse::<u64>()
        .map_err(|_| "duration must contain a positive integer".to_owned())?;
    let milliseconds = amount
        .checked_mul(multiplier)
        .filter(|milliseconds| *milliseconds > 0)
        .ok_or_else(|| "duration must be positive and within range".to_owned())?;
    Ok(Duration::from_millis(milliseconds))
}

fn parse_retention_duration(value: &str) -> Result<time::Duration, String> {
    let days = value
        .strip_suffix('d')
        .ok_or_else(|| "retention duration must end in d".to_owned())?
        .parse::<i64>()
        .map_err(|_| "retention duration must contain a positive integer".to_owned())?;
    let seconds = days
        .checked_mul(86_400)
        .filter(|_| days > 0)
        .ok_or_else(|| "retention duration must be positive and within range".to_owned())?;
    Ok(time::Duration::seconds(seconds))
}

fn duration_millis(duration: Duration) -> Result<u64, AppError> {
    u64::try_from(duration.as_millis())
        .map_err(|_| AppError::new("duration is too large", EXIT_INVALID_INPUT))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use clap::Parser;
    use indicatif::{ProgressDrawTarget, TermLike};

    use super::{
        Cli, Command, EXIT_INVALID_INPUT, EXIT_SCAN_FAILED, HistoryCommand, OutputCommand,
        OutputSpec, ReportFormat, ScanPart, build_output_specs, mark_intelligence_partial,
        mark_intelligence_source_error, mark_intelligence_stopped, output_spec, parse_duration,
        parse_retention_duration, progress_bar, progress_visible, refresh_exposure_score,
        report_exit_error, run, safe_filename_component, unrecognized_extension_warning,
        write_default_html_file_at, write_output_file,
    };

    #[derive(Debug)]
    struct CaptureTerminal(Arc<Mutex<String>>);

    impl TermLike for CaptureTerminal {
        fn width(&self) -> u16 {
            80
        }

        fn move_cursor_up(&self, _: usize) -> io::Result<()> {
            Ok(())
        }

        fn move_cursor_down(&self, _: usize) -> io::Result<()> {
            Ok(())
        }

        fn move_cursor_right(&self, _: usize) -> io::Result<()> {
            Ok(())
        }

        fn move_cursor_left(&self, _: usize) -> io::Result<()> {
            Ok(())
        }

        fn write_line(&self, value: &str) -> io::Result<()> {
            self.0.lock().unwrap().push_str(value);
            Ok(())
        }

        fn write_str(&self, value: &str) -> io::Result<()> {
            self.0.lock().unwrap().push_str(value);
            Ok(())
        }

        fn clear_line(&self) -> io::Result<()> {
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn phase_spinner_renders_message_without_length_denominator() {
        let output = Arc::new(Mutex::new(String::new()));
        let progress = progress_bar(true);
        progress.set_draw_target(ProgressDrawTarget::term_like_with_hz(
            Box::new(CaptureTerminal(Arc::clone(&output))),
            15,
        ));
        progress.set_message("DNS phase");
        progress.force_draw();
        progress.disable_steady_tick();

        let rendered = output.lock().unwrap();
        assert!(rendered.contains("DNS phase"));
        assert!(!rendered.contains("0/0"));
        assert!(progress.length().is_none());
    }

    #[test]
    fn progress_visibility_policy_handles_quiet_and_terminal_modes() {
        assert!(!progress_visible(true, true));
        assert!(!progress_visible(false, false));
        assert!(progress_visible(false, true));
    }

    #[test]
    fn parses_phase_one_scan_options() {
        let cli = Cli::try_parse_from([
            "surface",
            "scan",
            "example.com",
            "--ports",
            "22,80,443",
            "--only",
            "dns,http",
        ])
        .unwrap_or_else(|error| panic!("{error}"));

        let Some(Command::Scan(arguments)) = cli.command else {
            panic!("expected scan command");
        };
        assert_eq!(arguments.only, vec![ScanPart::Dns, ScanPart::Http]);
    }

    #[test]
    fn parses_repeatable_outputs_and_removes_format_options() {
        let scan = Cli::try_parse_from([
            "surface",
            "scan",
            "127.0.0.1",
            "--tui",
            "-o",
            "report.html",
            "--output",
            "report.json",
        ])
        .unwrap_or_else(|error| panic!("{error}"));
        let Some(Command::Scan(arguments)) = scan.command else {
            panic!("expected scan command");
        };
        assert!(arguments.tui);
        assert_eq!(
            arguments.output,
            vec![PathBuf::from("report.html"), PathBuf::from("report.json")]
        );
        assert!(Cli::try_parse_from(["surface", "scan", "127.0.0.1", "--format", "json"]).is_err());

        let files = Cli::try_parse_from([
            "surface",
            "diff",
            "old.json",
            "new.json",
            "-o",
            "diff.html",
            "-o",
            "diff.json",
        ])
        .unwrap_or_else(|error| panic!("{error}"));
        let Some(Command::Diff(arguments)) = files.command else {
            panic!("expected diff command");
        };
        assert_eq!(arguments.output.len(), 2);
        assert!(
            Cli::try_parse_from([
                "surface", "diff", "old.json", "new.json", "--format", "json"
            ])
            .is_err()
        );

        let database = Cli::try_parse_from([
            "surface",
            "history",
            "show",
            "00000000-0000-0000-0000-000000000001",
            "--database",
            "surface.db",
            "-o",
            "show.html",
            "--output",
            "show.json",
        ])
        .unwrap_or_else(|error| panic!("{error}"));
        let Some(Command::History {
            command: HistoryCommand::Show { output, .. },
        }) = database.command
        else {
            panic!("expected history show command");
        };
        assert_eq!(output.len(), 2);
        assert!(
            Cli::try_parse_from([
                "surface",
                "history",
                "show",
                "00000000-0000-0000-0000-000000000001",
                "--database",
                "surface.db",
                "--format",
                "json",
            ])
            .is_err()
        );
    }

    #[test]
    fn infers_all_filename_output_formats_and_fallbacks() {
        let cases = [
            ("report.HTML", ReportFormat::Html, "report.HTML", false),
            ("report.htm", ReportFormat::Html, "report.htm", false),
            ("report.JSON", ReportFormat::Json, "report.JSON", false),
            ("report.sarif", ReportFormat::Sarif, "report.sarif", false),
            (
                "report.sarif.json",
                ReportFormat::Sarif,
                "report.sarif.json",
                false,
            ),
            (
                "report.cdx.json",
                ReportFormat::CyclonedxJson,
                "report.cdx.json",
                false,
            ),
            (
                "report.cyclonedx.json",
                ReportFormat::CyclonedxJson,
                "report.cyclonedx.json",
                false,
            ),
            (
                "report.cyclonedx",
                ReportFormat::CyclonedxJson,
                "report.cyclonedx",
                false,
            ),
            ("report", ReportFormat::Html, "report.html", false),
            ("report.txt", ReportFormat::Html, "report.txt", true),
        ];
        for (path, format, expected_path, warn_unrecognized) in cases {
            assert_eq!(
                output_spec(Path::new(path)),
                OutputSpec {
                    path: PathBuf::from(expected_path),
                    format,
                    warn_unrecognized,
                }
            );
        }
    }

    #[test]
    fn diff_rejects_projection_output_formats() {
        let sarif = build_output_specs(&[PathBuf::from("diff.sarif")], OutputCommand::Diff)
            .expect_err("diff must reject SARIF output");
        assert!(sarif.message.contains("does not support SARIF"));
        let cyclonedx = build_output_specs(&[PathBuf::from("diff.cdx.json")], OutputCommand::Diff)
            .expect_err("diff must reject CycloneDX output");
        assert!(cyclonedx.message.contains("does not support CycloneDX"));
    }

    #[test]
    fn unknown_extension_warning_uses_production_warning_path() {
        let unknown = output_spec(Path::new("report.txt"));
        assert_eq!(
            unrecognized_extension_warning(&unknown).as_deref(),
            Some("surface: unrecognized output extension for 'report.txt'; writing HTML")
        );
        let known = output_spec(Path::new("report.html"));
        assert!(unrecognized_extension_warning(&known).is_none());
    }

    #[tokio::test]
    async fn default_html_names_are_safe_and_collision_resistant() {
        assert_eq!(safe_filename_component("2001:db8::1"), "2001-db8--1");
        assert_eq!(safe_filename_component("CON"), "CON-target");
        let target = surface_core::normalize_target("https://Example.com/path?query=1")
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(safe_filename_component(&target.identity()), "example.com");

        let directory = std::env::temp_dir().join(format!("surface-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{error}"));
        let first = write_default_html_file_at(
            &directory,
            "example.com",
            "2026-09-07",
            "existing".to_owned(),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
        let second = write_default_html_file_at(
            &directory,
            "example.com",
            "2026-09-07",
            "second".to_owned(),
        )
        .await
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(first, directory.join("example.com-2026-09-07.html"));
        assert_eq!(second, directory.join("example.com-2026-09-07-2.html"));
        assert_eq!(std::fs::read_to_string(second).unwrap(), "second");
        std::fs::remove_dir_all(directory).unwrap_or_else(|error| panic!("{error}"));
    }

    #[tokio::test]
    async fn concurrent_default_html_writes_reserve_unique_complete_files() {
        const WRITER_COUNT: usize = 8;

        let directory = std::env::temp_dir().join(format!("surface-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{error}"));
        let mut tasks = Vec::with_capacity(WRITER_COUNT);
        for index in 0..WRITER_COUNT {
            let directory = directory.clone();
            let content = format!("concurrent-content-{index}");
            tasks.push(tokio::spawn(async move {
                let path = write_default_html_file_at(
                    &directory,
                    "example.com",
                    "2026-09-07",
                    content.clone(),
                )
                .await?;
                Ok::<_, super::AppError>((path, content))
            }));
        }

        let mut results = Vec::with_capacity(WRITER_COUNT);
        for task in tasks {
            results.push(
                task.await
                    .unwrap_or_else(|error| panic!("writer task failed: {error}"))
                    .unwrap_or_else(|error| panic!("default HTML write failed: {error}")),
            );
        }
        let unique_paths = results.iter().map(|(path, _)| path).collect::<HashSet<_>>();
        assert_eq!(unique_paths.len(), WRITER_COUNT);
        let expected_paths = std::iter::once(directory.join("example.com-2026-09-07.html"))
            .chain(
                (2..=WRITER_COUNT)
                    .map(|suffix| directory.join(format!("example.com-2026-09-07-{suffix}.html"))),
            )
            .collect::<HashSet<_>>();
        assert_eq!(
            unique_paths.into_iter().cloned().collect::<HashSet<_>>(),
            expected_paths
        );
        for (path, content) in &results {
            assert_eq!(std::fs::read_to_string(path).unwrap(), content.as_str());
        }
        std::fs::remove_dir_all(directory).unwrap_or_else(|error| panic!("{error}"));
    }

    #[tokio::test]
    async fn explicit_output_write_preserves_overwrite_behavior() {
        let directory = std::env::temp_dir().join(format!("surface-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap_or_else(|error| panic!("{error}"));
        let path = directory.join("report.json");
        write_output_file(&path, "first".to_owned())
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        write_output_file(&path, "second".to_owned())
            .await
            .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        std::fs::remove_dir_all(directory).unwrap_or_else(|error| panic!("{error}"));
    }

    #[test]
    fn parses_bounded_duration_units() {
        assert_eq!(parse_duration("1500ms"), Ok(Duration::from_millis(1_500)));
        assert_eq!(parse_duration("5s"), Ok(Duration::from_secs(5)));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("1h").is_err());
        assert!(parse_retention_duration("9223372036854775807d").is_err());
    }

    #[test]
    fn stopped_intelligence_records_timeout_or_cancellation() {
        let mut report = surface_core::ScanReport::not_started(
            surface_core::normalize_target("example.com").unwrap_or_else(|error| panic!("{error}")),
            surface_core::ScanConfiguration {
                ports: vec![80],
                udp_ports: Vec::new(),
                concurrency: 1,
                connect_timeout_ms: 100,
                request_timeout_ms: 100,
                global_timeout_ms: 1_000,
                ipv4_only: false,
                ipv6_only: false,
                authorization_acknowledged: true,
            },
        );
        report.status = surface_core::ScanStatus::Completed;
        mark_intelligence_partial(&mut report);
        assert_eq!(report.status, surface_core::ScanStatus::Partial);
        report.status = surface_core::ScanStatus::Completed;

        mark_intelligence_stopped(&mut report, false, &[("certificate_transparency", true)]);
        assert_eq!(report.status, surface_core::ScanStatus::Partial);
        assert_eq!(report.skipped_checks[0].reason, "global timeout expired");

        mark_intelligence_stopped(&mut report, true, &[("related_domains", true)]);
        assert_eq!(report.status, surface_core::ScanStatus::Interrupted);
        assert_eq!(report.skipped_checks[1].reason, "scan interrupted");
    }

    #[test]
    fn intelligence_source_error_marks_root_observation_incomplete() {
        let mut report = surface_core::ScanReport::not_started(
            surface_core::normalize_target("example.com").unwrap_or_else(|error| panic!("{error}")),
            surface_core::ScanConfiguration {
                ports: vec![80],
                udp_ports: Vec::new(),
                concurrency: 1,
                connect_timeout_ms: 100,
                request_timeout_ms: 100,
                global_timeout_ms: 1_000,
                ipv4_only: false,
                ipv6_only: false,
                authorization_acknowledged: true,
            },
        );
        report.status = surface_core::ScanStatus::Completed;

        mark_intelligence_source_error(&mut report, "certificate_transparency", "HTTP 503");

        let intelligence = report.intelligence.expect("intelligence observation");
        assert!(!intelligence.complete);
        assert_eq!(intelligence.errors, ["certificate_transparency: HTTP 503"]);
        assert_eq!(report.status, surface_core::ScanStatus::Partial);
    }

    #[tokio::test]
    async fn invalid_configuration_is_rejected_before_scanning() {
        let invalid = Cli::try_parse_from(["surface", "scan", "example.com", "--ports", "nope"])
            .unwrap_or_else(|error| panic!("{error}"));
        let invalid_error = run(invalid).await.expect_err("invalid ports must fail");
        assert_eq!(invalid_error.exit_code, EXIT_INVALID_INPUT);

        let wrong_family = Cli::try_parse_from(["surface", "scan", "::1", "--ipv4-only"])
            .unwrap_or_else(|error| panic!("{error}"));
        let family_error = run(wrong_family)
            .await
            .expect_err("incompatible address family must fail");
        assert_eq!(family_error.exit_code, EXIT_INVALID_INPUT);
    }

    #[test]
    fn skipped_checks_mark_recalculated_score_incomplete() {
        let mut report = surface_core::ScanReport::not_started(
            surface_core::normalize_target("127.0.0.1").unwrap_or_else(|error| panic!("{error}")),
            surface_core::ScanConfiguration {
                ports: vec![80],
                udp_ports: Vec::new(),
                concurrency: 1,
                connect_timeout_ms: 100,
                request_timeout_ms: 100,
                global_timeout_ms: 1_000,
                ipv4_only: false,
                ipv6_only: false,
                authorization_acknowledged: true,
            },
        );
        report.status = surface_core::ScanStatus::Completed;
        report.skipped_checks.push(surface_core::SkippedCheck {
            check: "related_domains".to_owned(),
            reason: "credential unavailable".to_owned(),
        });

        refresh_exposure_score(&mut report);

        assert!(
            report
                .exposure_score
                .as_ref()
                .is_some_and(|score| score.incomplete)
        );
    }

    #[test]
    fn incomplete_reports_return_failure_exit_code() {
        let mut report = surface_core::ScanReport::not_started(
            surface_core::normalize_target("127.0.0.1").unwrap_or_else(|error| panic!("{error}")),
            surface_core::ScanConfiguration {
                ports: vec![80],
                udp_ports: Vec::new(),
                concurrency: 1,
                connect_timeout_ms: 100,
                request_timeout_ms: 100,
                global_timeout_ms: 1_000,
                ipv4_only: false,
                ipv6_only: false,
                authorization_acknowledged: false,
            },
        );
        report.status = surface_core::ScanStatus::Interrupted;
        let error = report_exit_error(&report).unwrap_or_else(|| panic!("exit error required"));
        assert_eq!(error.exit_code, EXIT_SCAN_FAILED);
    }
}
