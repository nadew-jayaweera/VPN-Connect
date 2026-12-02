use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use vpnc_core::audit::{AuditEvent, AuditOutcome, AuditRepo, NewAuditEntry};
use vpnc_core::clipboard::ArboardClipboard;
use vpnc_core::env::SYSTEM_ENGINE_PATH;
use vpnc_core::error::{AppError, ErrorCode};
use vpnc_core::export::copy_as_link;
use vpnc_core::helper_proto::helper_status_default;
use vpnc_core::i18n::{I18n, Language};
use vpnc_core::import::{import_clipboard, import_qr_bytes, import_text};
use vpnc_core::nettest::TestRunner;
use vpnc_core::paths::{current_uid, AppPaths};
use vpnc_core::profile::{ImportSource, Profile, ProfileRepo, ProfileSpec, Security, Transport};
use vpnc_core::settings::SettingsRepo;
use vpnc_core::store::Store;
use vpnc_core::{SystemClock, UuidGen};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliLang {
    En,
    Fr,
}

impl From<CliLang> for Language {
    fn from(v: CliLang) -> Self {
        match v {
            CliLang::En => Language::En,
            CliLang::Fr => Language::Fr,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "vpnconnect", version = vpnc_core::VERSION)]
struct Cli {
    #[arg(long, global = true, value_enum)]
    lang: Option<CliLang>,

    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Import(ImportArgs),
    List,
    Show {
        id: String,
        #[arg(long)]
        reveal: bool,
    },
    Edit {
        id: String,
        #[arg(long = "set", value_name = "FIELD=VALUE", required = true)]
        sets: Vec<String>,
    },
    Delete {
        id: String,
    },
    Link {
        id: String,
    },
    Ping {
        #[arg(long)]
        tunnel: bool,
    },
    Speed {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        tunnel: bool,
    },
    Helper {
        #[command(subcommand)]
        action: HelperAction,
    },
}

#[derive(Debug, Subcommand)]
enum HelperAction {
    Install {
        #[arg(long)]
        engine_path: Option<PathBuf>,
    },
    Uninstall,
    Status,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("source")
        .required(true)
        .args(["clipboard", "text", "qr_file", "file"])
))]
struct ImportArgs {
    #[arg(long)]
    clipboard: bool,
    #[arg(long)]
    text: Option<String>,
    #[arg(long)]
    qr_file: Option<PathBuf>,
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct ProfileView<'a> {
    id: &'a str,
    name: &'a str,
    protocol: &'a str,
    host: &'a str,
    port: u16,
    user_id: Option<String>,
    password: Option<String>,
    ss_method: Option<&'a str>,
    vmess_security: Option<&'a str>,
    flow: Option<&'a str>,
    transport: &'a str,
    transport_host: Option<&'a str>,
    transport_path: Option<&'a str>,
    grpc_service_name: Option<&'a str>,
    security: &'a str,
    sni: Option<&'a str>,
    alpn: Option<&'a str>,
    fingerprint: Option<&'a str>,
    allow_insecure: bool,
    reality_public_key: Option<String>,
    reality_short_id: Option<String>,
    created_at: i64,
    updated_at: i64,
}

fn mask_opt(val: &Option<String>, reveal: bool, mask_label: &str) -> Option<String> {
    val.as_ref().map(|s| {
        if reveal {
            s.clone()
        } else {
            mask_label.to_string()
        }
    })
}

fn to_profile_view<'a>(p: &'a Profile, reveal: bool, mask_label: &str) -> ProfileView<'a> {
    ProfileView {
        id: &p.id,
        name: &p.spec.name,
        protocol: p.spec.protocol.as_str(),
        host: &p.spec.host,
        port: p.spec.port,
        user_id: mask_opt(&p.spec.user_id, reveal, mask_label),
        password: mask_opt(&p.spec.password, reveal, mask_label),
        ss_method: p.spec.ss_method.as_deref(),
        vmess_security: p.spec.vmess_security.as_deref(),
        flow: p.spec.flow.as_deref(),
        transport: p.spec.transport.as_str(),
        transport_host: p.spec.transport_host.as_deref(),
        transport_path: p.spec.transport_path.as_deref(),
        grpc_service_name: p.spec.grpc_service_name.as_deref(),
        security: p.spec.security.as_str(),
        sni: p.spec.sni.as_deref(),
        alpn: p.spec.alpn.as_deref(),
        fingerprint: p.spec.fingerprint.as_deref(),
        allow_insecure: p.spec.allow_insecure,
        reality_public_key: mask_opt(&p.spec.reality_public_key, reveal, mask_label),
        reality_short_id: mask_opt(&p.spec.reality_short_id, reveal, mask_label),
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

struct CliError {
    err: AppError,
    i18n: Option<I18n>,
    as_json: bool,
    exit_code: u8,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let fallback_lang = cli.lang.map(Language::from).unwrap_or(Language::En);
    let fallback_i18n = I18n::new(fallback_lang);

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(cli_err) => {
            if cli_err.exit_code == 2 {
                // Message already printed for consent/usage error.
                return ExitCode::from(2);
            }
            let active = cli_err.i18n.as_ref().unwrap_or(&fallback_i18n);
            let msg = cli_err.err.localized(active);
            if cli_err.as_json {
                let payload = serde_json::json!({
                    "error": cli_err.err.code.as_str(),
                    "message": msg,
                });
                eprintln!("{payload}");
            } else {
                eprintln!("{msg}");
            }
            ExitCode::from(cli_err.exit_code)
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<CliError>> {
    let as_json = cli.json;
    let paths = AppPaths::resolve_and_ensure().map_err(|err| {
        Box::new(CliError {
            err,
            i18n: None,
            as_json,
            exit_code: 1,
        })
    })?;
    let store = Arc::new(Store::open_in_paths(&paths).map_err(|err| {
        Box::new(CliError {
            err,
            i18n: None,
            as_json,
            exit_code: 1,
        })
    })?);
    let clock = Arc::new(SystemClock);
    let id_gen = Arc::new(UuidGen);

    let settings = SettingsRepo::new(&store, clock.as_ref());
    let lang = match cli.lang {
        Some(l) => Language::from(l),
        None => {
            let code = settings.get("language").map_err(|err| {
                Box::new(CliError {
                    err,
                    i18n: None,
                    as_json,
                    exit_code: 1,
                })
            })?;
            Language::from_code(&code).unwrap_or(Language::En)
        }
    };
    let i18n = I18n::new(lang);

    if let Commands::Speed { yes: false, .. } = &cli.command {
        let cap_mib = settings
            .get("speed_data_cap_mib")
            .unwrap_or_else(|_| "200".to_string());
        let mut params = BTreeMap::new();
        params.insert("cap_mib".into(), cap_mib);
        if !io::stdin().is_terminal() {
            eprintln!("{}", i18n.t("cli.speed_consent_required", Some(&params)));
            return Err(Box::new(CliError {
                err: AppError::new(ErrorCode::ValidationFailed),
                i18n: Some(i18n),
                as_json,
                exit_code: 2,
            }));
        }
        eprint!("{}", i18n.t("cli.speed_consent_prompt", Some(&params)));
        let _ = io::stderr().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        let ans = line.trim().to_ascii_lowercase();
        if !matches!(ans.as_str(), "y" | "yes" | "o" | "oui") {
            return Err(Box::new(CliError {
                err: AppError::new(ErrorCode::ValidationFailed),
                i18n: Some(i18n),
                as_json,
                exit_code: 2,
            }));
        }
    }

    let repo = ProfileRepo::new(&store, clock.as_ref(), id_gen.as_ref());
    let audit = AuditRepo::new(&store, clock.as_ref());

    execute(
        cli.command,
        &store,
        &repo,
        &audit,
        Arc::clone(&clock),
        Arc::clone(&id_gen),
        &i18n,
        as_json,
    )
    .map_err(|err| {
        Box::new(CliError {
            err,
            i18n: Some(i18n),
            as_json,
            exit_code: 1,
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn execute(
    cmd: Commands,
    store: &Arc<Store>,
    repo: &ProfileRepo<'_>,
    audit: &AuditRepo<'_>,
    clock: Arc<SystemClock>,
    id_gen: Arc<UuidGen>,
    i18n: &I18n,
    as_json: bool,
) -> Result<(), AppError> {
    match cmd {
        Commands::Import(args) => {
            let report = if args.clipboard {
                let cb = ArboardClipboard;
                import_clipboard(repo, audit, &cb)?
            } else if let Some(text) = args.text {
                import_text(repo, audit, &text, ImportSource::Text)?
            } else if let Some(path) = args.file {
                let text = fs::read_to_string(&path)?;
                import_text(repo, audit, &text, ImportSource::File)?
            } else if let Some(qr_path) = args.qr_file {
                let bytes = fs::read(&qr_path)?;
                import_qr_bytes(repo, audit, &bytes)?
            } else {
                return Err(AppError::new(ErrorCode::Internal));
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let mut params = BTreeMap::new();
                params.insert("imported".into(), report.imported_count().to_string());
                params.insert("duplicate".into(), report.duplicate_count().to_string());
                params.insert("failed".into(), report.failed_count().to_string());
                println!("{}", i18n.t("cli.import_summary", Some(&params)));
            }
        }
        Commands::List => {
            let profiles = repo.list()?;
            let mask_label = i18n.t("cli.masked_secret", None);
            if as_json {
                let views: Vec<ProfileView<'_>> = profiles
                    .iter()
                    .map(|p| to_profile_view(p, false, &mask_label))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&views)?);
            } else if profiles.is_empty() {
                println!("{}", i18n.t("cli.no_profiles", None));
            } else {
                for p in &profiles {
                    println!(
                        "{}  {}  {}://{}:{}",
                        p.id,
                        p.spec.name,
                        p.spec.protocol.as_str(),
                        p.spec.host,
                        p.spec.port
                    );
                }
            }
        }
        Commands::Show { id, reveal } => {
            let p = repo.get(&id)?;
            let mask_label = i18n.t("cli.masked_secret", None);
            let view = to_profile_view(&p, reveal, &mask_label);
            println!("{}", serde_json::to_string_pretty(&view)?);
        }
        Commands::Edit { id, sets } => {
            let current = repo.get(&id)?;
            let mut spec = current.spec.clone();
            for kv in sets {
                let (field, val) = kv.split_once('=').ok_or_else(|| {
                    AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "set")
                        .with_param("reason", "expected FIELD=VALUE")
                })?;
                apply_edit_field(&mut spec, field, val)?;
            }
            let updated = repo.update(&id, &spec, current.updated_at)?;
            if as_json {
                let mask_label = i18n.t("cli.masked_secret", None);
                let view = to_profile_view(&updated, false, &mask_label);
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                let mut params = BTreeMap::new();
                params.insert("id".into(), updated.id);
                println!("{}", i18n.t("cli.profile_updated", Some(&params)));
            }
        }
        Commands::Delete { id } => {
            repo.delete(&id)?;
            if as_json {
                println!("{}", serde_json::json!({ "deleted": id }));
            } else {
                let mut params = BTreeMap::new();
                params.insert("id".into(), id);
                println!("{}", i18n.t("cli.profile_deleted", Some(&params)));
            }
        }
        Commands::Link { id } => {
            let url = copy_as_link(repo, &id)?;
            if as_json {
                println!("{}", serde_json::json!({ "id": id, "link": url }));
            } else {
                println!("{url}");
            }
        }
        Commands::Ping { tunnel } => {
            let runner = TestRunner::new(Arc::clone(store), clock, id_gen, None);
            let rt = tokio::runtime::Runtime::new()?;
            let res = rt.block_on(runner.run_ping(tunnel))?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.ok {
                let mut params = BTreeMap::new();
                params.insert(
                    "median".into(),
                    format!("{:.1}", res.ping_median_ms.unwrap_or(0.0)),
                );
                params.insert(
                    "min".into(),
                    format!("{:.1}", res.ping_min_ms.unwrap_or(0.0)),
                );
                params.insert(
                    "max".into(),
                    format!("{:.1}", res.ping_max_ms.unwrap_or(0.0)),
                );
                params.insert(
                    "loss".into(),
                    format!("{:.0}", res.ping_loss_percent.unwrap_or(0.0)),
                );
                println!("{}", i18n.t("cli.ping_result", Some(&params)));
            } else {
                let mut params = BTreeMap::new();
                params.insert(
                    "loss".into(),
                    format!("{:.0}", res.ping_loss_percent.unwrap_or(100.0)),
                );
                println!("{}", i18n.t("cli.ping_failed", Some(&params)));
            }
        }
        Commands::Speed { tunnel, .. } => {
            let runner = TestRunner::new(Arc::clone(store), clock, id_gen, None);
            let rt = tokio::runtime::Runtime::new()?;
            let res = rt.block_on(runner.run_speed(tunnel))?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.ok {
                let mut params = BTreeMap::new();
                params.insert(
                    "download".into(),
                    format!("{:.2}", res.download_mbps.unwrap_or(0.0)),
                );
                params.insert(
                    "upload".into(),
                    format!("{:.2}", res.upload_mbps.unwrap_or(0.0)),
                );
                params.insert(
                    "bytes".into(),
                    res.bytes_transferred.unwrap_or(0).to_string(),
                );
                println!("{}", i18n.t("cli.speed_result", Some(&params)));
            } else {
                let mut params = BTreeMap::new();
                params.insert(
                    "code".into(),
                    res.error_code.unwrap_or_else(|| "SPEED_TEST_FAILED".into()),
                );
                println!("{}", i18n.t("cli.speed_failed", Some(&params)));
            }
        }
        Commands::Helper { action } => match action {
            HelperAction::Status => {
                let rt = tokio::runtime::Runtime::new()?;
                let st = rt.block_on(helper_status_default());
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    let mut params = BTreeMap::new();
                    let label = serde_json::to_value(st)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                        .unwrap_or_else(|| "unknown".into());
                    params.insert("status".into(), label);
                    println!("{}", i18n.t("cli.helper_status", Some(&params)));
                }
            }
            HelperAction::Install { engine_path } => {
                let uid = current_uid().to_string();
                let engine = engine_path.unwrap_or_else(|| PathBuf::from(SYSTEM_ENGINE_PATH));
                let status = std::process::Command::new("pkexec")
                    .args([
                        "vpnconnecthelper",
                        "install",
                        "--user-uid",
                        &uid,
                        "--engine-path",
                        &engine.display().to_string(),
                    ])
                    .status()
                    .map_err(|e| {
                        let _ = audit.append(&NewAuditEntry {
                            event: AuditEvent::HelperInstalled,
                            profile_id: None,
                            session_id: None,
                            outcome: AuditOutcome::Error,
                            error_code: Some(ErrorCode::PrivilegeRequired.as_str().into()),
                            detail: None,
                        });
                        AppError::new(ErrorCode::PrivilegeRequired).with_source(e)
                    })?;
                if !status.success() {
                    let _ = audit.append(&NewAuditEntry {
                        event: AuditEvent::HelperInstalled,
                        profile_id: None,
                        session_id: None,
                        outcome: AuditOutcome::Error,
                        error_code: Some(ErrorCode::PrivilegeRequired.as_str().into()),
                        detail: None,
                    });
                    return Err(AppError::new(ErrorCode::PrivilegeRequired));
                }
                let _ = audit.append(&NewAuditEntry {
                    event: AuditEvent::HelperInstalled,
                    profile_id: None,
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: None,
                });
                println!("{}", i18n.t("cli.helper_installed", None));
            }
            HelperAction::Uninstall => {
                let status = std::process::Command::new("pkexec")
                    .args(["vpnconnecthelper", "uninstall"])
                    .status()
                    .map_err(|e| {
                        let _ = audit.append(&NewAuditEntry {
                            event: AuditEvent::HelperUninstalled,
                            profile_id: None,
                            session_id: None,
                            outcome: AuditOutcome::Error,
                            error_code: Some(ErrorCode::PrivilegeRequired.as_str().into()),
                            detail: None,
                        });
                        AppError::new(ErrorCode::PrivilegeRequired).with_source(e)
                    })?;
                if !status.success() {
                    let _ = audit.append(&NewAuditEntry {
                        event: AuditEvent::HelperUninstalled,
                        profile_id: None,
                        session_id: None,
                        outcome: AuditOutcome::Error,
                        error_code: Some(ErrorCode::PrivilegeRequired.as_str().into()),
                        detail: None,
                    });
                    return Err(AppError::new(ErrorCode::PrivilegeRequired));
                }
                let _ = audit.append(&NewAuditEntry {
                    event: AuditEvent::HelperUninstalled,
                    profile_id: None,
                    session_id: None,
                    outcome: AuditOutcome::Ok,
                    error_code: None,
                    detail: None,
                });
                println!("{}", i18n.t("cli.helper_uninstalled", None));
            }
        },
    }
    Ok(())
}

fn opt_val(v: &str) -> Option<String> {
    if v.is_empty() || v == "null" {
        None
    } else {
        Some(v.to_string())
    }
}

fn apply_edit_field(spec: &mut ProfileSpec, field: &str, val: &str) -> Result<(), AppError> {
    match field {
        "name" => spec.name = val.to_string(),
        "host" => spec.host = val.to_string(),
        "port" => {
            spec.port = val.parse::<u16>().map_err(|_| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "port")
                    .with_param("reason", "must be 1..65535")
            })?;
        }
        "user_id" => spec.user_id = opt_val(val),
        "password" => spec.password = opt_val(val),
        "ss_method" => spec.ss_method = opt_val(val),
        "vmess_security" => spec.vmess_security = opt_val(val),
        "flow" => spec.flow = opt_val(val),
        "transport" => {
            spec.transport = Transport::from_db_str(val).map_err(|_| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "transport")
                    .with_param("reason", "unsupported transport")
            })?;
        }
        "transport_host" => spec.transport_host = opt_val(val),
        "transport_path" => spec.transport_path = opt_val(val),
        "grpc_service_name" => spec.grpc_service_name = opt_val(val),
        "security" => {
            spec.security = Security::from_db_str(val).map_err(|_| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "security")
                    .with_param("reason", "unsupported security")
            })?;
        }
        "sni" => spec.sni = opt_val(val),
        "alpn" => spec.alpn = opt_val(val),
        "fingerprint" => spec.fingerprint = opt_val(val),
        "allow_insecure" => {
            spec.allow_insecure = match val {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "allow_insecure")
                        .with_param("reason", "must be true or false"))
                }
            };
        }
        "reality_public_key" => spec.reality_public_key = opt_val(val),
        "reality_short_id" => spec.reality_short_id = opt_val(val),
        _ => {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "unknown field"))
        }
    }
    Ok(())
}
