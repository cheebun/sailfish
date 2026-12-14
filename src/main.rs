//! sailfish command line: `serve` (default) and the cache commands (SPEC L).

use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};

use sailfish::app::{App, AppOptions};
use sailfish::cache::cli::{self, CacheCommand, CliIo};
use sailfish::cache::pull::{self, PullCommand};
use sailfish::config::{self, Config};
use sailfish::log::{Level, Logger};
use sailfish::server;
use sailfish::startup::startup_line;

#[derive(Parser)]
#[command(
    name = "sailfish",
    version,
    about = "Pull-through accelerator for container registries"
)]
struct Cli {
    /// Configuration file (repeatable; later files replace top-level keys).
    /// Default: SAILFISH_CONFIG (`:`-separated), else built-in defaults.
    #[arg(short = 'c', long = "config", global = true)]
    config: Vec<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (the default).
    Serve,
    /// Inspect and manage the cache.
    #[command(subcommand)]
    Cache(CacheCmd),
}

#[derive(Args)]
struct Confirm {
    /// Do not ask before deleting.
    #[arg(short = 'y', long = "yes")]
    yes: bool,
    /// Only show what would be deleted.
    #[arg(long = "dry-run")]
    dry_run: bool,
}

#[derive(Subcommand)]
enum CacheCmd {
    /// Delete the objects used only by one image (like `apt remove`).
    Remove {
        image: String,
        /// Also delete objects other images use.
        #[arg(long = "with-shared")]
        with_shared: bool,
        #[command(flatten)]
        confirm: Confirm,
    },
    /// Delete every cached object (like `apt clean`).
    Clean {
        #[command(flatten)]
        confirm: Confirm,
    },
    /// What is cached, per image.
    List,
    /// Totals, fill level and hit ratio.
    Stats,
    /// Fill the cache ahead of time.
    Pull {
        image: String,
        /// os/arch[/variant], repeatable or comma-separated.
        #[arg(
            long = "platform",
            value_delimiter = ',',
            conflicts_with = "all_platforms"
        )]
        platform: Vec<String>,
        #[arg(long = "all-platforms")]
        all_platforms: bool,
    },
}

struct Terminal;

impl CliIo for Terminal {
    fn out(&mut self, line: &str) {
        println!("{line}");
    }
    fn err(&mut self, line: &str) {
        eprintln!("{line}");
    }
    fn interactive(&self) -> bool {
        std::io::stdin().is_terminal()
    }
    fn ask(&mut self, question: &str) -> String {
        print!("{question}");
        let _ = std::io::stdout().flush();
        let mut s = String::new();
        let _ = std::io::stdin().lock().read_line(&mut s);
        s
    }
}

async fn serve(paths: Vec<String>, cfg: Config) -> ExitCode {
    let log = Arc::new(Logger::new(cfg.log_level));
    let listener = match server::bind(&cfg.listen.host, cfg.listen.port).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("listen {}: {e}", cfg.listen);
            return ExitCode::FAILURE;
        }
    };
    let app = match App::new(
        cfg,
        AppOptions {
            log: log.clone(),
            maintenance: true,
            zero_copy_everywhere: false,
        },
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let objects = match &app.cache {
        Some(c) => c.db.summary().await.ok().map(|s| (s.objects, s.bytes)),
        None => None,
    };
    log.always(Level::Info, &startup_line(&app.config(), objects));
    app.start_background();

    #[cfg(unix)]
    {
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while hup.recv().await.is_some() {
                reload(&app, &paths);
            }
        });
    }

    let shutdown = {
        let log = log.clone();
        async move {
            #[cfg(unix)]
            {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("signal");
                tokio::select! {
                    _ = term.recv() => log.info("[Server] SIGTERM: draining (at most 25s)"),
                    _ = tokio::signal::ctrl_c() => log.info("[Server] SIGINT: draining (at most 25s)"),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    };
    server::serve(listener, app.clone(), shutdown).await;
    let _ = tokio::time::timeout(server::SHUTDOWN_DRAIN, app.shutdown()).await;
    ExitCode::SUCCESS
}

/// SIGHUP (K13): an invalid configuration is rejected as a whole.
fn reload(app: &Arc<App>, paths: &[String]) {
    let next = match config::load(paths) {
        Ok(c) => c,
        Err(e) => {
            app.log.error(&format!(
                "[Server] reload rejected, keeping the running configuration: {e}"
            ));
            return;
        }
    };
    let sources = next.sources.join(", ");
    let notes = app.apply(next);
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        format!(" ({})", notes.join("; "))
    };
    app.log.always(
        Level::Info,
        &format!("[Server] configuration reloaded from {sources}{suffix}"),
    );
    for l in startup_line(&app.config(), None).lines().skip(1) {
        app.log
            .always(Level::Info, &format!("[Server] {}", l.trim()));
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    for w in match config::check_legacy_env(|k| std::env::var(k).ok()) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    } {
        eprintln!("{w}");
    }
    let paths = config::config_paths(
        &cli.config,
        std::env::var("SAILFISH_CONFIG").ok().as_deref(),
    );
    let cfg = match config::load(&paths) {
        Ok(c) => c,
        Err(e) => {
            // Fail closed with a one-line reason (K2).
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async move {
        let code = match cli.command {
            None | Some(Command::Serve) => return serve(paths, cfg).await,
            Some(Command::Cache(c)) => {
                let mut io = Terminal;
                match c {
                    CacheCmd::Remove {
                        image,
                        with_shared,
                        confirm,
                    } => {
                        let cmd = CacheCommand::Remove {
                            image,
                            with_shared,
                            yes: confirm.yes,
                            dry_run: confirm.dry_run,
                        };
                        cli::run(&cmd, &cfg, &mut io).await
                    }
                    CacheCmd::Clean { confirm } => {
                        cli::run(
                            &CacheCommand::Clean {
                                yes: confirm.yes,
                                dry_run: confirm.dry_run,
                            },
                            &cfg,
                            &mut io,
                        )
                        .await
                    }
                    CacheCmd::List => cli::run(&CacheCommand::List, &cfg, &mut io).await,
                    CacheCmd::Stats => cli::run(&CacheCommand::Stats, &cfg, &mut io).await,
                    CacheCmd::Pull {
                        image,
                        platform,
                        all_platforms,
                    } => {
                        pull::run(
                            &PullCommand {
                                image,
                                platforms: platform,
                                all_platforms,
                            },
                            &cfg,
                            &mut io,
                        )
                        .await
                    }
                }
            }
        };
        ExitCode::from(code as u8)
    })
}
