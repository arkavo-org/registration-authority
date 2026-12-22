//! `certark` process entry. The runtime is built by hand so the binary has
//! no `expect`.

use std::io::Write;
use std::time::SystemTime;

use certark::cli::{Cli, Command};
use clap::Parser;

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            std::process::exit(err.exit_code());
        }
    };
    let level = if cli.verbose {
        tracing::Level::DEBUG
    } else if cli.quiet {
        tracing::Level::WARN
    } else {
        tracing::Level::INFO
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .with_target(false)
        .without_time()
        .try_init();
    let config_dir = cli.config_dir();
    let outcome = match cli.command {
        Command::Certificates(args) => {
            certark::certificates(&config_dir, args.cert_name.as_deref()).and_then(|summaries| {
                let text = certark::render_certificates(&summaries, SystemTime::now());
                print(&text).map_err(|source| certark::Error::Io {
                    context: "cannot write the list".into(),
                    source,
                })
            })
        }
        Command::Certonly(args) => args.into_options(config_dir).and_then(|options| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|err| certark::Error::Usage(format!("cannot start the runtime: {err}")))?;
            let issued = runtime.block_on(certark::certonly(&options))?;
            let text = format!(
                "Certificate for {} installed (expires {}).\n  Certificate chain: {}\n  Private key:       {}\nA reader that opens the two files separately must check that the key matches the certificate, and retry if it does not.\n",
                issued.names.join(", "),
                certark::chain::format_time(issued.not_after),
                issued.chain_path.display(),
                issued.key_path.display()
            );
            // The pair is installed, so output nobody can read is no failure.
            if let Err(err) = print(&text) {
                // Not `tracing`, which panics when stderr is full as well.
                let _ = writeln!(
                    std::io::stderr(),
                    "certark: the certificate is installed, but the summary could not be written: {err}"
                );
            }
            Ok(())
        }),
    };
    if let Err(err) = outcome {
        eprintln!("certark: {err}");
        std::process::exit(1);
    }
}

/// Writes to stdout and reports a failure, where `print!` would panic.
fn print(text: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}
