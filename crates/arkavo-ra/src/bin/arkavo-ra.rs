//! `arkavo-ra` process entry. The runtime is built by hand so the binary has no `expect`.

use clap::Parser;

fn main() {
    let cli = match arkavo_ra::Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            std::process::exit(err.exit_code());
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("runtime: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = runtime.block_on(arkavo_ra::run(cli)) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
