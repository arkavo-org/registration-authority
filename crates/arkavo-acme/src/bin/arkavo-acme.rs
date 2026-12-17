//! `arkavo-acme` process entry. The runtime is built by hand so the binary has no `expect`.

use clap::Parser;

fn main() {
    let cli = match arkavo_acme::Cli::try_parse() {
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
    match runtime.block_on(arkavo_acme::run(cli)) {
        Ok(issued) => {
            let account = if issued.account_created {
                "created"
            } else {
                "reused"
            };
            println!("account ({account}): {}", issued.account_url);
            println!("order: {}", issued.order_url);
            if let Some(profile) = &issued.profile {
                println!("profile: {profile}");
            }
            println!("private key: {}", issued.key_path.display());
            println!("certificate chain: {}", issued.chain_path.display());
        }
        Err(err) => {
            eprintln!("arkavo-acme: {err}");
            std::process::exit(1);
        }
    }
}
