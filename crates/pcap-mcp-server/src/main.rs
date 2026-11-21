//! Process entry point: start, serve, stop.
//!
//! Nothing is decided in this file. It reads the operator's arguments, asks the
//! bootstrap to turn them into a wired application, moves the protocol handler
//! onto the stdio transport and hands the running service to the shutdown
//! sequence. Logging is installed before anything is built and always writes to
//! stderr, because stdout is the protocol channel and one stray line would
//! break a client's parser.
mod bootstrap;
mod composition;
mod shutdown;

use clap::Parser;
use rmcp::ServiceExt;
use std::time::Duration;

/// How long the runtime gets to say good-bye once the stop sequence is over.
///
/// Everything the process owns by then has been handed back: the analyses were
/// drained, their engine children terminated and reaped, and the transport
/// closed. What can still be running is a read waiting on a client that stopped
/// answering, and waiting longer for it would only delay a decided exit.
const GOODBYE: Duration = Duration::from_secs(1);

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let arguments = bootstrap::Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let started = std::time::Instant::now();
    let promised = runtime.block_on(serve(&arguments))?;
    // Dropping a runtime waits for the tasks and blocking reads it started, so
    // an unbounded good-bye would let a wedged input pipe decide when the
    // process may leave. The promise the configuration made covers the whole
    // stop, which is why only the unused part of it is offered here.
    runtime.shutdown_timeout(promised.saturating_sub(started.elapsed()).min(GOODBYE));
    Ok(())
}

/// Starts, serves and stops, returning the grace the stop sequence was given.
async fn serve(
    arguments: &bootstrap::Cli,
) -> Result<Duration, Box<dyn std::error::Error + Send + Sync>> {
    let composition::Application {
        server,
        tasks,
        grace,
    } = bootstrap::startup(arguments).await?;
    // Armed before the transport is taken over, so a stop noticed during a slow
    // handshake is answered as promptly as one noticed in the middle of a scan.
    let mut stopping = shutdown::Watcher::new();
    let running = server.serve(rmcp::transport::stdio()).await?;
    // A client that closes the transport has left, which is a stop notice just
    // like a signal: the loop is watched, not merely held, so the process does
    // not outlive the reader whose requests it was answering.
    let transport = running.cancellation_token();
    let ended = tokio::spawn(running.waiting());
    shutdown::run(transport, ended, &mut stopping, &tasks, grace).await;
    Ok(grace)
}
