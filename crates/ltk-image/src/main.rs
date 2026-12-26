//! On-demand screenshot and image processing utility.
mod edit;
mod portal;
mod raster;
#[cfg(feature = "desktop-gui")]
mod view;
use clap::{Parser, Subcommand};
use ltk_platform::ScreenshotBackend;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
fn check_cancelled() -> Result<()> {
    if INTERRUPTED.load(Ordering::Relaxed) {
        return Err("interrupted".into());
    }
    Ok(())
}
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Check the desktop portal without requesting an image.
    Probe,
    /// Open a floating image or plain-text document preview.
    #[cfg(feature = "desktop-gui")]
    Preview { input: PathBuf },
    /// Select a region, window or screen in the system dialog.
    Capture {
        /// Accept that the system portal may save its own original file.
        #[arg(long, required = true)]
        accept_portal_file: bool,
        #[command(flatten)]
        output: Output,
    },
    /// Process one image or stitch overlapping frames in top-to-bottom order.
    Edit {
        #[arg(required=true,num_args=1..=32)]
        inputs: Vec<PathBuf>,
        #[command(flatten)]
        output: Output,
    },
}
#[derive(clap::Args)]
struct Output {
    /// New private PNG file. Existing paths are refused.
    #[arg(short, long)]
    output: PathBuf,
    /// Repeat mask,x,y,w,h | mosaic,x,y,w,h | arrow,x,y,x2,y2 | text,x,y,label | undo
    #[arg(long = "op")]
    ops: Vec<String>,
    /// Trusted local font for text labels.
    #[arg(long)]
    font: Option<PathBuf>,
}
fn main() -> Result<()> {
    let runtime;
    let (inputs, options) = match Cli::parse().command {
        #[cfg(feature = "desktop-gui")]
        Command::Preview { input } => return view::show(&input),
        Command::Probe => {
            println!(
                "{} available={}",
                portal::Portal.name(),
                portal::Portal.is_available()
            );
            return Ok(());
        }
        Command::Capture { output, .. } => {
            eprintln!("System portal may retain an original. Sensitive windows cannot be detected. Avoid passwords and secrets.");
            runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()?;
            let mut interrupt = runtime.block_on(async {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            })?;
            let path = runtime.block_on(portal::capture(&mut interrupt))?;
            // Tokio retains SIGINT handling after the portal request. Keep listening
            // during decode and rendering, including before publishing the PNG.
            runtime.spawn(async move {
                if interrupt.recv().await.is_some() {
                    INTERRUPTED.store(true, Ordering::Relaxed);
                }
            });
            (vec![path], output)
        }
        Command::Edit { inputs, output } => (inputs, output),
    };
    let mut frames = inputs.iter().map(|p| raster::load(p));
    let mut img = frames.next().ok_or("no input")??;
    for frame in frames {
        img = raster::stitch(img, frame?)?;
    }
    println!("{} x {} px", img.width(), img.height());
    check_cancelled()?;
    edit::apply(&mut img, &options.ops, options.font.as_deref())?;
    raster::export(&img, &options.output)
}

#[cfg(test)]
mod tests;
