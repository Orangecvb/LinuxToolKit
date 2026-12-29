//! On-demand screenshot and image processing utility.
mod desktop;
mod edit;
mod ocr;
mod portal;
mod raster;
#[cfg(feature = "recording")]
mod recording;
mod translate;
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
    /// Capture or export a local desktop recording.
    #[cfg(feature = "recording")]
    #[command(subcommand)]
    Recording(recording::Command),
    /// Check the desktop portal without requesting an image.
    Probe,
    /// Recognize a local image or regular table offline using Tesseract 5.
    Ocr(ocr::Options),
    /// Translate text or overlay translated lines on a local screenshot.
    Translate(Box<translate::Options>),
    /// Print active GNOME screens in input order, without device identifiers.
    Layout,
    /// Combine individually authorized full-screen files using GNOME geometry.
    Desktop {
        #[arg(required=true,num_args=1..=16)]
        inputs: Vec<PathBuf>,
        #[command(flatten)]
        output: Output,
    },
    /// Open a floating image or plain-text document preview.
    #[cfg(feature = "desktop-gui")]
    Preview {
        input: PathBuf,
        /// Only explicitly selected, bounded regular PNG/JPEG/TXT files. No symlinks.
        #[arg(long)]
        strict_local: bool,
        /// Emit one readiness marker only after a strict preview is shown.
        #[arg(long, requires = "strict_local")]
        report_ready: bool,
    },
    /// Select one saved screenshot per GNOME monitor using the system file chooser.
    ChooseDesktop {
        #[command(flatten)]
        output: Output,
    },
    /// Select a region, window or screen in the system dialog.
    Capture {
        /// Accept that the system portal may save its own original file.
        #[arg(long, required = true)]
        accept_portal_file: bool,
        /// GNOME: request one authorized full-screen selection per display, in layout order.
        #[arg(long)]
        all_screens: bool,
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
    /// Crop x,y,width,height before editing. Applied to every scroll frame or the combined desktop.
    #[arg(long)]
    crop: Option<raster::Crop>,
    /// Repeat mask,x,y,w,h | mosaic,x,y,w,h | arrow,x,y,x2,y2 | text,x,y,label | undo
    #[arg(long = "op")]
    ops: Vec<String>,
    /// Trusted local font for text labels.
    #[arg(long)]
    font: Option<PathBuf>,
}
fn interruptible_runtime() -> Result<(tokio::runtime::Runtime, tokio::sync::oneshot::Receiver<()>)>
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let mut interrupt = runtime.block_on(async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
    })?;
    // One listener covers the operation through output publication.
    let (cancel, cancelled) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        interrupt.recv().await;
        INTERRUPTED.store(true, Ordering::Relaxed);
        let _ = cancel.send(());
    });
    Ok((runtime, cancelled))
}

fn main() -> Result<()> {
    let runtime;
    let command = Cli::parse().command;
    let all_screens = matches!(
        command,
        Command::Capture {
            all_screens: true,
            ..
        } | Command::ChooseDesktop { .. }
    );
    let choose = matches!(command, Command::ChooseDesktop { .. });
    let (mut img, options) = match command {
        #[cfg(feature = "recording")]
        Command::Recording(command) => return recording::run(command),
        Command::Ocr(options) => return ocr::run(options),
        Command::Translate(options) => return translate::run(*options),
        #[cfg(feature = "desktop-gui")]
        Command::Preview {
            input,
            strict_local,
            report_ready,
        } => {
            return view::show(&input, strict_local, report_ready);
        }
        Command::Layout => {
            desktop::print(&desktop::current()?);
            return Ok(());
        }
        Command::Desktop { inputs, output } => {
            let screens = desktop::current()?;
            let img = desktop::compose(&screens, inputs.iter().map(|p| raster::load(p)))?;
            (raster::crop(img, output.crop)?, output)
        }
        Command::Probe => {
            println!(
                "{} available={}",
                portal::Portal.name(),
                portal::Portal.is_available()
            );
            return Ok(());
        }
        Command::Capture { output, .. } | Command::ChooseDesktop { output } => {
            if !choose {
                eprintln!("System portal may retain an original. Sensitive windows cannot be detected. Avoid passwords and secrets.");
            }
            let mut cancelled;
            (runtime, cancelled) = interruptible_runtime()?;
            let img = if all_screens {
                let screens = desktop::current()?;
                desktop::print(&screens);
                let frames = (0..screens.len()).map(|index| {
                    if !choose && index > 0 {
                        // GNOME may still be closing the previous selection overlay.
                        std::thread::sleep(std::time::Duration::from_millis(350));
                    }
                    eprintln!("Select screen {} of {}", index + 1, screens.len());
                    let title = choose.then(|| screens[index].title(index + 1));
                    let path =
                        runtime.block_on(portal::select(&mut cancelled, title.as_deref()))?;
                    raster::load(&path)
                });
                let combined = desktop::compose(&screens, frames)?;
                if desktop::current()? != screens {
                    return Err("display layout changed during capture".into());
                }
                combined
            } else {
                let path = runtime.block_on(portal::select(&mut cancelled, None))?;
                raster::load(&path)?
            };
            (raster::crop(img, output.crop)?, output)
        }
        Command::Edit { inputs, output } => {
            let mut frames = inputs
                .iter()
                .map(|p| raster::crop(raster::load(p)?, output.crop));
            let mut img = frames.next().ok_or("no input")??;
            for frame in frames {
                img = raster::stitch(img, frame?)?;
            }
            (img, output)
        }
    };
    println!("{} x {} px", img.width(), img.height());
    check_cancelled()?;
    edit::apply(&mut img, &options.ops, options.font.as_deref())?;
    raster::export(&img, &options.output)
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "desktop-gui"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod preview_cli_tests {
    use super::*;

    #[test]
    fn legacy_preview_and_strict_ready_options_are_compatible() {
        let legacy = Cli::try_parse_from(["ltk-image", "preview", "relative.txt"]).unwrap();
        assert!(matches!(
            legacy.command,
            Command::Preview {
                strict_local: false,
                report_ready: false,
                ..
            }
        ));
        let strict = Cli::try_parse_from([
            "ltk-image",
            "preview",
            "--strict-local",
            "--report-ready",
            "--",
            "/fixture/one.PNG",
        ])
        .unwrap();
        assert!(matches!(
            strict.command,
            Command::Preview {
                strict_local: true,
                report_ready: true,
                ..
            }
        ));
        let strict_no_report = Cli::try_parse_from([
            "ltk-image",
            "preview",
            "--strict-local",
            "--",
            "/fixture/one.TXT",
        ])
        .unwrap();
        assert!(matches!(
            strict_no_report.command,
            Command::Preview {
                strict_local: true,
                report_ready: false,
                ..
            }
        ));
        assert!(Cli::try_parse_from([
            "ltk-image",
            "preview",
            "--report-ready",
            "--",
            "/fixture/one.txt"
        ])
        .is_err());
    }
}
