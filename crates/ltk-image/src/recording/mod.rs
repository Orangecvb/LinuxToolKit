//! Local ScreenCast recording and export.
mod output;
mod pipeline;
mod portal;
mod studio;

use crate::Result;
use clap::{Args, Subcommand, ValueEnum};
use output::{Destination, Format, Scratch};
use std::{path::PathBuf, time::Duration};
use tokio::signal::unix::{signal, SignalKind};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Inspect ScreenCast and media support without requesting screen sharing.
    Probe,
    /// Record a single source chosen in the system sharing dialog.
    Record(Record),
    /// Export a local Matroska recording, including a recoverable interrupted file.
    Export {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Preview or export an edited recording: crop, auto-scale, optional keystrokes.
    Studio(studio::Studio),
}

#[derive(ValueEnum, Clone, Copy)]
enum Source {
    Screen,
    Window,
}

#[derive(Args)]
pub(crate) struct Record {
    #[arg(long, value_enum, default_value = "screen")]
    source: Source,
    /// Record only x,y,width,height in source pixels, measured from its top-left.
    #[arg(long, value_name = "X,Y,WIDTH,HEIGHT")]
    region: Option<Crop>,
    /// Capture PulseAudio/PipeWire audio from the default input or a named source.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "default")]
    audio: Option<String>,
    /// Include the pointer in the recording.
    #[arg(long)]
    cursor: bool,
    /// Stop after this many seconds of recording. Ctrl+C stops and saves early.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
    seconds: Option<u64>,
    /// New private output file with a .mkv, .mp4, .gif or .webp extension.
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Clone, Copy)]
struct Crop {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

impl std::str::FromStr for Crop {
    type Err = &'static str;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let mut parts = value.split(',').map(str::parse::<u32>);
        let (Some(Ok(x)), Some(Ok(y)), Some(Ok(width)), Some(Ok(height)), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err("expected four unsigned integers: x,y,width,height");
        };
        if width == 0
            || height == 0
            || x.checked_add(width).is_none()
            || y.checked_add(height).is_none()
        {
            return Err("invalid region dimensions");
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }
}

impl Crop {
    fn margins(self, width: u32, height: u32) -> std::result::Result<[u32; 4], &'static str> {
        let right = width
            .checked_sub(self.x + self.width)
            .ok_or("region extends past source width")?;
        let bottom = height
            .checked_sub(self.y + self.height)
            .ok_or("region extends past source height")?;
        Ok([self.x, self.y, right, bottom])
    }
}

pub(crate) fn run(command: Command) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match command {
            Command::Probe => {
                let (version, sources, cursors) = portal::Portal::connect().await?.capabilities().await?;
                println!("ScreenCast Portal v{version}, source mask={sources:#x}, cursor mask={cursors:#x}");
                pipeline::check_plugins(false)?;
                println!("GStreamer PipeWire/Matroska capture elements available");
                match pipeline::check_plugins(true) {
                    Ok(()) => println!("GStreamer optional audio elements available"),
                    Err(error) => eprintln!("Optional audio unavailable: {error}"),
                }
                for (format, name) in [(Format::Mp4, "MP4"), (Format::Gif, "GIF"), (Format::Webp, "WebP")] {
                    match output::check_encoder(format, false) {
                        Ok(()) => println!("{name} encoder available"),
                        Err(error) => eprintln!("{name} export unavailable: {error}"),
                    }
                }
                Ok(())
            }
            Command::Record(options) => record(options).await,
            Command::Export { input, output } => {
                let destination = Destination::new(&output)?;
                output::check_encoder(destination.format, false)?;
                studio::export_guarded(&input, &destination, None).await
            }
            Command::Studio(options) => studio::run(options).await,
        }
    })
}

async fn record(options: Record) -> Result<()> {
    let destination = Destination::new(&options.output)?;
    if options.audio.is_some() && !destination.format.supports_audio() {
        return Err(
            "choose .mkv or .mp4 to record audio; GIF and WebP are video-only exports".into(),
        );
    }
    pipeline::check_plugins(options.audio.is_some())?;
    output::check_encoder(destination.format, false)?;

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let portal = portal::Portal::connect().await?;
    let path = portal.session_path()?;
    let session = portal.session(&path).await?;
    let mut closed = session.receive_signal("Closed").await?;
    eprintln!("Choose a source in the system sharing dialog. Avoid displaying sensitive content.");
    let stream = tokio::select! {
        biased;
        _ = interrupt.recv() => Err("screen sharing interrupted".into()),
        _ = terminate.recv() => Err("screen sharing interrupted".into()),
        result = tokio::time::timeout(Duration::from_secs(120), portal.open(&path, options.source, options.cursor)) => {
            result.unwrap_or_else(|_| Err("screen sharing permission timed out".into()))
        }
    };
    let result = match stream {
        Ok(stream) => {
            record_stream(
                &options,
                &destination,
                &stream,
                &mut interrupt,
                &mut terminate,
                &mut closed,
            )
            .await
        }
        Err(error) => Err(error),
    };
    portal.close(&session).await;
    let scratch = result?;
    let result = if destination.format == Format::Mkv {
        destination.publish(&scratch.path)
    } else {
        output::export(&scratch.path, &destination, None, || Ok(())).await
    };
    if result.is_err() {
        scratch.preserve();
    }
    result
}

async fn record_stream(
    options: &Record,
    destination: &Destination,
    stream: &portal::Stream,
    interrupt: &mut tokio::signal::unix::Signal,
    terminate: &mut tokio::signal::unix::Signal,
    closed: &mut zbus::proxy::SignalStream<'_>,
) -> Result<Scratch> {
    output::check_space(&destination.parent)?;
    let scratch = Scratch::new(destination)?;
    let capture = pipeline::Capture {
        stream,
        target: &scratch.file,
        directory: &destination.parent,
        region: options.region,
        audio: options.audio.as_deref(),
        duration: options.seconds.map(Duration::from_secs),
    };
    match capture.run(interrupt, terminate, closed).await {
        Ok(()) if scratch.file.metadata().is_ok_and(|file| file.len() > 0) => Ok(scratch),
        Ok(()) => Err("recording did not contain video data".into()),
        Err(error) => {
            scratch.preserve();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_must_fit_negotiated_pixels() -> Result<()> {
        let region: Crop = "10,20,800,600".parse()?;
        assert_eq!(region.margins(810, 626)?, [10, 20, 0, 6]);
        assert!(region.margins(809, 626).is_err());
        assert!(region.margins(810, 619).is_err());
        assert!("0,1,0,2".parse::<Crop>().is_err());
        assert!("4294967295,0,1,2".parse::<Crop>().is_err());
        Ok(())
    }
}
