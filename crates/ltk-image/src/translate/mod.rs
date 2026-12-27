//! File translation and the optional Slint workbench share the same bounded operation.
mod backend;
mod glossary;
#[cfg(feature = "desktop-gui")]
mod gui;
mod overlay;
use super::{ocr, raster, Result};
use image::{ImageFormat, RgbImage};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::Instant;

#[derive(clap::Args, Clone)]
pub(crate) struct Options {
    #[arg(skip)]
    stopped: Arc<AtomicBool>,
    /// UTF-8 source file, or a PNG/JPEG with --image.
    input: Option<PathBuf>,
    /// New private text/PNG output. Required outside the workbench.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Source language code.
    #[arg(long, default_value = "en")]
    from: String,
    /// Target language code.
    #[arg(long, default_value = "zh")]
    to: String,
    /// Use OCR and render translated text back into its original line boxes.
    #[arg(long, requires = "input")]
    image: bool,
    /// Source TAB translation pairs (UTF-8).
    #[arg(long)]
    glossary: Option<PathBuf>,
    /// Trusted TrueType font for translated text.
    #[arg(
        long,
        default_value = "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf"
    )]
    font: PathBuf,
    /// Overall deadline including OCR and fallback.
    #[arg(long,default_value_t=45,value_parser=clap::value_parser!(u64).range(1..=180))]
    timeout: u64,
    #[command(flatten)]
    ocr: ocr::Source,
    #[command(flatten)]
    backend: backend::Backend,
    /// Interactive text editor or side-by-side screenshot preview.
    #[cfg(feature = "desktop-gui")]
    #[arg(long)]
    workbench: bool,
    /// Override the system color scheme for this window only.
    #[cfg(feature = "desktop-gui")]
    #[arg(long,requires="workbench",value_parser=["light","dark"])]
    theme: Option<String>,
}

impl Options {
    fn active(&self, deadline: Instant) -> Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Err("translation cancelled".into());
        }
        check(deadline)
    }
}

enum Content {
    Text(String),
    Image(RgbImage),
}
struct Product {
    content: Content,
    route: &'static str,
}

fn check(deadline: Instant) -> Result<()> {
    super::check_cancelled()?;
    if Instant::now() >= deadline {
        return Err("translation timed out".into());
    }
    Ok(())
}

impl Content {
    fn load(options: &Options) -> Result<Self> {
        let path = options.input.as_deref().ok_or("specify an input file")?;
        if options.image {
            Ok(Self::Image(raster::load(path)?))
        } else {
            Ok(Self::Text(
                String::from_utf8(raster::read(path, 16 << 10)?)
                    .map_err(|_| "expected UTF-8 text")?,
            ))
        }
    }

    fn save(&self, path: &Path, deadline: Instant) -> Result<()> {
        raster::publish(
            path,
            || check(deadline),
            |file| {
                match self {
                    Content::Text(s) => file.write_all(s.as_bytes())?,
                    Content::Image(img) => img.write_to(file, ImageFormat::Png)?,
                }
                Ok(())
            },
        )
    }
}

async fn process(opts: &mut Options, source: Content, deadline: Instant) -> Result<Product> {
    opts.active(deadline)?;
    let glossary = glossary::Glossary::load(opts.glossary.as_deref())?;
    let mut boxes = Vec::new();
    let lines: Vec<String> = match &source {
        Content::Text(s) => {
            if s.len() > 16 << 10 {
                return Err("text exceeds 16 KiB".into());
            }
            s.replace("\r\n", "\n")
                .split('\n')
                .map(str::to_owned)
                .collect()
        }
        Content::Image(img) => {
            let data = ocr::tsv(&mut opts.ocr, img, deadline, &opts.stopped).await?;
            boxes = overlay::lines(&data, img.dimensions())?;
            boxes.iter().map(|line| line.text.clone()).collect()
        }
    };
    if lines.len() > 512
        || lines.iter().map(String::len).sum::<usize>() > 16 << 10
        || lines.iter().all(|s| s.trim().is_empty())
        || lines
            .iter()
            .any(|s| s.chars().any(|c| c.is_control() && c != '\t'))
    {
        return Err("invalid or oversized translation input".into());
    }
    let plan = glossary.plan(&lines)?;
    opts.active(deadline)?;
    let (results, route) = backend::translate(opts, &plan.requests, deadline).await?;
    let translated = plan.finish(&results)?;
    opts.active(deadline)?;
    let content = match source {
        Content::Text(_) => Content::Text(translated.join("\n")),
        Content::Image(mut img) => {
            overlay::draw(&mut img, &boxes, &translated, &opts.font)?;
            Content::Image(img)
        }
    };
    opts.active(deadline)?;
    Ok(Product { content, route })
}

async fn execute(
    opts: &mut Options,
    source: Content,
    deadline: Instant,
    cancel: tokio::sync::oneshot::Receiver<()>,
) -> Result<Product> {
    tokio::select! {
        biased;
        _=cancel=>Err("translation cancelled".into()),
        _=tokio::time::sleep_until(deadline)=>Err("translation timed out".into()),
        result=process(opts,source,deadline)=>result,
    }
}

pub(crate) fn run(mut opts: Options) -> Result<()> {
    for lang in [&opts.from, &opts.to] {
        if !(2..=16).contains(&lang.len())
            || !lang.as_bytes()[0].is_ascii_alphabetic()
            || !lang.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("invalid language code".into());
        }
    }
    opts.backend.destination()?;
    #[cfg(feature = "desktop-gui")]
    if opts.workbench {
        return gui::show(opts);
    }
    let output = opts
        .output
        .clone()
        .ok_or("specify a new file with --output")?;
    if output.try_exists()? {
        return Err("output already exists".into());
    }
    let (runtime, cancel) = super::interruptible_runtime()?;
    let deadline = Instant::now() + Duration::from_secs(opts.timeout);
    let source = Content::load(&opts)?;
    let result = runtime.block_on(execute(&mut opts, source, deadline, cancel))?;
    result.content.save(&output, deadline)?;
    eprintln!("translation backend: {}", result.route);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[tokio::test]
    async fn cancelled_job_must_not_reach_api_or_fallback() -> Result<()> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let cli = crate::Cli::try_parse_from([
            "ltk-image",
            "translate",
            "--allow-network",
            "--endpoint",
            &format!("http://{}/translate", listener.local_addr()?),
            "--local",
            "/bin/false",
        ])?;
        let crate::Command::Translate(opts) = cli.command else {
            return Err("wrong command".into());
        };
        opts.stopped.store(true, Ordering::Release);
        let err = backend::translate(
            &opts,
            &["test".into()],
            Instant::now() + Duration::from_millis(200),
        )
        .await
        .err()
        .ok_or("unexpected success")?;
        assert_eq!(err.to_string(), "translation cancelled");
        assert!(listener.accept().is_err());
        Ok(())
    }
}
