//! Explicit local process and opt-in HTTP transports. Never pass text or secrets in argv.
use super::{Options, Result};
use std::{
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::{timeout_at, Instant},
};
use url::Url;
use zeroize::Zeroizing;

const MAX_RESPONSE: usize = 256 << 10;
const MEMORY: &str = "https://api.mymemory.translated.net/get";

#[derive(clap::Args, Clone)]
pub(super) struct Backend {
    /// Trusted local argos-translate executable. Also used for fallback if an API fails.
    #[arg(long)]
    local: Option<PathBuf>,
    /// Installed Argos packages directory (defaults to the user's data directory).
    #[arg(long, requires = "local")]
    packages: Option<PathBuf>,
    /// LibreTranslate POST endpoint. HTTPS only, except for literal loopback addresses.
    #[arg(long, conflicts_with = "mymemory")]
    endpoint: Option<String>,
    /// Public MyMemory GET API (query text may be logged). No credentials.
    #[arg(long)]
    mymemory: bool,
    /// Private 0600 LibreTranslate API key file, never sent to another backend.
    #[arg(long, requires = "endpoint")]
    key_file: Option<PathBuf>,
    /// Explicit consent to send unmatched source text to the selected API this run.
    #[arg(long)]
    allow_network: bool,
}

impl Backend {
    pub(super) fn destination(&self) -> Result<Option<Url>> {
        let Some(raw) = (if self.mymemory {
            Some(MEMORY)
        } else {
            self.endpoint.as_deref()
        }) else {
            if self.allow_network {
                return Err("specify a destination for network access".into());
            }
            return Ok(None);
        };
        if !self.allow_network {
            return Err("network access requires --allow-network".into());
        }
        let url = Url::parse(raw).map_err(|_| "invalid API endpoint")?;
        let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("expected HTTPS endpoint without credentials, query or fragment".into());
        }
        Ok(Some(url))
    }

    #[cfg(feature = "desktop-gui")]
    pub(super) fn has_local(&self) -> bool {
        self.local.is_some()
    }

    #[cfg(feature = "desktop-gui")]
    pub(super) fn is_mymemory(&self) -> bool {
        self.mymemory
    }
}

fn key(path: &Path) -> Result<Zeroizing<String>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|_| "cannot open private key file")?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err("expected a private API key file".into());
    }
    let mut data = Zeroizing::new(String::new());
    file.take(4097)
        .read_to_string(&mut data)
        .map_err(|_| "invalid API key file")?;
    if data.len() > 4096
        || data.trim().is_empty()
        || !data.trim().bytes().all(|c| c.is_ascii_graphic())
    {
        return Err("invalid API key".into());
    }
    Ok(data)
}

async fn invoke(
    opts: &Options,
    deadline: Instant,
    mut cmd: Command,
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    opts.active(deadline)?;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "translation process unavailable")?;
    let mut stdin = child.stdin.take().ok_or("no process input")?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or("no process output")?
        .take((MAX_RESPONSE + 1) as u64);
    let mut bytes = Zeroizing::new(Vec::new());
    let writer = async move {
        opts.active(deadline)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::Interrupted))?;
        stdin.write_all(input).await?;
        stdin.shutdown().await
    };
    let (_, count) = tokio::try_join!(writer, stdout.read_to_end(&mut bytes))
        .map_err(|_| "translation I/O failed")?;
    if count > MAX_RESPONSE {
        return Err("translation response too large".into());
    }
    if !child.wait().await?.success() {
        return Err("translation process failed".into());
    }
    Ok(bytes)
}

fn validate(text: &str) -> Result<String> {
    let text = text.trim();
    if text.is_empty() || text.contains(char::is_control) {
        return Err("invalid translation response".into());
    }
    Ok(text.to_owned())
}

async fn local(opts: &Options, deadline: Instant, requests: &[String]) -> Result<Vec<String>> {
    opts.active(deadline)?;
    let engine = opts
        .backend
        .local
        .as_ref()
        .ok_or("unmatched text requires --local or an authorized API")?
        .canonicalize()?;
    let packages = opts
        .backend
        .packages
        .clone()
        .or_else(|| {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/share")))
                .map(|p| p.join("argos-translate/packages"))
        })
        .ok_or("specify --packages")?
        .canonicalize()?;
    let home = tempfile::Builder::new()
        .prefix("ltk-translation-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let mut cmd = Command::new(engine);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("LANG", "C.UTF-8")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("ARGOS_DEVICE_TYPE", "cpu")
        .env("ARGOS_PACKAGES_DIR", packages)
        .env("ARGOS_MODEL_PROVIDER", "OPENNMT")
        .env("OMP_NUM_THREADS", "1")
        .args(["--from-lang", &opts.from, "--to-lang", &opts.to]);
    let batch = Zeroizing::new(requests.join("\n"));
    let output = invoke(opts, deadline, cmd, batch.as_bytes()).await?;
    let text = std::str::from_utf8(&output).map_err(|_| "invalid local translation")?;
    let lines = text.lines().map(validate).collect::<Result<Vec<_>>>()?;
    if lines.len() != requests.len() {
        return Err("translator did not preserve line count".into());
    }
    Ok(lines)
}

async fn remote(
    opts: &Options,
    deadline: Instant,
    url: &Url,
    requests: &[String],
) -> Result<Vec<String>> {
    if requests.len() > 32 {
        return Err("at most 32 online segments per operation".into());
    }
    if opts.backend.mymemory && requests.iter().any(|q| q.len() > 500) {
        return Err("MyMemory input exceeds 500 bytes per segment".into());
    }
    let secret = opts.backend.key_file.as_deref().map(key).transpose()?;
    let mut translations = Vec::new();
    for q in requests {
        let mut cmd = Command::new("/usr/bin/curl");
        cmd.env_clear().args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--proto",
            "=https,http",
            "--max-filesize",
            "262144",
            "--write-out",
            "%{response_code}",
            "--url",
            url.as_str(),
        ]);
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("q", q);
        if opts.backend.mymemory {
            cmd.arg("--get");
            form.append_pair("langpair", &format!("{}|{}", opts.from, opts.to));
        } else {
            form.append_pair("source", &opts.from)
                .append_pair("target", &opts.to)
                .append_pair("format", "text");
            if let Some(k) = &secret {
                form.append_pair("api_key", k.trim());
            }
        }
        cmd.args(["--data-binary", "@-"]);
        let body = Zeroizing::new(form.finish());
        let output = invoke(opts, deadline, cmd, body.as_bytes()).await?;
        let bytes = output.strip_suffix(b"200").ok_or("API request rejected")?;
        let json: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| "invalid API response")?;
        let field = if opts.backend.mymemory {
            if json["responseStatus"].as_u64() != Some(200) {
                return Err("public translation failed".into());
            }
            &json["responseData"]["translatedText"]
        } else {
            &json["translatedText"]
        };
        let text = field.as_str().ok_or("missing translation")?;
        if secret.as_ref().is_some_and(|k| text.contains(k.trim())) {
            return Err("unsafe API response".into());
        }
        translations.push(validate(text)?);
    }
    Ok(translations)
}

pub(super) async fn translate(
    opts: &Options,
    requests: &[String],
    deadline: Instant,
) -> Result<(Vec<String>, &'static str)> {
    let destination = opts.backend.destination()?;
    if requests.is_empty() {
        return Ok((vec![], "glossary"));
    }
    if let Some(url) = destination {
        let fallback = opts.backend.local.is_some();
        let until = if fallback {
            deadline - deadline.saturating_duration_since(Instant::now()) / 2
        } else {
            deadline
        };
        match timeout_at(until, remote(opts, until, &url, requests)).await {
            Ok(Ok(lines)) => return Ok((lines, "online")),
            _ if fallback => return Ok((local(opts, deadline, requests).await?, "local-fallback")),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("online translation timed out".into()),
        }
    }
    Ok((local(opts, deadline, requests).await?, "local"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    #[tokio::test]
    async fn mymemory_uses_public_get_query_and_parses_response() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let url = Url::parse(&format!("http://{}/get", listener.local_addr()?))?;
        let handle = thread::spawn(move || -> std::io::Result<String> {
            for _ in 0..300 {
                if let Ok((mut stream, _)) = listener.accept() {
                    stream.set_nonblocking(false)?;
                    let mut reader = BufReader::new(&stream);
                    let mut request = String::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                            break;
                        }
                        request.push_str(&line);
                    }
                    stream.write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"responseStatus\":200,\"responseData\":{\"translatedText\":\"hello\"}}",
                    )?;
                    return Ok(request);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no request received",
            ))
        });
        let cli = crate::Cli::try_parse_from([
            "ltk-image",
            "translate",
            "text",
            "--mymemory",
            "--allow-network",
        ])?;
        let crate::Command::Translate(opts) = cli.command else {
            return Err("wrong command".into());
        };
        let result = remote(
            &opts,
            Instant::now() + Duration::from_secs(5),
            &url,
            &["Hello".into()],
        )
        .await?;
        assert_eq!(result, ["hello"]);
        let request = handle.join().map_err(|_| "mock failed")??;
        let first = request.lines().next().ok_or("missing request line")?;
        assert!(first.starts_with("GET /get?"), "{first}");
        assert!(first.contains("q=Hello"), "{first}");
        assert!(
            first.to_ascii_lowercase().contains("langpair=en%7czh"),
            "{first}"
        );
        assert!(!request.contains("api_key"), "{request}");
        Ok(())
    }
}
