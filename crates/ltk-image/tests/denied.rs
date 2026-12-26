//! Isolated session bus policy test. Does not touch the user's desktop.
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Bus(Child);
impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn bus_denial_does_not_publish_a_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("policy.conf");
    let output = dir.path().join("denied.png");
    std::fs::write(
        &config,
        r#"<busconfig>
        <type>session</type>
        <listen>unix:tmpdir=/tmp</listen>
        <policy context="default">
          <allow user="TEST_UID"/>
          <allow own="*"/>
          <allow send_destination="*"/>
          <allow receive_sender="*"/>
          <deny send_interface="org.freedesktop.portal.Screenshot" send_member="Screenshot"/>
        </policy>
    </busconfig>"#
            .replace("TEST_UID", &rustix::process::getuid().as_raw().to_string()),
    )?;
    let mut bus = Bus(Command::new("dbus-daemon")
        .args(["--nofork", "--print-address=1", "--config-file"])
        .arg(config)
        .stdout(Stdio::piped())
        .spawn()?);
    let mut address = String::new();
    BufReader::new(bus.0.stdout.take().ok_or("missing bus address")?).read_line(&mut address)?;
    let address = address.trim();
    if !address.starts_with("unix:") {
        return Err("no isolated bus".into());
    }
    // Only reserve the name. The real bus daemon must refuse delivery.
    let _owner = zbus::connection::Builder::address(address)?
        .name("org.freedesktop.portal.Desktop")?
        .build()
        .await?;
    let cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_ltk-image"))
        .env("DBUS_SESSION_BUS_ADDRESS", address)
        .args(["capture", "--accept-portal-file", "-o"])
        .arg(&output)
        .kill_on_drop(true)
        .output();
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), cmd).await??;
    assert!(!result.status.success());
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(message.contains("AccessDenied"), "{message}");
    assert!(!output.try_exists()?);
    Ok(())
}
