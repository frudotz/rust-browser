//! Putting a release into /Applications.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context};

use crate::{APP_NAME, EXECUTABLE};

/// What the executable was called while the browser was Bark.
const OLD_EXECUTABLE: &str = "bark-browser";

/// The copy lands next to the old bundle first, so a failed copy leaves a
/// working install behind.
pub fn install(app: &Path) -> anyhow::Result<PathBuf> {
    // Under either name: a copy installed before the rename still runs as
    // the old one, and would be replaced under its feet.
    for executable in [EXECUTABLE, OLD_EXECUTABLE] {
        let running = Command::new("pgrep")
            .args(["-x", executable])
            .output()
            .context("could not run pgrep")?;
        if running.status.success() {
            bail!("{APP_NAME} is running; quit it first");
        }
    }
    let applications = Path::new("/Applications");
    let installed = applications.join(format!("{APP_NAME}.app"));
    let incoming = applications.join(format!(".{APP_NAME}.incoming.app"));
    let _ = fs::remove_dir_all(&incoming);
    // ditto keeps the framework's symlinks and the signature intact.
    let status = Command::new("ditto")
        .arg(app)
        .arg(&incoming)
        .status()
        .context("could not run ditto")?;
    anyhow::ensure!(status.success(), "could not copy to {}", incoming.display());
    if installed.exists() {
        fs::remove_dir_all(&installed)?;
    }
    fs::rename(&incoming, &installed)?;
    Ok(installed)
}
