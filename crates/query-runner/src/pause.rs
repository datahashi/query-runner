//! The operator's pause, kept on disk so that a restart does not undo it.

use std::fs;
use std::io;
use std::path::PathBuf;

/// The file whose presence means "paused".
const MARKER: &str = "paused";

/// Where the pause is kept. Without a folder it lasts as long as the process.
#[derive(Debug, Clone, Default)]
pub struct PauseFile {
    dir: Option<PathBuf>,
}

impl PauseFile {
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: Some(dir.into()),
        }
    }

    /// Whether a pause outlives a restart.
    pub fn is_durable(&self) -> bool {
        self.dir.is_some()
    }

    /// Whether the operator paused the runner and has not resumed it.
    pub fn is_set(&self) -> bool {
        self.dir
            .as_ref()
            .is_some_and(|dir| dir.join(MARKER).exists())
    }

    /// Writes the pause down. `Ok(false)` when there is no folder to write it in.
    pub fn set(&self) -> io::Result<bool> {
        let Some(dir) = &self.dir else {
            return Ok(false);
        };
        fs::create_dir_all(dir)?;
        fs::write(dir.join(MARKER), b"")?;
        Ok(true)
    }

    /// Forgets the pause.
    pub fn clear(&self) -> io::Result<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        match fs::remove_file(dir.join(MARKER)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }
}
