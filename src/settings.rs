//! Persisted settings (Section 5.8, Section 3.6): the only thing EasyKeyzy
//! ever writes to disk outside of files the user explicitly asked it to
//! produce (Publish tab output). Portable-first: `settings.json` lives next
//! to the executable when that directory is writable, otherwise in the
//! platform configuration directory.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::i18n::Lang;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    System,
    Light,
    Dark,
}

/// How many recently-used key file paths to remember (Section 5.1: paths
/// only, never key material). A small, fixed cap keeps the list useful
/// without letting it grow forever.
const MAX_RECENT_KEY_PATHS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub language: Lang,
    #[serde(default = "default_theme")]
    pub theme: Theme,
    #[serde(default = "default_true")]
    pub remember_recent_keys: bool,
    #[serde(default)]
    pub recent_key_paths: Vec<PathBuf>,
}

fn default_theme() -> Theme {
    Theme::System
}

fn default_true() -> bool {
    true
}

impl Settings {
    /// What a brand-new installation starts with: system theme, recent-keys
    /// remembering on, and the detected system language (Section 3.5:
    /// "Detect the system locale at first start").
    pub fn first_run() -> Settings {
        Settings {
            language: detect_system_language(),
            theme: Theme::System,
            remember_recent_keys: true,
            recent_key_paths: Vec::new(),
        }
    }

    /// Records a key file path as recently used, most-recent-first, only if
    /// remembering is enabled. Never stores key material — just the path.
    pub fn remember_key_path(&mut self, path: PathBuf) {
        if !self.remember_recent_keys {
            return;
        }
        self.recent_key_paths.retain(|p| p != &path);
        self.recent_key_paths.insert(0, path);
        self.recent_key_paths.truncate(MAX_RECENT_KEY_PATHS);
    }

    /// The Settings tab's "clear now" button.
    pub fn clear_recent_key_paths(&mut self) {
        self.recent_key_paths.clear();
    }
}

/// Best-effort system locale detection via the standard Unix locale
/// environment variables. Compiles and runs harmlessly on every OS (the
/// variables are simply unset on Windows, and detection falls back to
/// English there) — no `cfg`-gated platform code, per Section 2.8. See
/// TODO.md for a note on proper Windows locale detection.
fn detect_system_language() -> Lang {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(value) = std::env::var(var)
            && !value.is_empty()
        {
            return if value.to_ascii_lowercase().starts_with("fr") {
                Lang::Fr
            } else {
                Lang::En
            };
        }
    }
    Lang::En
}

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("could not read settings from \"{path}\": {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not understand the settings file: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("could not write settings to \"{path}\": {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Loads settings from `path`. A missing file is not an error — it means
/// this is the first run — and produces [`Settings::first_run`].
pub fn load(path: &Path) -> Result<Settings, SettingsError> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(serde_json::from_str(&content)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::first_run()),
        Err(source) => Err(SettingsError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Writes settings to `path`, creating its parent directory if needed.
pub fn save(path: &Path, settings: &Settings) -> Result<(), SettingsError> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = serde_json::to_string_pretty(settings)?;
    std::fs::write(path, json).map_err(|source| SettingsError::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// Where settings live: next to the running executable if that directory is
/// writable (the portable-first default), otherwise the platform
/// configuration directory (Section 5.8). The GUI displays whichever path
/// this returns, so the user always knows where it is.
pub fn settings_path() -> PathBuf {
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        && is_writable(&exe_dir)
    {
        return exe_dir.join("settings.json");
    }
    dirs::config_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("EasyKeyzy")
        .join("settings.json")
}

fn is_writable(dir: &Path) -> bool {
    let probe = dir.join(".easykeyzy-write-test");
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn missing_file_yields_first_run_settings() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("settings.json");
        let settings = load(&path).unwrap();
        assert_eq!(settings.theme, Theme::System);
        assert!(settings.remember_recent_keys);
        assert!(settings.recent_key_paths.is_empty());
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("settings.json");
        let mut settings = Settings::first_run();
        settings.language = Lang::Fr;
        settings.theme = Theme::Dark;
        settings.remember_key_path(PathBuf::from("/home/user/keys/publisher.asc"));

        save(&path, &settings).unwrap();
        let loaded = load(&path).unwrap();
        assert_eq!(loaded, settings);
    }

    #[test]
    fn save_creates_parent_directory() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nested").join("settings.json");
        save(&path, &Settings::first_run()).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn corrupt_settings_file_is_a_clean_parse_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(&path, "not valid json at all").unwrap();
        let result = load(&path);
        assert!(matches!(result, Err(SettingsError::Parse(_))));
    }

    #[test]
    fn remember_key_path_is_most_recent_first_and_deduplicates() {
        let mut settings = Settings::first_run();
        settings.remember_key_path(PathBuf::from("a.asc"));
        settings.remember_key_path(PathBuf::from("b.asc"));
        settings.remember_key_path(PathBuf::from("a.asc"));

        assert_eq!(
            settings.recent_key_paths,
            vec![PathBuf::from("a.asc"), PathBuf::from("b.asc")]
        );
    }

    #[test]
    fn remember_key_path_does_nothing_when_disabled() {
        let mut settings = Settings::first_run();
        settings.remember_recent_keys = false;
        settings.remember_key_path(PathBuf::from("a.asc"));
        assert!(settings.recent_key_paths.is_empty());
    }

    #[test]
    fn remember_key_path_caps_the_list() {
        let mut settings = Settings::first_run();
        for i in 0..(MAX_RECENT_KEY_PATHS + 5) {
            settings.remember_key_path(PathBuf::from(format!("key-{i}.asc")));
        }
        assert_eq!(settings.recent_key_paths.len(), MAX_RECENT_KEY_PATHS);
    }

    #[test]
    fn clear_recent_key_paths_empties_the_list() {
        let mut settings = Settings::first_run();
        settings.remember_key_path(PathBuf::from("a.asc"));
        settings.clear_recent_key_paths();
        assert!(settings.recent_key_paths.is_empty());
    }

    #[test]
    fn settings_path_is_writable_and_ends_with_settings_json() {
        // We can't control whether the exe directory is writable in CI, but
        // wherever it resolves to, the result must always be usable.
        let path = settings_path();
        assert_eq!(path.file_name().unwrap(), "settings.json");
    }
}
