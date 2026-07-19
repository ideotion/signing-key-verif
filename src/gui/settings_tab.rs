//! Settings tab (Section 5.8). Built out in Phase 5; this is a placeholder
//! shell so the tab exists and the app compiles and runs end to end.

use eframe::egui;

use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::settings::Settings;

#[derive(Default)]
pub struct SettingsTab {}

impl SettingsTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang, _settings: &mut Settings) {
        ui.label(i18n::t(lang, Key::ComingInALaterPhase));
    }
}
