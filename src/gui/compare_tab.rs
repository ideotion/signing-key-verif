//! Compare tab (Section 5.6). Built out in Phase 5; this is a placeholder
//! shell so the tab exists and the app compiles and runs end to end.

use eframe::egui;

use easykeyzy::i18n::{self, Key, Lang};

#[derive(Default)]
pub struct CompareTab {}

impl CompareTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.label(i18n::t(lang, Key::ComingInALaterPhase));
    }
}
