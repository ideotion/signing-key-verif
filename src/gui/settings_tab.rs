//! Settings tab (Section 5.8): language, theme, recent-key-path memory, the
//! active settings-file location, and About.

use std::path::Path;

use eframe::egui;

use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::settings::{Settings, Theme};

#[derive(Default)]
pub struct SettingsTab {}

impl SettingsTab {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        lang: Lang,
        settings: &mut Settings,
        settings_path: &Path,
    ) {
        ui.horizontal(|ui| {
            ui.label(i18n::t(lang, Key::SettingsLanguageLabel));
            if ui
                .selectable_label(settings.language == Lang::En, "English")
                .clicked()
            {
                settings.language = Lang::En;
            }
            if ui
                .selectable_label(settings.language == Lang::Fr, "Français")
                .clicked()
            {
                settings.language = Lang::Fr;
            }
        });

        ui.horizontal(|ui| {
            ui.label(i18n::t(lang, Key::SettingsThemeLabel));
            for (theme, key) in [
                (Theme::System, Key::SettingsThemeSystem),
                (Theme::Light, Key::SettingsThemeLight),
                (Theme::Dark, Key::SettingsThemeDark),
            ] {
                if ui
                    .selectable_label(settings.theme == theme, i18n::t(lang, key))
                    .clicked()
                {
                    settings.theme = theme;
                }
            }
        });

        ui.separator();

        ui.checkbox(
            &mut settings.remember_recent_keys,
            i18n::t(lang, Key::SettingsRememberKeysToggle),
        );
        if ui
            .button(i18n::t(lang, Key::SettingsClearNowButton))
            .clicked()
        {
            settings.clear_recent_key_paths();
        }

        ui.separator();

        ui.horizontal(|ui| {
            ui.label(format!(
                "{}:",
                i18n::t(lang, Key::SettingsFileLocationLabel)
            ));
            super::path_label(ui, settings_path);
        });

        ui.separator();

        ui.heading(i18n::t(lang, Key::SettingsAboutTitle));
        ui.label(format!(
            "EasyKeyzy — {}: {}",
            i18n::t(lang, Key::SettingsVersionLabel),
            env!("CARGO_PKG_VERSION")
        ));
        ui.label(i18n::t(lang, Key::SettingsAboutMission));
        ui.label(i18n::t(lang, Key::SettingsAboutGpl));
        ui.label(i18n::t(lang, Key::SettingsAboutTransparency));
        if ui.link(i18n::t(lang, Key::SettingsAboutRepoLink)).clicked() {
            let _ = open::that("https://github.com/ideotion/Easy-Keyzy");
        }
    }
}
