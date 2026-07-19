//! The application shell: tab bar, theme handling, and dispatch to each
//! tab's own `show` method (Section 4).

use std::path::PathBuf;

use eframe::egui;

use easykeyzy::i18n::{self, Key};
use easykeyzy::settings::{self, Settings, Theme};

use super::{
    batch_tab::BatchTab, compare_tab::CompareTab, publish_tab::PublishTab,
    settings_tab::SettingsTab, verify_tab::VerifyTab,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Verify,
    Batch,
    Compare,
    Publish,
    Settings,
}

pub struct EasyKeyzyApp {
    settings: Settings,
    settings_path: PathBuf,
    active_tab: Tab,
    verify: VerifyTab,
    batch: BatchTab,
    compare: CompareTab,
    publish: PublishTab,
    settings_tab: SettingsTab,
}

impl EasyKeyzyApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let settings_path = settings::settings_path();
        let settings = settings::load(&settings_path).unwrap_or_else(|_| Settings::first_run());
        apply_theme(&cc.egui_ctx, settings.theme);
        Self {
            settings,
            settings_path,
            active_tab: Tab::Verify,
            verify: VerifyTab::default(),
            batch: BatchTab::default(),
            compare: CompareTab::default(),
            publish: PublishTab::default(),
            settings_tab: SettingsTab::default(),
        }
    }
}

fn apply_theme(ctx: &egui::Context, theme: Theme) {
    let preference = match theme {
        Theme::System => egui::ThemePreference::System,
        Theme::Light => egui::ThemePreference::Light,
        Theme::Dark => egui::ThemePreference::Dark,
    };
    ctx.set_theme(preference);
}

impl eframe::App for EasyKeyzyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let lang = self.settings.language;
        // Cheap and idempotent: keeps egui in sync whenever the Settings tab
        // changes the theme, without that tab needing to know about the
        // egui::Context API itself.
        apply_theme(ui.ctx(), self.settings.theme);

        egui::Panel::top("tab_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                for (tab, key) in [
                    (Tab::Verify, Key::TabVerify),
                    (Tab::Batch, Key::TabBatch),
                    (Tab::Compare, Key::TabCompare),
                    (Tab::Publish, Key::TabPublish),
                    (Tab::Settings, Key::TabSettings),
                ] {
                    if ui
                        .selectable_label(self.active_tab == tab, i18n::t(lang, key))
                        .clicked()
                    {
                        self.active_tab = tab;
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| match self.active_tab {
            Tab::Verify => self.verify.show(ui, lang),
            Tab::Batch => self.batch.show(ui, lang),
            Tab::Compare => self.compare.show(ui, lang),
            Tab::Publish => self.publish.show(ui, lang),
            Tab::Settings => {
                self.settings_tab
                    .show(ui, lang, &mut self.settings, &self.settings_path)
            }
        });
    }

    fn on_exit(&mut self) {
        let _ = settings::save(&self.settings_path, &self.settings);
    }
}
