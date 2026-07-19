//! Compare tab (Section 5.6): two drop slots, one answer. The actual
//! comparison logic lives in `easykeyzy::compare`; this file renders state
//! and dispatches to it.

use std::path::PathBuf;

use eframe::egui;

use easykeyzy::compare::{self, CompareOutcome};
use easykeyzy::hashing::Progress;
use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::jobs::{Job, JobEvent};

#[derive(Debug, Clone, Copy)]
enum CompareProgress {
    A(Progress),
    B(Progress),
}

#[derive(Default)]
pub struct CompareTab {
    slot_a: Option<PathBuf>,
    slot_b: Option<PathBuf>,
    job: Option<Job<CompareProgress, CompareOutcome>>,
    progress_a: Option<Progress>,
    progress_b: Option<Progress>,
    result: Option<CompareOutcome>,
    error: Option<String>,
}

impl CompareTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang) {
        self.poll_job(ui);

        ui.columns(2, |columns| {
            self.show_slot(&mut columns[0], lang, true);
            self.show_slot(&mut columns[1], lang, false);
        });

        let running = self.job.is_some();
        let ready = self.slot_a.is_some() && self.slot_b.is_some();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    ready && !running,
                    egui::Button::new(i18n::t(lang, Key::CompareButton)),
                )
                .clicked()
            {
                self.start_compare();
            }
            if running
                && ui.button(i18n::t(lang, Key::CancelButton)).clicked()
                && let Some(job) = &self.job
            {
                job.cancel();
            }
        });

        if running {
            for progress in [self.progress_a, self.progress_b].into_iter().flatten() {
                let fraction = if progress.bytes_total > 0 {
                    progress.bytes_done as f32 / progress.bytes_total as f32
                } else {
                    0.0
                };
                ui.add(egui::ProgressBar::new(fraction));
            }
        }

        if let Some(reason) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(0xc0, 0x30, 0x30), reason);
        }

        if let Some(outcome) = &self.result {
            ui.separator();
            self.show_result(ui, lang, outcome);
        }
    }

    fn show_slot(&mut self, ui: &mut egui::Ui, lang: Lang, is_a: bool) {
        let path = if is_a { &self.slot_a } else { &self.slot_b };
        let prompt_key = if is_a {
            Key::CompareDropSlotA
        } else {
            Key::CompareDropSlotB
        };
        let text = path
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| i18n::t(lang, prompt_key).to_string());

        ui.group(|ui| {
            let size = egui::vec2(ui.available_width(), 120.0);
            let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
            ui.painter().rect_stroke(
                rect,
                6.0,
                egui::Stroke::new(1.5, ui.visuals().weak_text_color()),
                egui::StrokeKind::Inside,
            );
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                text,
                egui::FontId::proportional(14.0),
                ui.visuals().text_color(),
            );
            if response.clicked()
                && let Some(picked) = rfd::FileDialog::new().pick_file()
            {
                if is_a {
                    self.slot_a = Some(picked);
                } else {
                    self.slot_b = Some(picked);
                }
                self.result = None;
                self.error = None;
            }
        });
    }

    fn show_result(&self, ui: &mut egui::Ui, lang: Lang, outcome: &CompareOutcome) {
        let text = match outcome {
            CompareOutcome::Identical { .. } => i18n::t(lang, Key::CompareResultIdentical),
            CompareOutcome::Different { .. } => i18n::t(lang, Key::CompareResultDifferent),
            CompareOutcome::DifferentSizes { .. } => {
                i18n::t(lang, Key::CompareResultDifferentSizes)
            }
        };
        let color = match outcome {
            CompareOutcome::Identical { .. } => egui::Color32::from_rgb(0x2e, 0x8b, 0x57),
            _ => egui::Color32::from_rgb(0xc0, 0x30, 0x30),
        };
        ui.colored_label(color, egui::RichText::new(text).heading());
        ui.label(i18n::t(lang, Key::CompareExplainer));
        ui.collapsing(i18n::t(lang, Key::DetailsLabel), |ui| {
            ui.monospace(format!("{outcome:#?}"));
        });
    }

    fn poll_job(&mut self, ui: &mut egui::Ui) {
        let Some(job) = &self.job else { return };
        let mut finished = false;
        while let Ok(event) = job.events.try_recv() {
            match event {
                JobEvent::Progress(CompareProgress::A(p)) => self.progress_a = Some(p),
                JobEvent::Progress(CompareProgress::B(p)) => self.progress_b = Some(p),
                JobEvent::Done(outcome) => {
                    self.result = Some(outcome);
                    self.error = None;
                    finished = true;
                }
                JobEvent::Failed(reason) => {
                    self.error = Some(reason);
                    finished = true;
                }
            }
        }
        if finished {
            self.job = None;
            self.progress_a = None;
            self.progress_b = None;
        } else {
            ui.ctx().request_repaint();
        }
    }

    fn start_compare(&mut self) {
        let (Some(a), Some(b)) = (self.slot_a.clone(), self.slot_b.clone()) else {
            return;
        };
        self.result = None;
        self.error = None;
        self.job = Some(Job::spawn(move |cancel, on_progress| {
            compare::compare_files(
                &a,
                &b,
                cancel,
                |p| on_progress(CompareProgress::A(p)),
                |p| on_progress(CompareProgress::B(p)),
            )
            .map_err(|e| e.to_string())
        }));
    }
}
