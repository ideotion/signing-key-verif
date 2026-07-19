//! Batch tab (Section 5.5): hash every file in a folder, or verify every
//! entry in a checksum file. All the actual work happens in
//! `easykeyzy::batch`; this file renders state and dispatches to it.

use std::path::PathBuf;

use eframe::egui;

use easykeyzy::batch::{self, BatchProgress, BatchRow, BatchStatus, BatchSummary};
use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::jobs::{Job, JobEvent};

enum Input {
    Folder(PathBuf),
    ChecksumFile(PathBuf),
}

#[derive(Default)]
pub struct BatchTab {
    input: Option<Input>,
    recurse: bool,
    job: Option<Job<BatchProgress, (Vec<BatchRow>, BatchSummary)>>,
    progress: Option<BatchProgress>,
    result: Option<(Vec<BatchRow>, BatchSummary)>,
    error: Option<String>,
}

impl BatchTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang) {
        self.poll_job(ui);

        // One-time inline explanation of "checksum" on first contact per
        // screen (Section 6).
        ui.label(i18n::t(lang, Key::ChecksumExplainer));

        ui.horizontal(|ui| {
            if ui
                .button(i18n::t(lang, Key::BatchChooseFolderButton))
                .clicked()
                && let Some(path) = rfd::FileDialog::new().pick_folder()
            {
                self.input = Some(Input::Folder(path));
                self.result = None;
                self.error = None;
            }
            if ui
                .button(i18n::t(lang, Key::BatchChooseChecksumFileButton))
                .clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                self.input = Some(Input::ChecksumFile(path));
                self.result = None;
                self.error = None;
            }
        });

        let Some(input) = &self.input else {
            ui.label(i18n::t(lang, Key::BatchEmptyState));
            return;
        };

        let path = match input {
            Input::Folder(p) => p,
            Input::ChecksumFile(p) => p,
        };
        super::path_label(ui, path);

        if matches!(input, Input::Folder(_)) {
            ui.checkbox(&mut self.recurse, i18n::t(lang, Key::BatchRecurseToggle));
        }

        let running = self.job.is_some();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !running,
                    egui::Button::new(i18n::t(lang, Key::BatchRunButton)),
                )
                .clicked()
            {
                self.start_run();
            }
            if running
                && ui.button(i18n::t(lang, Key::CancelButton)).clicked()
                && let Some(job) = &self.job
            {
                job.cancel();
            }
        });

        if let Some(progress) = self.progress {
            let fraction = if progress.total > 0 {
                progress.done as f32 / progress.total as f32
            } else {
                0.0
            };
            ui.add(egui::ProgressBar::new(fraction).show_percentage());
        }

        if let Some(reason) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(0xc0, 0x30, 0x30), reason);
        }

        if let Some((rows, summary)) = &self.result {
            ui.separator();
            ui.label(summary_line(lang, summary));
            ui.horizontal(|ui| {
                ui.strong(i18n::t(lang, Key::BatchColumnFile));
                ui.strong(i18n::t(lang, Key::BatchColumnAlgorithm));
                ui.strong(i18n::t(lang, Key::BatchColumnStatus));
            });
            egui::ScrollArea::vertical().show(ui, |ui| {
                for row in rows {
                    show_row(ui, lang, row);
                }
            });
        }
    }

    fn poll_job(&mut self, ui: &mut egui::Ui) {
        let Some(job) = &self.job else { return };
        let mut finished = false;
        while let Ok(event) = job.events.try_recv() {
            match event {
                JobEvent::Progress(p) => self.progress = Some(p),
                JobEvent::Done(output) => {
                    self.result = Some(output);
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
            self.progress = None;
        } else {
            ui.ctx().request_repaint();
        }
    }

    fn start_run(&mut self) {
        let Some(input) = &self.input else { return };
        self.result = None;
        self.error = None;
        self.progress = None;
        let recurse = self.recurse;
        match input {
            Input::Folder(path) => {
                let path = path.clone();
                self.job = Some(Job::spawn(move |cancel, on_progress| {
                    batch::hash_folder(
                        &path,
                        easykeyzy::hashing::Algorithm::Sha256,
                        recurse,
                        cancel,
                        on_progress,
                    )
                    .map_err(|e| e.to_string())
                }));
            }
            Input::ChecksumFile(path) => {
                let path = path.clone();
                self.job = Some(Job::spawn(move |cancel, on_progress| {
                    batch::verify_checksum_file(&path, cancel, on_progress)
                        .map_err(|e| e.to_string())
                }));
            }
        }
    }
}

fn summary_line(lang: Lang, summary: &BatchSummary) -> String {
    let mut parts = Vec::new();
    if summary.computed > 0 {
        parts.push(format!(
            "{} {}",
            summary.computed,
            i18n::t(lang, Key::BatchComputedWord)
        ));
    }
    if summary.verified > 0 {
        parts.push(format!(
            "{} {}",
            summary.verified,
            i18n::t(lang, Key::BatchVerifiedWord)
        ));
    }
    if summary.failed > 0 {
        parts.push(format!(
            "{} {}",
            summary.failed,
            i18n::t(lang, Key::BatchFailedWord)
        ));
    }
    if summary.missing > 0 {
        parts.push(format!(
            "{} {}",
            summary.missing,
            i18n::t(lang, Key::BatchMissingWord)
        ));
    }
    parts.join(", ")
}

fn show_row(ui: &mut egui::Ui, lang: Lang, row: &BatchRow) {
    ui.horizontal(|ui| {
        let (icon, color) = match &row.status {
            BatchStatus::Computed { .. } => ("•", ui.visuals().text_color()),
            BatchStatus::Verified => ("✔", egui::Color32::from_rgb(0x2e, 0x8b, 0x57)),
            BatchStatus::Failed { .. } => ("✘", egui::Color32::from_rgb(0xc0, 0x30, 0x30)),
            BatchStatus::Missing => ("?", egui::Color32::from_rgb(0xd0, 0x8a, 0x00)),
        };
        ui.colored_label(color, icon);
        let name = row.file.file_name().and_then(|n| n.to_str()).unwrap_or("?");
        ui.label(name).on_hover_text(row.file.display().to_string());
        if let Some(algorithm) = row.algorithm {
            ui.label(algorithm.label());
        }
        match &row.status {
            BatchStatus::Computed { hex } => {
                ui.monospace(hex);
            }
            BatchStatus::Failed { reason } => {
                ui.label(reason);
            }
            BatchStatus::Verified => {
                ui.label(i18n::t(lang, Key::BatchVerifiedWord));
            }
            BatchStatus::Missing => {
                ui.label(i18n::t(lang, Key::BatchMissingWord));
            }
        }
    });
}
