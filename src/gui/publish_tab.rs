//! Publish tab (Section 5.7): the reverse direction of Verify, for
//! developers releasing software. The actual hashing/signing logic lives in
//! `easykeyzy::publish`/`easykeyzy::pgpsig`; this file renders state and
//! dispatches to it.

use std::path::PathBuf;

use eframe::egui;

use easykeyzy::hashing::{Algorithm, Progress};
use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::jobs::{Job, JobEvent};
use easykeyzy::pgpsig;
use easykeyzy::publish;

struct PublishOutput {
    sums_path: PathBuf,
    signature_path: Option<PathBuf>,
}

#[derive(Default)]
pub struct PublishTab {
    files: Vec<PathBuf>,
    dest_dir: Option<PathBuf>,
    algorithm: Algorithm,
    sign: bool,
    private_key_path: Option<PathBuf>,
    passphrase: String,
    job: Option<Job<Progress, PublishOutput>>,
    progress: Option<Progress>,
    result: Option<(PathBuf, Option<PathBuf>)>,
    error: Option<String>,
}

impl PublishTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang) {
        self.poll_job(ui);

        ui.horizontal(|ui| {
            if ui
                .button(i18n::t(lang, Key::PublishChooseFilesButton))
                .clicked()
                && let Some(paths) = rfd::FileDialog::new().pick_files()
            {
                self.files = paths;
                self.result = None;
                self.error = None;
            }
            if ui
                .button(i18n::t(lang, Key::PublishChooseFolderButton))
                .clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                self.files = std::fs::read_dir(&dir)
                    .into_iter()
                    .flatten()
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                    .map(|e| e.path())
                    .collect();
                self.result = None;
                self.error = None;
            }
        });

        if self.files.is_empty() {
            ui.label(i18n::t(lang, Key::PublishEmptyState));
            return;
        }

        ui.label(format!("{} files selected", self.files.len()));

        ui.horizontal(|ui| {
            ui.label(i18n::t(lang, Key::PublishAlgorithmLabel));
            for algorithm in Algorithm::ALL {
                ui.selectable_value(&mut self.algorithm, algorithm, algorithm.label());
            }
        });

        ui.horizontal(|ui| {
            if ui
                .button(i18n::t(lang, Key::PublishChooseDestButton))
                .clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                self.dest_dir = Some(dir);
            }
            if let Some(dir) = &self.dest_dir {
                super::path_label(ui, dir);
            }
        });

        ui.checkbox(&mut self.sign, i18n::t(lang, Key::PublishSignToggle));
        if self.sign {
            ui.horizontal(|ui| {
                if ui
                    .button(i18n::t(lang, Key::PublishChoosePrivateKeyButton))
                    .clicked()
                    && let Some(path) = rfd::FileDialog::new().pick_file()
                {
                    self.private_key_path = Some(path);
                }
                if let Some(path) = &self.private_key_path {
                    ui.label(path.file_name().and_then(|n| n.to_str()).unwrap_or("?"));
                }
            });
            ui.horizontal(|ui| {
                ui.label(i18n::t(lang, Key::PublishPassphraseLabel));
                ui.add(egui::TextEdit::singleline(&mut self.passphrase).password(true));
            });
        }

        let running = self.job.is_some();
        let ready = self.dest_dir.is_some() && (!self.sign || self.private_key_path.is_some());
        if ui
            .add_enabled(
                ready && !running,
                egui::Button::new(i18n::t(lang, Key::PublishGenerateButton)),
            )
            .clicked()
        {
            self.start_publish();
        }
        if running
            && ui.button(i18n::t(lang, Key::CancelButton)).clicked()
            && let Some(job) = &self.job
        {
            job.cancel();
        }

        if let Some(progress) = self.progress {
            let fraction = if progress.bytes_total > 0 {
                progress.bytes_done as f32 / progress.bytes_total as f32
            } else {
                0.0
            };
            ui.add(egui::ProgressBar::new(fraction).show_percentage());
        }

        if let Some(reason) = &self.error {
            ui.colored_label(egui::Color32::from_rgb(0xc0, 0x30, 0x30), reason);
        }

        if let Some((sums_path, signature_path)) = &self.result {
            ui.separator();
            ui.heading(i18n::t(lang, Key::PublishRecapTitle));
            ui.label(format!(
                "{}{}",
                i18n::t(lang, Key::PublishSumsLabelPrefix),
                sums_path.display()
            ));
            if let Some(sig_path) = signature_path {
                ui.label(format!(
                    "{}{}",
                    i18n::t(lang, Key::SignatureLabelPrefix),
                    sig_path.display()
                ));
            }
            ui.label(i18n::t(lang, Key::PublishRecapHint));
        }
    }

    fn poll_job(&mut self, ui: &mut egui::Ui) {
        let Some(job) = &self.job else { return };
        let mut finished = false;
        while let Ok(event) = job.events.try_recv() {
            match event {
                JobEvent::Progress(p) => self.progress = Some(p),
                JobEvent::Done(output) => {
                    self.result = Some((output.sums_path, output.signature_path));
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

    fn start_publish(&mut self) {
        let Some(dest_dir) = self.dest_dir.clone() else {
            return;
        };
        let files = self.files.clone();
        let algorithm = self.algorithm;
        let sign = self.sign;
        let private_key_path = self.private_key_path.clone();
        let passphrase = self.passphrase.clone();

        self.result = None;
        self.error = None;
        self.job = Some(Job::spawn(move |cancel, on_progress| {
            // anyhow ties this multi-step chain together at the GUI edge
            // (Section 4): the library's own thiserror types carry the
            // precise cause, anyhow adds the human-facing "while doing X"
            // context on top before it reaches the details layer as text.
            use anyhow::Context;
            let run = || -> anyhow::Result<PublishOutput> {
                let sums_path =
                    publish::write_sums_file(&files, algorithm, &dest_dir, cancel, on_progress)
                        .context("could not write the checksum list")?;

                let signature_path = if sign {
                    let key_path = private_key_path
                        .ok_or_else(|| anyhow::anyhow!("no private key was chosen"))?;
                    let key_bytes = std::fs::read(&key_path)
                        .with_context(|| format!("could not read {}", key_path.display()))?;
                    let secret_key = pgpsig::load_secret_key(&key_bytes)
                        .context("could not read the private key")?;
                    Some(
                        publish::sign_sums_file(&sums_path, &secret_key, &passphrase)
                            .context("could not sign the checksum list")?,
                    )
                } else {
                    None
                };

                Ok(PublishOutput {
                    sums_path,
                    signature_path,
                })
            };
            run().map_err(|e| format!("{e:#}"))
        }));
    }
}
