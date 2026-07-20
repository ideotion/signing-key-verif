//! The Verify tab (Section 5.1): drop a file, see what evidence sits beside
//! it, tick what to check, press Verify. All the actual logic — discovery,
//! hashing, signature checking, and the verdict itself — lives in
//! `easykeyzy`'s library and is tested there; this file only renders state
//! and dispatches user actions to it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use eframe::egui;

use easykeyzy::codesign::{self, CodesignResult};
use easykeyzy::hashing::{self, Algorithm, Progress};
use easykeyzy::i18n::{self, Key, Lang};
use easykeyzy::jobs::{Job, JobEvent};
use easykeyzy::pgpsig;
use easykeyzy::verdict::VerdictLevel;
use easykeyzy::{discover, verify};

struct VerifyOutput {
    cards: Vec<verify::CardResult>,
    verdict: easykeyzy::verdict::Evidence,
}

#[derive(Default)]
pub struct VerifyTab {
    target: Option<PathBuf>,
    discovered: Vec<discover::Evidence>,
    /// Ticked state for every discovered evidence path that is checkable
    /// (per-file checksums, sums lists, detached signatures over the file).
    /// Pre-ticked true on discovery, per Section 5.1.
    ticked: HashMap<PathBuf, bool>,
    key_paths: Vec<PathBuf>,
    manual_checksum: String,
    manual_signature_path: Option<PathBuf>,
    manual_key_path: Option<PathBuf>,
    job: Option<Job<Progress, VerifyOutput>>,
    progress: Option<Progress>,
    result: Option<(Vec<verify::CardResult>, easykeyzy::verdict::Evidence)>,
    last_error: Option<String>,
    copy_notice_shown: bool,
    /// The target file's native OS code signature (Section 5.4) — a separate
    /// signal from the checksum/PGP evidence above, computed automatically
    /// (not gated by ticking or the Verify button) since it inspects the
    /// dropped file directly rather than sibling evidence. Runs on a worker
    /// thread like everything else long-running (Section 3.4): spawning
    /// `codesign`/`powershell` has real, unpredictable latency.
    native_signature_job: Option<Job<(), CodesignResult>>,
    native_signature: Option<CodesignResult>,
}

impl VerifyTab {
    pub fn show(&mut self, ui: &mut egui::Ui, lang: Lang) {
        self.poll_job(ui);
        self.poll_native_signature_job(ui);
        self.handle_drop(ui);

        // Ctrl+O chooses a file (Section 6), same as clicking the drop zone.
        let ctrl_o = ui.input(|i| i.key_pressed(egui::Key::O) && i.modifiers.command);
        if ctrl_o && self.job.is_none() {
            self.open_file_dialog();
        }

        if self.target.is_none() {
            self.show_drop_zone(ui, lang);
            return;
        }

        self.show_target_header(ui, lang);
        self.show_native_signature_card(ui, lang);
        ui.separator();
        self.show_evidence_cards(ui, lang);
        ui.separator();
        self.show_manual_controls(ui, lang);
        ui.separator();
        self.show_actions(ui, lang);

        if let Some(progress) = self.progress {
            ui.add(
                egui::ProgressBar::new(if progress.bytes_total > 0 {
                    progress.bytes_done as f32 / progress.bytes_total as f32
                } else {
                    0.0
                })
                .show_percentage(),
            );
        }

        if let Some(reason) = &self.last_error {
            ui.colored_label(egui::Color32::from_rgb(0xc0, 0x30, 0x30), reason);
        }

        if let Some((cards, verdict)) = self.result.clone() {
            ui.separator();
            self.show_verdict_banner(ui, lang, verdict.level());
            for card in &cards {
                show_card(ui, lang, card);
            }
        }
    }

    fn poll_job(&mut self, ui: &mut egui::Ui) {
        let Some(job) = &self.job else { return };
        let mut finished = false;
        while let Ok(event) = job.events.try_recv() {
            match event {
                JobEvent::Progress(p) => self.progress = Some(p),
                JobEvent::Done(output) => {
                    self.result = Some((output.cards, output.verdict));
                    self.last_error = None;
                    finished = true;
                }
                JobEvent::Failed(reason) => {
                    self.last_error = Some(reason);
                    finished = true;
                }
            }
        }
        if finished {
            self.job = None;
            self.progress = None;
        } else {
            // Keep polling every frame while the job runs, even with no
            // input events (Section 4: the UI thread never blocks, and it
            // must still visibly update).
            ui.ctx().request_repaint();
        }
    }

    fn poll_native_signature_job(&mut self, ui: &mut egui::Ui) {
        let Some(job) = &self.native_signature_job else {
            return;
        };
        let mut finished = false;
        while let Ok(event) = job.events.try_recv() {
            match event {
                JobEvent::Progress(()) => {}
                JobEvent::Done(result) => {
                    self.native_signature = Some(result);
                    finished = true;
                }
                JobEvent::Failed(_) => {
                    // The check itself couldn't run at all (vanishingly rare
                    // — spawning the subprocess failed before it could even
                    // produce an Unavailable result). Silently leaving
                    // native_signature at None omits the card entirely,
                    // which is honest: nothing meaningful was learned.
                    finished = true;
                }
            }
        }
        if finished {
            self.native_signature_job = None;
        } else {
            ui.ctx().request_repaint();
        }
    }

    fn handle_drop(&mut self, ui: &mut egui::Ui) {
        if self.job.is_some() {
            return;
        }
        let dropped = ui.ctx().input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.into_iter().find_map(|f| f.path) {
            self.set_target(file);
        }
    }

    fn set_target(&mut self, path: PathBuf) {
        self.discovered = discover::discover_siblings(&path).unwrap_or_default();
        self.ticked = self
            .discovered
            .iter()
            .filter(|e| !matches!(e.kind, discover::EvidenceKind::PublicKeyCandidate))
            .map(|e| (e.path.clone(), true))
            .collect();
        self.key_paths = self
            .discovered
            .iter()
            .filter(|e| matches!(e.kind, discover::EvidenceKind::PublicKeyCandidate))
            .map(|e| e.path.clone())
            .collect();
        self.target = Some(path.clone());
        self.result = None;
        self.last_error = None;
        self.manual_checksum.clear();
        self.manual_signature_path = None;
        self.manual_key_path = None;
        self.copy_notice_shown = false;

        self.native_signature = None;
        self.native_signature_job = Some(Job::spawn(move |_cancel, _progress| {
            Ok(codesign::check_signature(&path))
        }));
    }

    fn show_drop_zone(&mut self, ui: &mut egui::Ui, lang: Lang) {
        let size = ui.available_size();
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
        ui.painter().rect_stroke(
            rect,
            8.0,
            egui::Stroke::new(2.0, ui.visuals().weak_text_color()),
            egui::StrokeKind::Inside,
        );
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            i18n::t(lang, Key::DropZonePrompt),
            egui::FontId::proportional(18.0),
            ui.visuals().text_color(),
        );
        if response.clicked() {
            self.open_file_dialog();
        }
    }

    fn open_file_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            self.set_target(path);
        }
    }

    fn show_target_header(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.horizontal(|ui| {
            let name = self
                .target
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("?");
            ui.heading(name).on_hover_text(
                self.target
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            );
            if ui
                .button(i18n::t(lang, Key::VerifyAnotherFileButton))
                .clicked()
            {
                self.reset();
            }
        });
    }

    fn reset(&mut self) {
        *self = VerifyTab::default();
    }

    /// Section 5.4's native code-signing check, rendered as its own small,
    /// separately-labeled card — never folded into the checksum/PGP verdict
    /// above (Section 3.2: integrity and authenticity must never blur, and
    /// this is a third, distinct trust mechanism). The raw diagnostic
    /// `reason` behind Invalid/Unavailable is untranslated tool output, so —
    /// same as `CardOutcome::Error` elsewhere in this file — only the
    /// translated headline is first-layer; the reason itself lives behind
    /// "Details" (Section 3.1: layered honesty).
    fn show_native_signature_card(&self, ui: &mut egui::Ui, lang: Lang) {
        let Some(result) = &self.native_signature else {
            return;
        };
        ui.group(|ui| {
            ui.strong(i18n::t(lang, Key::NativeSignatureLabel));
            let headline = match result {
                CodesignResult::Verified {
                    signer: Some(signer),
                } => {
                    format!("{}: {signer}", i18n::t(lang, Key::NativeSignatureVerified))
                }
                CodesignResult::Verified { signer: None } => {
                    i18n::t(lang, Key::NativeSignatureVerified).to_string()
                }
                CodesignResult::NotSigned => {
                    i18n::t(lang, Key::NativeSignatureNotSigned).to_string()
                }
                CodesignResult::Invalid { .. } => {
                    i18n::t(lang, Key::NativeSignatureInvalid).to_string()
                }
                CodesignResult::Unavailable { .. } => {
                    i18n::t(lang, Key::NativeSignatureUnavailable).to_string()
                }
            };
            ui.label(headline);
            ui.collapsing(i18n::t(lang, Key::DetailsLabel), |ui| {
                ui.monospace(format!("{result:#?}"));
            });
        });
    }

    fn show_evidence_cards(&mut self, ui: &mut egui::Ui, lang: Lang) {
        for evidence in self.discovered.clone() {
            match &evidence.kind {
                discover::EvidenceKind::PublicKeyCandidate => {
                    self.show_key_card(ui, lang, &evidence.path);
                }
                discover::EvidenceKind::SumsListSignature { .. } => {
                    // Rendered as part of its SumsList card, not standalone.
                }
                _ => {
                    let checked = self.ticked.entry(evidence.path.clone()).or_insert(true);
                    let label = evidence
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("?");
                    let description = match &evidence.kind {
                        discover::EvidenceKind::PerFileChecksum { .. } => {
                            i18n::t(lang, Key::EvidencePerFileChecksum)
                        }
                        discover::EvidenceKind::SumsList => i18n::t(lang, Key::EvidenceSumsList),
                        discover::EvidenceKind::DetachedSignatureOverFile => {
                            i18n::t(lang, Key::EvidenceDetachedSignature)
                        }
                        _ => unreachable!(),
                    };
                    ui.horizontal(|ui| {
                        ui.checkbox(checked, "");
                        ui.vertical(|ui| {
                            ui.strong(label);
                            ui.label(description);
                        });
                    });
                }
            }
        }
    }

    fn show_key_card(&self, ui: &mut egui::Ui, lang: Lang, path: &Path) {
        let Ok(bytes) = std::fs::read(path) else {
            return;
        };
        let Ok(key) = pgpsig::load_public_key(&bytes) else {
            return;
        };
        let info = pgpsig::public_key_info(&key);
        ui.group(|ui| {
            ui.label(
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("?")
                    .to_string(),
            );
            ui.label(format!(
                "{}: {}",
                i18n::t(lang, Key::KeyUserIdsLabel),
                info.user_ids.join(", ")
            ));
            ui.label(format!(
                "{}: {}",
                i18n::t(lang, Key::KeyFingerprintLabel),
                info.fingerprint_grouped
            ));
            ui.label(i18n::t(lang, Key::FingerprintCompareHint));
        });
    }

    fn show_manual_controls(&mut self, ui: &mut egui::Ui, lang: Lang) {
        // One-time inline explanation of "checksum" on first contact per
        // screen (Section 6).
        ui.label(i18n::t(lang, Key::ChecksumExplainer));
        ui.horizontal(|ui| {
            ui.label(i18n::t(lang, Key::PasteChecksumLabel));
            ui.text_edit_singleline(&mut self.manual_checksum);
        });
        ui.horizontal(|ui| {
            if ui
                .button(i18n::t(lang, Key::ChooseSignatureFileButton))
                .clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                self.manual_signature_path = Some(path);
            }
            if let Some(path) = &self.manual_signature_path {
                ui.label(path.file_name().and_then(|n| n.to_str()).unwrap_or("?"));
                if ui.small_button(i18n::t(lang, Key::RemoveButton)).clicked() {
                    self.manual_signature_path = None;
                }
            }
        });
        ui.horizontal(|ui| {
            if ui
                .button(i18n::t(lang, Key::ChoosePublicKeyButton))
                .clicked()
                && let Some(path) = rfd::FileDialog::new().pick_file()
            {
                self.manual_key_path = Some(path);
            }
            if let Some(path) = &self.manual_key_path {
                ui.label(path.file_name().and_then(|n| n.to_str()).unwrap_or("?"));
                if ui.small_button(i18n::t(lang, Key::RemoveButton)).clicked() {
                    self.manual_key_path = None;
                }
            }
        });
        if let Some(path) = &self.manual_key_path {
            self.show_key_card(ui, lang, path);
        }
    }

    fn show_actions(&mut self, ui: &mut egui::Ui, lang: Lang) {
        ui.horizontal(|ui| {
            let running = self.job.is_some();
            if ui
                .add_enabled(
                    !running,
                    egui::Button::new(i18n::t(lang, Key::VerifyButton)),
                )
                .clicked()
            {
                self.start_verify();
            }
            let cancel_clicked = ui.button(i18n::t(lang, Key::CancelButton)).clicked();
            let escape_pressed = ui.input(|i| i.key_pressed(egui::Key::Escape));
            if running
                && (cancel_clicked || escape_pressed)
                && let Some(job) = &self.job
            {
                job.cancel();
            }
            if ui
                .button(i18n::t(lang, Key::CopyComputedHashButton))
                .clicked()
            {
                self.copy_computed_hash();
            }
            if self.copy_notice_shown {
                ui.label(i18n::t(lang, Key::HashCopiedNotice));
            }
        });
    }

    fn copy_computed_hash(&mut self) {
        let Some(target) = self.target.clone() else {
            return;
        };
        let cancel = AtomicBool::new(false);
        if let Ok(hex) = hashing::hash_file(&target, Algorithm::Sha256, &cancel, |_| {})
            && let Ok(mut clipboard) = arboard::Clipboard::new()
        {
            let _ = clipboard.set_text(hex);
            self.copy_notice_shown = true;
        }
    }

    fn start_verify(&mut self) {
        let Some(target) = self.target.clone() else {
            return;
        };

        let mut items = Vec::new();
        for evidence in &self.discovered {
            if !self.ticked.get(&evidence.path).copied().unwrap_or(false) {
                continue;
            }
            match &evidence.kind {
                discover::EvidenceKind::PerFileChecksum { algorithm } => {
                    items.push(verify::EvidenceItem::PerFileChecksum {
                        path: evidence.path.clone(),
                        algorithm: *algorithm,
                    });
                }
                discover::EvidenceKind::SumsList => {
                    let signature_path = self.discovered.iter().find_map(|e| match &e.kind {
                        discover::EvidenceKind::SumsListSignature { sums_list }
                            if sums_list == &evidence.path =>
                        {
                            Some(e.path.clone())
                        }
                        _ => None,
                    });
                    items.push(verify::EvidenceItem::SumsList {
                        path: evidence.path.clone(),
                        signature_path,
                    });
                }
                discover::EvidenceKind::DetachedSignatureOverFile => {
                    items.push(verify::EvidenceItem::DetachedSignatureOverFile {
                        path: evidence.path.clone(),
                    });
                }
                discover::EvidenceKind::SumsListSignature { .. }
                | discover::EvidenceKind::PublicKeyCandidate => {}
            }
        }
        if let Some(hex) = hashing::plausible_hex_hash(&self.manual_checksum) {
            items.push(verify::EvidenceItem::ManualChecksum {
                hex: hex.to_string(),
            });
        }
        if let Some(path) = &self.manual_signature_path {
            items.push(verify::EvidenceItem::DetachedSignatureOverFile { path: path.clone() });
        }

        let mut key_paths = self.key_paths.clone();
        if let Some(path) = &self.manual_key_path {
            key_paths.push(path.clone());
        }

        self.result = None;
        self.last_error = None;
        self.progress = None;
        self.job = Some(Job::spawn(move |cancel, on_progress| {
            let keys: Vec<_> = key_paths
                .iter()
                .filter_map(|p| std::fs::read(p).ok())
                .filter_map(|bytes| pgpsig::load_public_key(&bytes).ok())
                .collect();
            let (cards, verdict) = verify::run(&target, &items, &keys, cancel, on_progress);
            Ok(VerifyOutput { cards, verdict })
        }));
    }

    fn show_verdict_banner(&self, ui: &mut egui::Ui, lang: Lang, level: VerdictLevel) {
        let (title_key, color) = match level {
            VerdictLevel::Green => (
                Key::VerdictGreenTitle,
                egui::Color32::from_rgb(0x2e, 0x8b, 0x57),
            ),
            VerdictLevel::Amber => (
                Key::VerdictAmberTitle,
                egui::Color32::from_rgb(0xd0, 0x8a, 0x00),
            ),
            VerdictLevel::Red => (
                Key::VerdictRedTitle,
                egui::Color32::from_rgb(0xc0, 0x30, 0x30),
            ),
            VerdictLevel::Neutral => (Key::VerdictNeutralTitle, ui.visuals().text_color()),
        };
        ui.colored_label(
            color,
            egui::RichText::new(i18n::t(lang, title_key)).heading(),
        );
    }
}

fn show_card(ui: &mut egui::Ui, lang: Lang, card: &verify::CardResult) {
    ui.group(|ui| {
        let (headline, is_signature) = match &card.outcome {
            verify::CardOutcome::ChecksumMatch { .. } => {
                (i18n::t(lang, Key::OutcomeChecksumMatch), false)
            }
            verify::CardOutcome::ChecksumMismatch { .. } => {
                (i18n::t(lang, Key::OutcomeChecksumMismatch), false)
            }
            verify::CardOutcome::SignatureValid { .. } => {
                (i18n::t(lang, Key::OutcomeSignatureValid), true)
            }
            verify::CardOutcome::SignatureInvalid { .. } => {
                (i18n::t(lang, Key::OutcomeSignatureInvalid), true)
            }
            verify::CardOutcome::SignatureNoKey { .. } => {
                (i18n::t(lang, Key::OutcomeSignatureNoKey), true)
            }
            verify::CardOutcome::Error(_) => ("", false),
        };
        let label = if is_signature {
            format!("{}{}", i18n::t(lang, Key::SignatureLabelPrefix), card.label)
        } else {
            card.label.clone()
        };
        ui.strong(label);
        if !headline.is_empty() {
            ui.label(headline);
        }
        if let Some(note) = card.note {
            let key = match note {
                verify::CardNote::CaseInsensitiveMatch => Key::NoteCaseInsensitiveMatch,
                verify::CardNote::SignatureCoversChecksumList => {
                    Key::NoteSignatureCoversChecksumList
                }
            };
            ui.label(i18n::t(lang, key));
        }
        ui.collapsing(i18n::t(lang, Key::DetailsLabel), |ui| {
            ui.monospace(format!("{:#?}", card.outcome));
        });
    });
}
