fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "EasyKeyzy",
        options,
        Box::new(|_cc| Ok(Box::new(EasyKeyzyApp::default()))),
    )
}

#[derive(Default)]
struct EasyKeyzyApp {}

impl eframe::App for EasyKeyzyApp {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        eframe::egui::CentralPanel::default().show(ui, |ui| {
            ui.label("EasyKeyzy");
        });
    }
}
