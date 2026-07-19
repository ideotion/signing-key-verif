//! EasyKeyzy's binary target: GUI only (Section 4). All logic lives in the
//! `easykeyzy` library; this file just builds the window and launches it.

mod gui;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("EasyKeyzy")
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([640.0, 420.0])
            .with_icon(gui::window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "EasyKeyzy",
        options,
        Box::new(|cc| Ok(Box::new(gui::EasyKeyzyApp::new(cc)))),
    )
}
