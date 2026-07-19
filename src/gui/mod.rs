//! The GUI: an eframe/egui application shell with one file per tab
//! (Section 4). This module (and everything under it) is deliberately thin —
//! it renders state and dispatches to `easykeyzy`'s library functions, which
//! carry the actual logic and are what the test suite covers. Correctness
//! here is proven by compilation and a best-effort visual smoke check
//! (Section 2.7), never by tests.

mod app;
mod batch_tab;
mod compare_tab;
mod publish_tab;
mod settings_tab;
mod verify_tab;

pub use app::EasyKeyzyApp;

/// Truncates a long path string in the middle, keeping the start and end
/// (Section 6: "Long paths truncate in the middle, full path on hover").
/// Callers are expected to pair this with `.on_hover_text(full_path)`.
pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return s.to_string();
    }
    let keep = max_chars - 1; // reserve one char for the ellipsis
    let head = keep / 2 + keep % 2;
    let tail = keep / 2;
    let start: String = chars[..head].iter().collect();
    let end: String = chars[chars.len() - tail..].iter().collect();
    format!("{start}…{end}")
}

/// Renders a path as a middle-truncated label with the full path on hover.
pub fn path_label(ui: &mut eframe::egui::Ui, path: &std::path::Path) -> eframe::egui::Response {
    let full = path.display().to_string();
    let short = truncate_middle(&full, 60);
    ui.label(short).on_hover_text(full)
}

/// Draws a simple 64x64 shield-with-checkmark procedurally (Section 4): no
/// image assets, no extra crates. Neutral placeholder branding — final
/// branding arrives later.
pub fn window_icon() -> eframe::egui::IconData {
    const SIZE: u32 = 64;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];

    let shield_color = [0x2e, 0x5e, 0x8c, 0xff];
    let check_color = [0xff, 0xff, 0xff, 0xff];

    for y in 0..SIZE {
        for x in 0..SIZE {
            if in_shield(x as f32 + 0.5, y as f32 + 0.5) {
                set_pixel(&mut rgba, SIZE, x, y, shield_color);
            }
        }
    }

    for y in 0..SIZE {
        for x in 0..SIZE {
            let p = (x as f32 + 0.5, y as f32 + 0.5);
            let on_check = distance_to_segment(p, (18.0, 34.0), (28.0, 44.0)) <= 3.0
                || distance_to_segment(p, (28.0, 44.0), (47.0, 20.0)) <= 3.0;
            if on_check && in_shield(p.0, p.1) {
                set_pixel(&mut rgba, SIZE, x, y, check_color);
            }
        }
    }

    eframe::egui::IconData {
        rgba,
        width: SIZE,
        height: SIZE,
    }
}

fn set_pixel(rgba: &mut [u8], size: u32, x: u32, y: u32, color: [u8; 4]) {
    let idx = ((y * size + x) * 4) as usize;
    rgba[idx..idx + 4].copy_from_slice(&color);
}

/// A rounded-top shield tapering to a point at the bottom.
fn in_shield(x: f32, y: f32) -> bool {
    const CENTER_X: f32 = 32.0;
    const TOP: f32 = 6.0;
    const BOTTOM: f32 = 58.0;
    const STRAIGHT_BOTTOM: f32 = 30.0;
    const HALF_WIDTH: f32 = 24.0;
    const CORNER_RADIUS: f32 = 6.0;

    if !(TOP..=BOTTOM).contains(&y) {
        return false;
    }
    let dx = (x - CENTER_X).abs();
    if y <= STRAIGHT_BOTTOM {
        if dx > HALF_WIDTH {
            return false;
        }
        if y < TOP + CORNER_RADIUS {
            let corner_dx = HALF_WIDTH - CORNER_RADIUS;
            if dx > corner_dx {
                let corner_cy = TOP + CORNER_RADIUS;
                let ddx = dx - corner_dx;
                let ddy = corner_cy - y;
                return ddx * ddx + ddy * ddy <= CORNER_RADIUS * CORNER_RADIUS;
            }
        }
        true
    } else {
        let t = (y - STRAIGHT_BOTTOM) / (BOTTOM - STRAIGHT_BOTTOM);
        let half_width = HALF_WIDTH * (1.0 - t);
        dx <= half_width
    }
}

fn distance_to_segment(p: (f32, f32), a: (f32, f32), b: (f32, f32)) -> f32 {
    let (px, py) = p;
    let (ax, ay) = a;
    let (bx, by) = b;
    let abx = bx - ax;
    let aby = by - ay;
    let apx = px - ax;
    let apy = py - ay;
    let ab_len2 = abx * abx + aby * aby;
    let t = if ab_len2 > 0.0 {
        ((apx * abx + apy * aby) / ab_len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cx = ax + t * abx;
    let cy = ay + t * aby;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}
