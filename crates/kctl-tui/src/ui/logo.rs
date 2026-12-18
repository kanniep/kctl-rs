//! kctl branding: 3D block ASCII logo with a theme-aware color gradient.
//!
//! The wide logo renders on terminals >= 44 columns and >= 16 inner rows;
//! shorter or narrower terminals fall back to a bold single-line banner so
//! the service list always keeps room. The wordmark sweeps accent -> info ->
//! ok down its six rows, so every skin gets a colored logo, never raw colors.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use crate::theme::Palette;

/// 3D block-letter wordmark (32 columns wide, 6 rows tall).
pub const LOGO_WIDE: [&str; 6] = [
    "██╗  ██╗ ██████╗████████╗██╗     ",
    "██║ ██╔╝██╔════╝╚══██╔══╝██║     ",
    "█████╔╝ ██║        ██║   ██║     ",
    "██╔═██╗ ██║        ██║   ██║     ",
    "██║  ██╗╚██████╗   ██║   ███████╗",
    "╚═╝  ╚═╝ ╚═════╝   ╚═╝   ╚══════╝",
];

pub const LOGO_WIDE_WIDTH: u16 = 32;
pub const LOGO_WIDE_HEIGHT: u16 = 6;

/// Minimum inner area for the full block logo (logo + tagline + header + list).
pub fn wide_fits(width: u16, height: u16) -> bool {
    width >= LOGO_WIDE_WIDTH + 4 && height >= LOGO_WIDE_HEIGHT + 10
}

/// Map a palette color to RGB for gradient blending (named 16 -> standard RGB).
fn to_rgb(c: Color) -> (u8, u8, u8) {
    match c {
        Color::Rgb(r, g, b) => (r, g, b),
        Color::Black => (0, 0, 0),
        Color::Red => (205, 49, 49),
        Color::Green => (13, 188, 121),
        Color::Yellow => (229, 229, 16),
        Color::Blue => (36, 114, 200),
        Color::Magenta => (188, 63, 188),
        Color::Cyan => (17, 168, 205),
        Color::Gray => (229, 229, 229),
        Color::DarkGray => (102, 102, 102),
        Color::LightRed => (241, 76, 76),
        Color::LightGreen => (35, 209, 139),
        Color::LightYellow => (245, 245, 67),
        Color::LightBlue => (59, 142, 234),
        Color::LightMagenta => (214, 112, 214),
        Color::LightCyan => (41, 184, 219),
        Color::White => (255, 255, 255),
        _ => (229, 229, 229),
    }
}

fn blend(a: Color, b: Color, t: f32) -> Color {
    let (ar, ag, ab) = to_rgb(a);
    let (br, bg, bb) = to_rgb(b);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color::Rgb(mix(ar, br), mix(ag, bg), mix(ab, bb))
}

/// Vertical 3-stop gradient color for logo row `i` (0..=5): accent -> info -> ok.
pub fn row_color(theme: &Palette, i: usize) -> Color {
    let last = LOGO_WIDE_HEIGHT.saturating_sub(1).max(1) as f32;
    let t = i as f32 / last;
    if t <= 0.5 {
        blend(theme.accent, theme.info, t * 2.0)
    } else {
        blend(theme.info, theme.ok, (t - 0.5) * 2.0)
    }
}

/// Render the 3D block logo centered in `width`, gradient-colored, with tagline.
pub fn wide_logo_lines(width: u16, theme: &Palette) -> Vec<Line<'static>> {
    let pad = usize::from(width.saturating_sub(LOGO_WIDE_WIDTH)) / 2;
    let pad_str = " ".repeat(pad);
    let mut lines: Vec<Line<'static>> = LOGO_WIDE
        .iter()
        .enumerate()
        .map(|(i, row)| {
            Line::from(Span::styled(
                format!("{pad_str}{row}"),
                Style::default()
                    .fg(row_color(theme, i))
                    .add_modifier(Modifier::BOLD),
            ))
        })
        .collect();
    let tagline = "multi-scope GCP explorer & ops";
    let tpad = usize::from(width.saturating_sub(tagline.chars().count() as u16)) / 2;
    lines.push(Line::from(Span::styled(
        format!("{}{tagline}", " ".repeat(tpad)),
        Style::default().fg(theme.dim),
    )));
    lines
}

/// Compact banner for short/narrow terminals: `kctl` bold + dim tagline.
pub fn compact_logo_line(theme: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            " kctl ",
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        ),
        Span::styled(
            " multi-scope GCP explorer & ops",
            Style::default().fg(theme.dim),
        ),
    ])
}
