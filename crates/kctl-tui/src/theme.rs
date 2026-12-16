//! Semantic theme: a Palette with named accessors and builtin skins.
//!
//! Render code references semantic names (accent, border, ok, warn, error),
//! never raw colors. Pure data; skin selection is by name or KCTL_SKIN env.

use ratatui::style::Color;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub fg: Color,
    pub dim: Color,
    pub accent: Color,
    pub border: Color,
    pub border_focused: Color,
    pub selection_bg: Color,
    pub selection_fg: Color,
    pub ok: Color,
    pub warn: Color,
    pub error: Color,
    pub info: Color,
}

impl Palette {
    /// The classic kctl look (preserves the original hardcoded colors).
    pub fn classic() -> Self {
        Self {
            fg: Color::Gray,
            dim: Color::DarkGray,
            accent: Color::Yellow,
            border: Color::Cyan,
            border_focused: Color::Cyan,
            selection_bg: Color::Yellow,
            selection_fg: Color::Black,
            ok: Color::Green,
            warn: Color::Yellow,
            error: Color::Red,
            info: Color::Cyan,
        }
    }

    /// Catppuccin Mocha-inspired dark skin.
    pub fn catppuccin() -> Self {
        Self {
            fg: Color::Rgb(205, 214, 244),
            dim: Color::Rgb(108, 112, 134),
            accent: Color::Rgb(249, 226, 175),
            border: Color::Rgb(137, 180, 250),
            border_focused: Color::Rgb(180, 190, 254),
            selection_bg: Color::Rgb(88, 91, 112),
            selection_fg: Color::Rgb(205, 214, 244),
            ok: Color::Rgb(166, 227, 161),
            warn: Color::Rgb(249, 226, 175),
            error: Color::Rgb(243, 139, 168),
            info: Color::Rgb(137, 180, 250),
        }
    }

    /// Dracula-inspired dark skin.
    pub fn dracula() -> Self {
        Self {
            fg: Color::Rgb(248, 248, 242),
            dim: Color::Rgb(98, 114, 164),
            accent: Color::Rgb(241, 250, 140),
            border: Color::Rgb(139, 233, 253),
            border_focused: Color::Rgb(189, 147, 249),
            selection_bg: Color::Rgb(68, 71, 90),
            selection_fg: Color::Rgb(248, 248, 242),
            ok: Color::Rgb(80, 250, 123),
            warn: Color::Rgb(255, 184, 108),
            error: Color::Rgb(255, 85, 85),
            info: Color::Rgb(139, 233, 253),
        }
    }

    /// Resolve a skin by name (case-insensitive); unknown names fall back to classic.
    pub fn by_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "catppuccin" | "mocha" => Self::catppuccin(),
            "dracula" => Self::dracula(),
            _ => Self::classic(),
        }
    }

    /// Skin from KCTL_SKIN env, else classic.
    pub fn from_env() -> Self {
        match std::env::var("KCTL_SKIN") {
            Ok(name) => Self::by_name(&name),
            Err(_) => Self::classic(),
        }
    }
}

impl Default for Palette {
    fn default() -> Self {
        Self::classic()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_name_resolves_and_falls_back() {
        assert_eq!(Palette::by_name("catppuccin"), Palette::catppuccin());
        assert_eq!(Palette::by_name("MOCHA"), Palette::catppuccin());
        assert_eq!(Palette::by_name("Dracula"), Palette::dracula());
        assert_eq!(Palette::by_name("unknown"), Palette::classic());
        assert_eq!(Palette::by_name(""), Palette::classic());
    }

    #[test]
    fn classic_preserves_original_colors() {
        let p = Palette::classic();
        assert_eq!(p.accent, Color::Yellow);
        assert_eq!(p.border, Color::Cyan);
        assert_eq!(p.dim, Color::DarkGray);
        assert_eq!(p.ok, Color::Green);
        assert_eq!(p.error, Color::Red);
    }
}
