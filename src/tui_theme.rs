//! Shared terminal colors. Monochrome keeps emphasis and uses terminal defaults.
use ratatui::style::{Color, Modifier, Style};

#[derive(Clone, Copy)]
pub(crate) struct Theme {
    monochrome: bool,
}

impl Theme {
    pub(crate) fn new(no_color: bool) -> Self {
        Self {
            monochrome: no_color || std::env::var_os("NO_COLOR").is_some(),
        }
    }

    fn foreground(self, color: Color) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().fg(color)
        }
    }

    fn surface(self, color: Color) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            self.text().bg(color)
        }
    }

    pub(crate) fn background(self) -> Style {
        self.surface(Color::Rgb(12, 12, 12))
    }
    pub(crate) fn panel(self) -> Style {
        self.surface(Color::Rgb(22, 22, 22))
    }
    pub(crate) fn raised(self) -> Style {
        self.surface(Color::Rgb(31, 31, 31))
    }
    pub(crate) fn text(self) -> Style {
        self.foreground(Color::Rgb(232, 232, 232))
    }
    pub(crate) fn muted(self) -> Style {
        self.foreground(Color::Rgb(154, 154, 154))
    }
    pub(crate) fn subtle(self) -> Style {
        self.foreground(Color::Rgb(115, 115, 115))
    }
    pub(crate) fn border(self) -> Style {
        self.foreground(Color::Rgb(58, 58, 58))
    }
    pub(crate) fn accent(self) -> Style {
        self.foreground(Color::Rgb(250, 178, 131))
            .add_modifier(Modifier::BOLD)
    }
    pub(crate) fn selected(self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            self.accent().bg(Color::Rgb(51, 41, 34))
        }
    }
    pub(crate) fn success(self) -> Style {
        self.foreground(Color::Rgb(127, 216, 143))
    }
    pub(crate) fn warning(self) -> Style {
        self.foreground(Color::Rgb(245, 167, 66))
    }
    pub(crate) fn error(self) -> Style {
        self.foreground(Color::Rgb(224, 108, 117))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monochrome_preserves_terminal_colors_for_all_surfaces_and_states() {
        let theme = Theme::new(true);
        for style in [
            theme.background(),
            theme.panel(),
            theme.raised(),
            theme.text(),
            theme.muted(),
            theme.subtle(),
            theme.border(),
            theme.accent(),
            theme.selected(),
            theme.success(),
            theme.warning(),
            theme.error(),
        ] {
            assert!(style.fg.is_none() && style.bg.is_none());
        }
        assert!(theme.selected().add_modifier.contains(Modifier::REVERSED));
    }
}
