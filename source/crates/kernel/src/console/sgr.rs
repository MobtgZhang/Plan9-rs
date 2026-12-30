//! Color attributes for ANSI Select Graphic Rendition (CSI m).

use crate::gpu::Color;

pub(super) const DEFAULT_FG: Color = Color::new(204, 204, 204);
pub(super) const DEFAULT_BG: Color = Color::BLACK;

const ANSI: [Color; 16] = [
    Color::BLACK,
    Color::new(205, 0, 0),
    Color::new(0, 205, 0),
    Color::new(205, 205, 0),
    Color::new(0, 0, 238),
    Color::new(205, 0, 205),
    Color::new(0, 205, 205),
    DEFAULT_FG,
    Color::new(127, 127, 127),
    Color::RED,
    Color::GREEN,
    Color::YELLOW,
    Color::new(92, 92, 255),
    Color::MAGENTA,
    Color::CYAN,
    Color::WHITE,
];

#[derive(Clone, Copy)]
enum Tone {
    Default,
    Ansi(u8),
    Direct(Color),
}

impl Tone {
    fn resolve(self, default: Color, bright: bool) -> Color {
        match self {
            Self::Default => default,
            Self::Ansi(index) => ANSI[(if bright { index | 8 } else { index }) as usize],
            Self::Direct(color) => color,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Rendition {
    fg: Tone,
    bg: Tone,
    bright: bool,
    inverse: bool,
}

impl Rendition {
    pub(super) const DEFAULT: Self = Self {
        fg: Tone::Default,
        bg: Tone::Default,
        bright: false,
        inverse: false,
    };

    pub(super) fn colors(self) -> (Color, Color) {
        let fg = self.fg.resolve(
            if self.bright {
                Color::WHITE
            } else {
                DEFAULT_FG
            },
            self.bright,
        );
        let bg = self.bg.resolve(DEFAULT_BG, false);
        if self.inverse {
            (bg, fg)
        } else {
            (fg, bg)
        }
    }

    pub(super) fn apply(&mut self, mut params: &[Parameter]) {
        while let Some((&command, rest)) = params.split_first() {
            let sub_count = rest.iter().take_while(|param| param.colon).count();
            let (sub, rest) = rest.split_at(sub_count);
            params = rest;
            if matches!(command.value, 38 | 48 | 58) {
                let color = if sub.is_empty() {
                    // Legacy semicolon form consumes the mode and its operands.
                    let count = match params.first().map(|p| p.value) {
                        Some(2) => 4,
                        Some(5) => 2,
                        Some(_) => 1,
                        None => 0,
                    };
                    let count = (0..count.min(params.len()))
                        .take_while(|&i| !params.get(i + 1).is_some_and(|p| p.colon))
                        .count();
                    let (values, remaining) = params.split_at(count);
                    params = remaining;
                    extended_color(values)
                } else {
                    extended_color(sub)
                };
                if let Some(color) = color {
                    match command.value {
                        38 => self.fg = Tone::Direct(color),
                        48 => self.bg = Tone::Direct(color),
                        _ => {} // Underline color has no effect on text or background.
                    }
                }
                continue;
            }
            if !sub.is_empty() {
                continue;
            }
            match command.value {
                0 => *self = Self::DEFAULT,
                1 => self.bright = true,
                22 => self.bright = false,
                7 => self.inverse = true,
                27 => self.inverse = false,
                30..=37 => self.fg = Tone::Ansi((command.value - 30) as u8),
                39 => self.fg = Tone::Default,
                40..=47 => self.bg = Tone::Ansi((command.value - 40) as u8),
                49 => self.bg = Tone::Default,
                90..=97 => self.fg = Tone::Ansi((command.value - 90 + 8) as u8),
                100..=107 => self.bg = Tone::Ansi((command.value - 100 + 8) as u8),
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Parameter {
    pub(super) value: u16,
    // True when this field follows ':' instead of ';'.
    pub(super) colon: bool,
}

impl Parameter {
    pub(super) const EMPTY: Self = Self {
        value: 0,
        colon: false,
    };
}

fn extended_color(params: &[Parameter]) -> Option<Color> {
    match params {
        [mode, index] if mode.value == 5 => Some(indexed_color(index.value.try_into().ok()?)),
        [mode, r, g, b] if mode.value == 2 => rgb(*r, *g, *b),
        [mode, space, r, g, b] if mode.value == 2 && space.value == 0 => rgb(*r, *g, *b),
        _ => None,
    }
}

fn rgb(r: Parameter, g: Parameter, b: Parameter) -> Option<Color> {
    Some(Color::new(
        r.value.try_into().ok()?,
        g.value.try_into().ok()?,
        b.value.try_into().ok()?,
    ))
}

fn indexed_color(index: u8) -> Color {
    match index {
        0..=15 => ANSI[index as usize],
        16..=231 => {
            const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
            let index = (index - 16) as usize;
            Color::new(LEVELS[index / 36], LEVELS[index / 6 % 6], LEVELS[index % 6])
        }
        _ => {
            let gray = 8 + (index - 232) * 10;
            Color::new(gray, gray, gray)
        }
    }
}
