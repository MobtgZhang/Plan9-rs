//! Cell-aligned terminal lines and blocks, independent of the installed font.

use crate::gpu::{Color, DisplayEngine, Rect};

const LEFT: u8 = 1;
const RIGHT: u8 = 2;
const UP: u8 = 4;
const DOWN: u8 = 8;

#[derive(Clone, Copy)]
pub(super) enum Symbol {
    Lines(u8),
    Scanline(u32),
    Bottom(u32),
    Left(u32),
    TopHalf,
    RightHalf,
    Shade(u32),
}

impl Symbol {
    pub(super) fn from_char(ch: char) -> Option<Self> {
        let connections = match ch {
            '─' => LEFT | RIGHT,
            '│' => UP | DOWN,
            '┌' => RIGHT | DOWN,
            '┐' => LEFT | DOWN,
            '└' => RIGHT | UP,
            '┘' => LEFT | UP,
            '├' => UP | DOWN | RIGHT,
            '┤' => UP | DOWN | LEFT,
            '┬' => LEFT | RIGHT | DOWN,
            '┴' => LEFT | RIGHT | UP,
            '┼' => LEFT | RIGHT | UP | DOWN,
            '⎺' => return Some(Self::Scanline(1)),
            '⎻' => return Some(Self::Scanline(2)),
            '⎼' => return Some(Self::Scanline(4)),
            '⎽' => return Some(Self::Scanline(5)),
            '▁'..='█' => return Some(Self::Bottom(ch as u32 - '▁' as u32 + 1)),
            '▉'..='▏' => return Some(Self::Left('▏' as u32 - ch as u32 + 1)),
            '▀' => return Some(Self::TopHalf),
            '▐' => return Some(Self::RightHalf),
            '░'..='▓' => return Some(Self::Shade(ch as u32 - '░' as u32 + 1)),
            _ => return None,
        };
        Some(Self::Lines(connections))
    }

    pub(super) fn draw(self, engine: &mut dyn DisplayEngine, rect: Rect, fg: Color) {
        let Rect {
            x,
            y,
            width,
            height,
        } = rect;
        let thickness = (width / 8).max(1).min(height);
        let mid_x = (width - thickness) / 2;
        let mid_y = (height - thickness) / 2;
        match self {
            Self::Lines(mask) => {
                if mask & LEFT != 0 {
                    engine.fill_rect(Rect::new(x, y + mid_y, mid_x + thickness, thickness), fg);
                }
                if mask & RIGHT != 0 {
                    engine.fill_rect(
                        Rect::new(x + mid_x, y + mid_y, width - mid_x, thickness),
                        fg,
                    );
                }
                if mask & UP != 0 {
                    engine.fill_rect(Rect::new(x + mid_x, y, thickness, mid_y + thickness), fg);
                }
                if mask & DOWN != 0 {
                    engine.fill_rect(
                        Rect::new(x + mid_x, y + mid_y, thickness, height - mid_y),
                        fg,
                    );
                }
            }
            Self::Scanline(position) => {
                engine.fill_rect(
                    Rect::new(x, y + (height - thickness) * position / 6, width, thickness),
                    fg,
                );
            }
            Self::Bottom(eighths) => {
                let rows = (height * eighths).div_ceil(8);
                engine.fill_rect(Rect::new(x, y + height - rows, width, rows), fg);
            }
            Self::Left(eighths) => {
                engine.fill_rect(Rect::new(x, y, (width * eighths).div_ceil(8), height), fg);
            }
            Self::TopHalf => engine.fill_rect(Rect::new(x, y, width, height.div_ceil(2)), fg),
            Self::RightHalf => {
                engine.fill_rect(Rect::new(x + width / 2, y, width.div_ceil(2), height), fg)
            }
            Self::Shade(level) => {
                const PATTERN: [[u32; 2]; 2] = [[0, 2], [3, 1]];
                for py in y..y + height {
                    for px in x..x + width {
                        if PATTERN[(py % 2) as usize][(px % 2) as usize] < level {
                            engine.put_pixel(px, py, fg);
                        }
                    }
                }
            }
        }
    }
}
