//! On-screen text console driver.
//!
//! Renders a scalable text terminal into the GPU framebuffer via the
//! `gpu::manager`.  Works on any `DisplayEngine` backend (GOP, Bochs VBE,
//! virtio-gpu) as long as the engine has been initialised by
//! `gpu::manager::init_from_bootinfo()`.
//!
//! Text is laid out on a fixed cell grid derived from the installed vector
//! font: the cell width is the advance of a reference half-width glyph (so a
//! monospace face such as Sarasa-Term lines up exactly), the line height
//! comes from the font's `hhea` metrics, and glyphs are drawn with their
//! true baseline inside the line box.  Multi-byte UTF-8 sequences written
//! through `putchar` are decoded before rendering.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use alloc::{boxed::Box, vec::Vec};
use crate::gpu;
use crate::gpu::Color;
use crate::font::{self, ScaledFont, BuiltinBitmapFont};

mod graphics;
mod sgr;
use graphics::Symbol;
use sgr::{Parameter, Rendition, DEFAULT_BG, DEFAULT_FG};

/// Cursor state for the text terminal.
static mut CURSOR_X: i32 = 0;
static mut CURSOR_Y: i32 = 0;
/// Whether the cursor has been drawn (to avoid drawing it at (0,0) before text starts).
static mut CURSOR_DRAWN: bool = false;
static mut CURSOR_VISIBLE: bool = true;
static mut CURSOR_PIXELS: Vec<Color> = Vec::new();
static mut WRAP_PENDING: bool = false;
static mut AUTOWRAP: bool = true;
static mut SCROLL_REGION: Option<(i32, i32)> = None;
static mut INSERT_MODE: bool = false;
static mut LAST_GLYPH: Option<Glyph> = None;
static APPLICATION_CURSOR: AtomicBool = AtomicBool::new(false);

static mut RENDITION: Rendition = Rendition::DEFAULT;
static mut CHARSETS: CharacterSets = CharacterSets::ASCII;
static mut SAVED_CURSOR: CursorState = CursorState::ORIGIN;
static mut ALTERNATE_SCREEN: Option<AlternateScreen> = None;

/// Pixel size of the font (in framebuffer pixels).
static mut FONT_PX: u32 = 24;

/// Width of one half-width character cell (pixels).
static mut CELL_W: u32 = 12;
/// Height of one text line box (pixels).
static mut LINE_H: u32 = 30;
/// Baseline offset from the top of the line box (pixels).
static mut BASELINE: u32 = 24;

/// Number of text columns and rows (derived from framebuffer and cell size).
static mut COLS: usize = 0;
static mut ROWS: usize = 0;

/// Whether `init_console()` has completed successfully on a real framebuffer.
static mut CONSOLE_INIT: bool = false;

/// Incremental UTF-8 decoder state for `putchar`.
static mut UTF8_BUF: [u8; 4] = [0; 4];
static mut UTF8_LEN: usize = 0;
static mut UTF8_NEED: usize = 0;

// ---------------------------------------------------------------------------
// ANSI escape-sequence state
// ---------------------------------------------------------------------------
//
const ESC_NONE: u8 = 0;
const ESC_START: u8 = 1;
const ESC_CSI: u8 = 2;
const ESC_STRING: u8 = 3;
const ESC_STRING_END: u8 = 4;
const ESC_INTERMEDIATE: u8 = 5;
const ESC_G0: u8 = 6;
const ESC_G1: u8 = 7;

static mut ESC_STATE: u8 = ESC_NONE;
const CSI_PARAM_LIMIT: usize = 32;
static mut ESC_PARAMS: [Parameter; CSI_PARAM_LIMIT] = [Parameter::EMPTY; CSI_PARAM_LIMIT];
static mut ESC_INDEX: usize = 0;
static mut ESC_UNSUPPORTED: bool = false;
static mut ESC_IS_OSC: bool = false;
static mut CSI_ENTRY: bool = false;
static mut CSI_PRIVATE: bool = false;

// ============================================================================
// Initialisation
// ============================================================================

/// Initialise the on-screen text console.
///
/// Clears the framebuffer to the background colour, resets the cursor to (0, 0),
/// and computes the text grid from the framebuffer dimensions and the
/// installed font's metrics. Safe to call after
/// `gpu::manager::init_from_bootinfo()`.
pub fn init_console() {
    gpu::manager::with_mut(|engine| {
        let info = engine.info();
        let px = unsafe { FONT_PX.max(8) };

        // Use the font face installed at boot (Sarasa-Gothic if it was
        // loaded from the root archive), otherwise the built-in fallback.
        let source: &'static dyn font::Font = match font::ttf() {
            Some(f) => f as &dyn font::Font,
            None => &BuiltinBitmapFont as &dyn font::Font,
        };
        let scaled = Box::leak(Box::new(ScaledFont::new(source, px)));
        font::set_font(scaled);

        // Cell width: the advance of a reference half-width glyph.  For a
        // monospace face such as Sarasa-Term every Latin glyph shares this
        // advance, so columns line up exactly; CJK glyphs are double width.
        let mut cell_w = font::char_advance('M' as u32);
        if cell_w == 0 {
            cell_w = (px / 2).max(4);
        }

        // Line box: ascent + descent + leading straight from `hhea`.
        let (asc, desc, gap) = font::line_metrics();
        let line_h = (asc + desc + gap).max(px / 2);
        let baseline = asc + gap / 2;

        let cols = (info.width as u64 / cell_w as u64) as usize;
        let rows = (info.height as u64 / line_h as u64) as usize;

        // The null engine has a zero-sized framebuffer.  Do not mark the
        // graphical console as usable in that case; `/dev/console` will
        // fall back to the serial/VGA text path instead.
        if cols == 0 || rows == 0 {
            unsafe { CONSOLE_INIT = false; }
            crate::serial::put_bytes(b"[console] no usable framebuffer; using serial/VGA fallback\n");
            return;
        }

        unsafe {
            CELL_W = cell_w;
            LINE_H = line_h;
            BASELINE = baseline;
            COLS = cols;
            ROWS = rows;
            CURSOR_X = 0;
            CURSOR_Y = 0;
            CURSOR_DRAWN = false;
            CURSOR_VISIBLE = true;
            CURSOR_PIXELS = alloc::vec![DEFAULT_BG; (cell_w * cursor_height(line_h)) as usize];
            WRAP_PENDING = false;
            AUTOWRAP = true;
            SCROLL_REGION = None;
            INSERT_MODE = false;
            LAST_GLYPH = None;
            APPLICATION_CURSOR.store(false, Ordering::Relaxed);
            ESC_STATE = ESC_NONE;
            RENDITION = Rendition::DEFAULT;
            CHARSETS = CharacterSets::ASCII;
            SAVED_CURSOR = CursorState::ORIGIN;
            ALTERNATE_SCREEN = None;
            UTF8_LEN = 0;
            UTF8_NEED = 0;
        }

        // Clear the framebuffer to black.
        engine.fill_rect(
            gpu::Rect::new(0, 0, info.width, info.height),
            Color::BLACK,
        );
        engine.flush();

        unsafe { CONSOLE_INIT = true; }

        // Log the console dimensions.
        crate::serial::put_bytes(b"[console] cols=");
        crate::serial::put_hex_u32(cols as u32);
        crate::serial::put_bytes(b" rows=");
        crate::serial::put_hex_u32(rows as u32);
        crate::serial::put_bytes(b" font_px=");
        crate::serial::put_hex_u32(px);
        crate::serial::put_bytes(b" cell=");
        crate::serial::put_hex_u32(cell_w);
        crate::serial::put_bytes(b" line=");
        crate::serial::put_hex_u32(line_h);
        crate::serial::put_bytes(b"\n");
    });
}

/// Returns whether `init_console()` has completed successfully.
pub fn is_initialised() -> bool {
    unsafe { CONSOLE_INIT }
}

/// Return the grid size used for terminal clients.
pub fn dimensions() -> (usize, usize) {
    unsafe { (COLS, ROWS) }
}

pub(crate) fn application_cursor_keys() -> bool {
    APPLICATION_CURSOR.load(Ordering::Relaxed)
}

/// Set the font pixel size (must be called before `init_console`).
pub fn set_font_px(px: u32) {
    unsafe { FONT_PX = px.max(8); }
}

/// Returns the current font pixel size.
pub fn font_px() -> u32 {
    unsafe { FONT_PX }
}

/// Returns the width of one half-width character cell in pixels.
pub fn cell_w() -> u32 {
    unsafe { CELL_W }
}

/// Returns the height of one text line in pixels.
pub fn line_h() -> u32 {
    unsafe { LINE_H }
}

// ============================================================================
// UTF-8 decoding
// ============================================================================

/// Event decoded from an incoming byte stream.
enum Event {
    /// A printable character ready to be drawn.
    Char(char),
    /// A control byte (`\n`, `\r`, `\t`, backspace).
    Ctrl(u8),
    /// Nothing to do for this byte.
    Skip,
}

/// Feed one byte to the UTF-8 decoder / control-byte classifier.
fn decode_byte(c: u8) -> Event {
    if c < 0x80 {
        // ASCII terminates any pending multi-byte sequence (dropped if
        // incomplete) and never continues one.
        unsafe {
            UTF8_LEN = 0;
            UTF8_NEED = 0;
        }
        match c {
            b'\n' | b'\r' | b'\t' | b'\x08' | b'\x0e' | b'\x0f' => Event::Ctrl(c),
            0x20..=0x7e => Event::Char(c as char),
            _ => Event::Skip,
        }
    } else if c & 0xC0 == 0x80 {
        // Continuation byte.
        unsafe {
            if UTF8_LEN == 0 || UTF8_LEN >= UTF8_NEED {
                return Event::Skip; // stray continuation
            }
            UTF8_BUF[UTF8_LEN] = c;
            UTF8_LEN += 1;
            if UTF8_LEN < UTF8_NEED {
                return Event::Skip;
            }
            let bytes = [UTF8_BUF[0], UTF8_BUF[1], UTF8_BUF[2], UTF8_BUF[3]];
            UTF8_LEN = 0;
            UTF8_NEED = 0;
            let slice = &bytes[..utf8_seq_len(bytes[0]).unwrap_or(0).min(4)];
            if let Ok(s) = core::str::from_utf8(slice) {
                if let Some(ch) = s.chars().next() {
                    return Event::Char(ch);
                }
            }
            Event::Skip
        }
    } else {
        // Lead byte of a new sequence.
        let Some(len) = utf8_seq_len(c) else { return Event::Skip; };
        unsafe {
            UTF8_BUF[0] = c;
            UTF8_LEN = 1;
            UTF8_NEED = len;
        }
        if len == 1 {
            unsafe { UTF8_LEN = 0; UTF8_NEED = 0; }
            Event::Char(c as char)
        } else {
            Event::Skip
        }
    }
}

/// Length in bytes of a UTF-8 sequence starting with `lead`, or `None` when
/// the byte cannot start a valid sequence (over-long / out of range).
fn utf8_seq_len(lead: u8) -> Option<usize> {
    match lead {
        0xC2..=0xDF => Some(2), // no over-long 2-byte forms
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

// ============================================================================
// ANSI escape handling
// ============================================================================

/// Consume VT100/ANSI sequences without leaking control bytes to the display.
fn consume_escape(engine: &mut dyn gpu::DisplayEngine, c: u8) -> bool {
    unsafe {
        let state = ESC_STATE;
        if state == ESC_NONE {
            if c != 0x1b {
                return false;
            }
            UTF8_LEN = 0;
            UTF8_NEED = 0;
            ESC_STATE = ESC_START;
            return true;
        }
        if matches!(c, 0x18 | 0x1a) {
            ESC_STATE = ESC_NONE;
            return true;
        }
        if matches!(state, ESC_STRING | ESC_STRING_END) {
            ESC_STATE = match c {
                7 if ESC_IS_OSC => ESC_NONE,
                0x1b => ESC_STRING_END,
                b'\\' if state == ESC_STRING_END => ESC_NONE,
                _ => ESC_STRING,
            };
            return true;
        }
        // C0 controls may occur between escape sequence bytes.
        if c < 0x20 && c != 0x1b {
            return false;
        }
        if c == 0x7f {
            return true;
        }
        let csi_entry = CSI_ENTRY;
        CSI_ENTRY = false;
        match (state, c) {
            (_, 0x1b) => ESC_STATE = ESC_START,
            (ESC_START, b'[') => {
                ESC_PARAMS[0] = Parameter::EMPTY;
                ESC_INDEX = 0;
                ESC_UNSUPPORTED = false;
                CSI_ENTRY = true;
                CSI_PRIVATE = false;
                ESC_STATE = ESC_CSI;
            }
            (ESC_START, b']' | b'P' | b'X' | b'^' | b'_') => {
                ESC_IS_OSC = c == b']';
                ESC_STATE = ESC_STRING;
            }
            (ESC_START, b'7') => {
                SAVED_CURSOR = CursorState::current();
                ESC_STATE = ESC_NONE;
            }
            (ESC_START, b'8') => {
                restore_cursor(engine, SAVED_CURSOR);
                ESC_STATE = ESC_NONE;
            }
            (ESC_START, b'D' | b'E' | b'M') => {
                hide_cursor(engine);
                if c == b'E' {
                    CURSOR_X = 0;
                }
                CURSOR_Y = index_line(engine, CURSOR_Y, c == b'M', RENDITION.colors().1);
                WRAP_PENDING = false;
                show_cursor(engine);
                engine.flush();
                ESC_STATE = ESC_NONE;
            }
            (ESC_START, b'(') => ESC_STATE = ESC_G0,
            (ESC_START, b')') => ESC_STATE = ESC_G1,
            (ESC_G0 | ESC_G1, 0x30..=0x7e) => {
                if state == ESC_G0 {
                    CHARSETS.g0 = c == b'0';
                } else {
                    CHARSETS.g1 = c == b'0';
                }
                ESC_STATE = ESC_NONE;
            }
            (ESC_START | ESC_INTERMEDIATE, 0x20..=0x2f) => ESC_STATE = ESC_INTERMEDIATE,
            (ESC_CSI, b'?') if csi_entry => CSI_PRIVATE = true,
            (ESC_CSI, b'0'..=b'9') => {
                ESC_PARAMS[ESC_INDEX].value = ESC_PARAMS[ESC_INDEX].value
                    .saturating_mul(10)
                    .saturating_add(u16::from(c - b'0'));
            }
            (ESC_CSI, b';' | b':') if ESC_INDEX + 1 < CSI_PARAM_LIMIT => {
                ESC_INDEX += 1;
                ESC_PARAMS[ESC_INDEX] = Parameter { value: 0, colon: c == b':' };
            }
            (ESC_CSI, 0x20..=0x3f) => ESC_UNSUPPORTED = true,
            (ESC_CSI, 0x40..=0x7e) => {
                ESC_STATE = ESC_NONE;
                if !ESC_UNSUPPORTED {
                    let params = ESC_PARAMS;
                    let fields = &params[..=ESC_INDEX];
                    if CSI_PRIVATE {
                        if matches!(c, b'h' | b'l') && !fields.iter().any(|field| field.colon) {
                            set_private_modes(engine, fields, c == b'h');
                        }
                    } else if c == b'm' {
                        (*(&raw mut RENDITION)).apply(fields);
                    } else if ESC_INDEX <= 1 && (ESC_INDEX == 0 || !params[1].colon) {
                        let second = if ESC_INDEX == 1 { params[1].value } else { 0 };
                        apply_csi(engine, c, params[0].value, second);
                    }
                }
            }
            _ => ESC_STATE = ESC_NONE,
        }
    }
    true
}

#[derive(Clone, Copy)]
struct CharacterSets {
    g0: bool,
    g1: bool,
    use_g1: bool,
}

impl CharacterSets {
    const ASCII: Self = Self { g0: false, g1: false, use_g1: false };

    fn line_drawing(self, ch: char) -> Option<char> {
        if !(if self.use_g1 { self.g1 } else { self.g0 }) {
            return None;
        }
        // DEC Special Graphics maps the ASCII range 0x60..=0x7e.
        const GRAPHICS: [char; 31] = [
            '◆', '▒', '␉', '␌', '␍', '␊', '°', '±',
            '␤', '␋', '┘', '┐', '┌', '└', '┼', '⎺',
            '⎻', '─', '⎼', '⎽', '├', '┤', '┴', '┬',
            '│', '≤', '≥', 'π', '≠', '£', '·',
        ];
        let index = (ch as u32).checked_sub(0x60)?;
        GRAPHICS.get(index as usize).copied()
    }
}

#[derive(Clone, Copy)]
struct CursorState {
    x: i32,
    y: i32,
    wrap: bool,
    rendition: Rendition,
    charsets: CharacterSets,
}

impl CursorState {
    const ORIGIN: Self = Self {
        x: 0,
        y: 0,
        wrap: false,
        rendition: Rendition::DEFAULT,
        charsets: CharacterSets::ASCII,
    };

    fn current() -> Self {
        unsafe {
            Self {
                x: CURSOR_X, y: CURSOR_Y, wrap: WRAP_PENDING,
                rendition: RENDITION, charsets: CHARSETS,
            }
        }
    }

    fn load(self) {
        unsafe {
            CURSOR_X = self.x;
            CURSOR_Y = self.y;
            WRAP_PENDING = self.wrap;
            RENDITION = self.rendition;
            CHARSETS = self.charsets;
        }
    }
}

struct AlternateScreen {
    previous_frame: Vec<Color>,
    cursor: CursorState,
    saved_cursor: CursorState,
    scroll_region: Option<(i32, i32)>,
    last_glyph: Option<Glyph>,
}

fn restore_cursor(engine: &mut dyn gpu::DisplayEngine, cursor: CursorState) {
    hide_cursor(engine);
    cursor.load();
    show_cursor(engine);
    engine.flush();
}

fn set_private_modes(engine: &mut dyn gpu::DisplayEngine, params: &[Parameter], enabled: bool) {
    for param in params {
        match param.value {
            1 => APPLICATION_CURSOR.store(enabled, Ordering::Relaxed),
            7 => unsafe {
                AUTOWRAP = enabled;
                WRAP_PENDING = false;
            },
            25 => {
                unsafe { CURSOR_VISIBLE = enabled; }
                if enabled { show_cursor(engine); } else { hide_cursor(engine); }
                engine.flush();
            }
            1048 if enabled => unsafe { SAVED_CURSOR = CursorState::current(); },
            1048 => restore_cursor(engine, unsafe { SAVED_CURSOR }),
            1049 => alternate_screen(engine, enabled),
            _ => {}
        }
    }
}

fn alternate_screen(engine: &mut dyn gpu::DisplayEngine, enabled: bool) {
    // The display lock protects both the framebuffer and saved terminal state.
    let alternate = unsafe { &mut *(&raw mut ALTERNATE_SCREEN) };
    let (width, height) = (engine.info().width, engine.info().height);
    if enabled {
        if alternate.is_some() {
            return;
        }
        let Some(count) = (width as usize).checked_mul(height as usize) else { return; };
        let mut frame = Vec::new();
        if frame.try_reserve_exact(count).is_err() {
            return;
        }
        hide_cursor(engine);
        for y in 0..height {
            for x in 0..width {
                frame.push(engine.get_pixel(x, y));
            }
        }
        *alternate = Some(AlternateScreen {
            previous_frame: frame,
            cursor: CursorState::current(),
            saved_cursor: unsafe { SAVED_CURSOR },
            scroll_region: unsafe { SCROLL_REGION },
            last_glyph: unsafe { LAST_GLYPH },
        });
        CursorState::ORIGIN.load();
        unsafe {
            SAVED_CURSOR = CursorState::ORIGIN;
            SCROLL_REGION = None;
            LAST_GLYPH = None;
        }
        engine.fill_rect(gpu::Rect::new(0, 0, width, height), DEFAULT_BG);
    } else {
        let Some(previous) = alternate.take() else { return; };
        hide_cursor(engine);
        for (y, row) in previous.previous_frame.chunks_exact(width as usize).enumerate() {
            for (x, pixel) in row.iter().enumerate() {
                engine.put_pixel(x as u32, y as u32, *pixel);
            }
        }
        previous.cursor.load();
        unsafe {
            SAVED_CURSOR = previous.saved_cursor;
            SCROLL_REGION = previous.scroll_region;
            LAST_GLYPH = previous.last_glyph;
        }
    }
    show_cursor(engine);
    engine.flush();
}

fn apply_csi(engine: &mut dyn gpu::DisplayEngine, command: u8, first: u16, second: u16) {
    let distance = i32::from(first.max(1));
    let (x, y, cell, line, cols, rows) = unsafe {
        let (cell, line) = (CELL_W as i32, LINE_H as i32);
        (CURSOR_X / cell, CURSOR_Y / line, cell, line, COLS as i32, ROWS as i32)
    };
    match command {
        b'h' | b'l' if first == 4 => unsafe { INSERT_MODE = command == b'h'; },
        b'r' => {
            let end = if second == 0 { rows } else { i32::from(second) };
            if distance < end && end <= rows {
                hide_cursor(engine);
                unsafe {
                    SCROLL_REGION = Some(((distance - 1) * line, end * line));
                    CURSOR_X = 0;
                    CURSOR_Y = 0;
                    WRAP_PENDING = false;
                }
                show_cursor(engine);
                engine.flush();
            }
        }
        b'b' => {
            if let Some(glyph) = unsafe { LAST_GLYPH } {
                hide_cursor(engine);
                let (fg, bg) = unsafe { RENDITION.colors() };
                for _ in 0..distance {
                    put_glyph(engine, glyph, fg, bg);
                }
                show_cursor(engine);
                engine.flush();
            }
        }
        _ => {}
    }
    let (next_x, next_y) = match command {
        b'A' => (x, y - distance),
        b'B' => (x, y + distance),
        b'C' => (x + distance, y),
        b'D' => (x - distance, y),
        b'E' => (0, y + distance),
        b'F' => (0, y - distance),
        b'G' => (distance - 1, y),
        b'd' => (x, distance - 1),
        b'H' | b'f' => (i32::from(second.max(1)) - 1, distance - 1),
        b'J' | b'K' | b'X' | b'@' | b'P' | b'L' | b'M' | b'S' | b'T' => (x, y),
        _ => return,
    };
    hide_cursor(engine);
    let (cx, cy, cw, lh) = ((x * cell) as u32, (y * line) as u32, cell as u32, line as u32);
    let (width, height) = (engine.info().width, engine.info().height);
    let (_, bg) = unsafe { RENDITION.colors() };
    match (command, first) {
        (b'K' | b'J', 0) => {
            engine.fill_rect(gpu::Rect::new(cx, cy, width - cx, lh), bg);
            if command == b'J' {
                engine.fill_rect(gpu::Rect::new(0, cy + lh, width, height - cy - lh), bg);
            }
        }
        (b'K' | b'J', 1) => {
            engine.fill_rect(gpu::Rect::new(0, cy, cx + cw, lh), bg);
            if command == b'J' {
                engine.fill_rect(gpu::Rect::new(0, 0, width, cy), bg);
            }
        }
        (b'K', 2) => engine.fill_rect(gpu::Rect::new(0, cy, width, lh), bg),
        (b'J', 2) => engine.fill_rect(gpu::Rect::new(0, 0, width, height), bg),
        (b'X', _) => engine.fill_rect(gpu::Rect::new(cx, cy, cw * distance.min(cols - x) as u32, lh), bg),
        (b'@' | b'P', _) => {
            let count = cw * distance.min(cols - x) as u32;
            shift_cells(engine, cx, cy, count, command == b'@', bg);
        }
        (b'L' | b'M' | b'S' | b'T', _) => {
            let (top, bottom) = scroll_region();
            let step = line * distance.min(rows);
            match command {
                b'S' => scroll_rows(engine, top, bottom, step, bg),
                b'T' => scroll_rows(engine, top, bottom, -step, bg),
                b'L' if (top..bottom).contains(&(cy as i32)) =>
                    scroll_rows(engine, cy as i32, bottom, -step, bg),
                b'M' if (top..bottom).contains(&(cy as i32)) =>
                    scroll_rows(engine, cy as i32, bottom, step, bg),
                _ => {}
            }
        }
        _ => {}
    }
    unsafe {
        CURSOR_X = next_x.clamp(0, cols - 1) * cell;
        CURSOR_Y = next_y.clamp(0, rows - 1) * line;
        WRAP_PENDING = false;
    }
    show_cursor(engine);
    engine.flush();
}

fn scroll_region() -> (i32, i32) {
    unsafe { SCROLL_REGION.unwrap_or((0, ROWS as i32 * LINE_H as i32)) }
}

fn index_line(engine: &mut dyn gpu::DisplayEngine, y: i32, reverse: bool, bg: Color) -> i32 {
    let (top, bottom) = scroll_region();
    let (line, height) = unsafe { (LINE_H as i32, ROWS as i32 * LINE_H as i32) };
    match reverse {
        true if y == top => scroll_rows(engine, top, bottom, -line, bg),
        false if y == bottom - line => scroll_rows(engine, top, bottom, line, bg),
        true => return (y - line).max(0),
        false => return (y + line).min(height - line),
    }
    y
}

fn scroll_rows(engine: &mut dyn gpu::DisplayEngine, top: i32, bottom: i32, step: i32, bg: Color) {
    let width = engine.info().width;
    let height = (bottom - top) as u32;
    let count = step.unsigned_abs().min(height);
    let top = top as u32;
    if step > 0 {
        if top == 0 && bottom == unsafe { ROWS as i32 * LINE_H as i32 } {
            engine.scroll_up(count, bg);
        } else {
            move_pixels(engine, gpu::Rect::new(0, top + count, width, height - count), 0, top);
            engine.fill_rect(gpu::Rect::new(0, top + height - count, width, count), bg);
        }
    } else {
        move_pixels(engine, gpu::Rect::new(0, top, width, height - count), 0, top + count);
        engine.fill_rect(gpu::Rect::new(0, top, width, count), bg);
    }
}

fn shift_cells(engine: &mut dyn gpu::DisplayEngine, x: u32, y: u32, count: u32, right: bool, bg: Color) {
    let (line, edge) = unsafe { (LINE_H, COLS as u32 * CELL_W) };
    let (from, to, erase) = if right { (x, x + count, x) } else { (x + count, x, edge - count) };
    move_pixels(engine, gpu::Rect::new(from, y, edge - x - count, line), to, y);
    engine.fill_rect(gpu::Rect::new(erase, y, count, line), bg);
}

fn move_pixels(engine: &mut dyn gpu::DisplayEngine, source: gpu::Rect, x: u32, y: u32) {
    for dy in 0..source.height {
        let dy = if y > source.y { source.height - 1 - dy } else { dy };
        for dx in 0..source.width {
            let dx = if x > source.x { source.width - 1 - dx } else { dx };
            let color = engine.get_pixel(source.x + dx, source.y + dy);
            engine.put_pixel(x + dx, y + dy, color);
        }
    }
}

// ============================================================================
// Character output
// ============================================================================

#[derive(Clone, Copy)]
struct Glyph {
    ch: char,
    width: i32,
    symbol: Option<Symbol>,
}

fn terminal_glyph(ch: char) -> Glyph {
    let (cell, cols) = unsafe { (CELL_W, COLS as u32) };
    let graphics = unsafe { CHARSETS.line_drawing(ch) };
    let ch = graphics.unwrap_or(ch);
    let symbol = Symbol::from_char(ch);
    if graphics.is_some() || symbol.is_some() {
        return Glyph { ch, width: cell as i32, symbol };
    }
    let advance = font::char_advance(ch as u32);
    let cells = ((advance + cell / 2) / cell).max(1).min(cols);
    Glyph { ch, width: (cells * cell) as i32, symbol: None }
}

fn put_glyph(engine: &mut dyn gpu::DisplayEngine, glyph: Glyph, fg: Color, bg: Color) {
    let (mut x, mut y, cell, edge, autowrap, pending, insert) = unsafe {
        (CURSOR_X, CURSOR_Y, CELL_W as i32, COLS as i32 * CELL_W as i32, AUTOWRAP, WRAP_PENDING, INSERT_MODE)
    };
    if autowrap && (pending || x + glyph.width > edge) {
        x = 0;
        y = index_line(engine, y, false, bg);
    }
    let width = glyph.width.min(edge - x);
    if insert {
        shift_cells(engine, x as u32, y as u32, width as u32, true, bg);
    }
    let rect = gpu::Rect::new(x as u32, y as u32, width as u32, unsafe { LINE_H });
    engine.fill_rect(rect, bg);
    if let Some(symbol) = glyph.symbol {
        symbol.draw(engine, rect, fg);
    } else {
        font::draw_cell(engine, rect, unsafe { BASELINE } as i32, glyph.ch, fg, bg);
    }
    x += width;
    unsafe {
        WRAP_PENDING = autowrap && x == edge;
        CURSOR_X = x.min(edge - cell);
        CURSOR_Y = y;
    }
}

fn control(engine: &mut dyn gpu::DisplayEngine, c: u8, bg: Color) {
    unsafe {
        let cell = CELL_W as i32;
        match c {
            b'\n' => {
                CURSOR_X = 0;
                CURSOR_Y = index_line(engine, CURSOR_Y, false, bg);
            }
            b'\r' => CURSOR_X = 0,
            b'\t' => {
                let tab = cell * 8;
                CURSOR_X = (((CURSOR_X + tab) / tab) * tab).min((COLS as i32 - 1) * cell);
            }
            // The cursor is already clamped to the last cell when wrap is pending.
            b'\x08' if !WRAP_PENDING => CURSOR_X = (CURSOR_X - cell).max(0),
            _ => {}
        }
        WRAP_PENDING = false;
    }
}

/// Write a single byte to the console.
pub fn putchar(c: u8) {
    if !is_initialised() {
        return;
    }

    // Rendering a glyph can take a while; keep the 16-byte UART FIFO from
    // overflowing by moving waiting bytes into the software RX buffer.
    crate::cons::poll_serial_rx();

    // Defensive guard: a usable engine always has at least one cell.
    unsafe {
        if COLS == 0 || ROWS == 0 {
            return;
        }
    }

    gpu::manager::with_mut(|engine| {
        if consume_escape(engine, c) {
            return;
        }
        let event = decode_byte(c);
        match event {
            Event::Skip => return,
            Event::Ctrl(c @ (0x0e | 0x0f)) => {
                unsafe { CHARSETS.use_g1 = c == 0x0e; }
                return;
            }
            _ => {}
        }
        let (fg, bg) = unsafe { RENDITION.colors() };
        hide_cursor(engine);
        match event {
            Event::Char(ch) => {
                let glyph = terminal_glyph(ch);
                put_glyph(engine, glyph, fg, bg);
                unsafe { LAST_GLYPH = Some(glyph); }
            }
            Event::Ctrl(c) => control(engine, c, bg),
            Event::Skip => unreachable!(),
        }
        show_cursor(engine);
        engine.flush();
    });
}

/// Write a byte slice to the console.
pub fn puts_bytes(bytes: &[u8]) {
    for &b in bytes {
        putchar(b);
    }
}

/// Write a string to the console.
pub fn puts(s: &str) {
    puts_bytes(s.as_bytes());
}

/// Write an unsigned 64-bit integer in decimal.
pub fn putu(mut v: u64) {
    if v == 0 { putchar(b'0'); return; }
    let mut buf = [0u8; 24];
    let mut i = 0;
    while v > 0 {
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        putchar(buf[i]);
    }
}

// ============================================================================
// Cursor rendering
// ============================================================================

fn cursor_height(line_height: u32) -> u32 {
    (line_height / 10).max(2).min(line_height)
}

fn hide_cursor(engine: &mut dyn gpu::DisplayEngine) {
    unsafe {
        if CURSOR_DRAWN {
            paint_cursor(engine, CURSOR_X, CURSOR_Y, false);
            CURSOR_DRAWN = false;
        }
    }
}

fn show_cursor(engine: &mut dyn gpu::DisplayEngine) {
    unsafe {
        if CURSOR_VISIBLE && !CURSOR_DRAWN {
            paint_cursor(engine, CURSOR_X, CURSOR_Y, true);
            CURSOR_DRAWN = true;
        }
    }
}

/// Draw the underline cursor and restore the previous pixels when it moves.
fn paint_cursor(engine: &mut dyn gpu::DisplayEngine, cx: i32, cy: i32, show: bool) {
    let (cell, line) = unsafe { (CELL_W, LINE_H) };
    let top = cy as u32 + line - cursor_height(line);
    // All callers hold the display engine lock.
    let saved = unsafe { &mut *(&raw mut CURSOR_PIXELS) };
    for (row, pixels) in saved.chunks_exact_mut(cell as usize).enumerate() {
        let y = top + row as u32;
        for (col, pixel) in pixels.iter_mut().enumerate() {
            let x = cx as u32 + col as u32;
            if show {
                *pixel = engine.get_pixel(x, y);
                let cursor = if u16::from(pixel.r) + u16::from(pixel.g) + u16::from(pixel.b) > 384 {
                    Color::BLACK
                } else {
                    DEFAULT_FG
                };
                engine.put_pixel(x, y, cursor);
            } else {
                engine.put_pixel(x, y, *pixel);
            }
        }
    }
}

// ============================================================================
// fmt::Write support (for print!/println! macros)
// ============================================================================

pub struct ConsoleWriter;

impl Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        puts(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ({
        use core::fmt::Write;
        let _ = write!($crate::console::ConsoleWriter, $($arg)*);
    });
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}
