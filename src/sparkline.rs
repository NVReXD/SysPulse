// Рендер плавных линейных графиков (Sparkline) с градиентной заливкой, сеткой и светящейся точкой
// в `slint::Image` (SharedPixelBuffer<Rgba8Pixel>) — визуальный аналог графиков из Helium.

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

pub fn render_sparkline(
    samples: &[f32],
    width: u32,
    height: u32,
    color: (u8, u8, u8),
    bg: (u8, u8, u8),
    grid: (u8, u8, u8),
) -> Image {
    let w = width.max(64) as usize;
    let h = height.max(32) as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w as u32, h as u32);
    let pixels = buf.make_mut_slice();

    // 1. Фон
    for p in pixels.iter_mut() {
        *p = Rgba8Pixel::new(bg.0, bg.1, bg.2, 255);
    }

    // 2. Тонкая горизонтальная сетка (25%, 50%, 75%)
    for frac in [0.25f32, 0.50, 0.75] {
        let gy = ((h as f32 - 1.0) * frac).round() as usize;
        if gy < h {
            for x in (0..w).step_by(2) {
                let p = &mut pixels[gy * w + x];
                p.r = ((p.r as u16 * 3 + grid.0 as u16 * 2) / 5) as u8;
                p.g = ((p.g as u16 * 3 + grid.1 as u16 * 2) / 5) as u8;
                p.b = ((p.b as u16 * 3 + grid.2 as u16 * 2) / 5) as u8;
            }
        }
    }

    if samples.len() < 2 {
        return Image::from_rgba8(buf);
    }

    let pad_top = 6.0f32;
    let pad_bot = 5.0f32;
    let usable_h = (h as f32 - pad_top - pad_bot).max(4.0);
    let pad_right = 7.0f32;
    let usable_w = (w as f32 - pad_right - 2.0).max(4.0);

    // Вычисляем Y для каждого X (линейная интерполяция между сэмплами)
    let n = samples.len();
    let mut ys = vec![0.0f32; w];
    for x in 0..w {
        let t = (x as f32 / usable_w).clamp(0.0, 1.0);
        let pos = t * (n - 1) as f32;
        let idx = (pos.floor() as usize).min(n - 2);
        let frac = pos - idx as f32;
        let v = samples[idx] * (1.0 - frac) + samples[idx + 1] * frac;
        let clamped = v.clamp(0.0, 1.0);
        ys[x] = pad_top + usable_h * (1.0 - clamped);
    }

    let end_x = (usable_w.round() as usize).min(w - 1);

    // 3. Полупрозрачная градиентная заливка под линией
    for x in 0..=end_x {
        let line_y = ys[x];
        let y_start = (line_y.ceil() as usize).min(h - 1);
        for y in y_start..h {
            let depth = ((y as f32 - line_y) / (h as f32 - line_y).max(1.0)).clamp(0.0, 1.0);
            let alpha = 0.28 * (1.0 - depth * 0.85);
            let p = &mut pixels[y * w + x];
            p.r = (p.r as f32 * (1.0 - alpha) + color.0 as f32 * alpha) as u8;
            p.g = (p.g as f32 * (1.0 - alpha) + color.1 as f32 * alpha) as u8;
            p.b = (p.b as f32 * (1.0 - alpha) + color.2 as f32 * alpha) as u8;
        }
    }

    // 4. Антиалиасированная линия с мягким свечением
    for x in 1..=end_x {
        let y0 = ys[x - 1];
        let y1 = ys[x];
        let min_y = (y0.min(y1) - 4.0).max(0.0) as usize;
        let max_y = (y0.max(y1) + 4.0).min((h - 1) as f32) as usize;
        let dy = y1 - y0;
        let seg_len = (1.0 + dy * dy).sqrt();
        for y in min_y..=max_y {
            let dist = ((y as f32 - y1).abs()) / seg_len;
            let glow = (1.0 - dist / 3.5).clamp(0.0, 1.0) * 0.35;
            let core = (1.35 - dist).clamp(0.0, 1.0);
            let a = (glow + core).clamp(0.0, 1.0);
            if a > 0.01 {
                let p = &mut pixels[y * w + x];
                p.r = (p.r as f32 * (1.0 - a) + color.0 as f32 * a) as u8;
                p.g = (p.g as f32 * (1.0 - a) + color.1 as f32 * a) as u8;
                p.b = (p.b as f32 * (1.0 - a) + color.2 as f32 * a) as u8;
            }
        }
    }

    // 5. Светящаяся конечная точка
    let cx = end_x as f32;
    let cy = ys[end_x];
    let min_x = (cx - 6.0).max(0.0) as usize;
    let max_x = (cx + 6.0).min((w - 1) as f32) as usize;
    let min_y = (cy - 6.0).max(0.0) as usize;
    let max_y = (cy + 6.0).min((h - 1) as f32) as usize;
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let d = ((x as f32 - cx).powi(2) + (y as f32 - cy).powi(2)).sqrt();
            let halo = (1.0 - d / 5.5).clamp(0.0, 1.0) * 0.55;
            let dot = (2.6 - d).clamp(0.0, 1.0);
            if halo > 0.01 || dot > 0.01 {
                let p = &mut pixels[y * w + x];
                let a = (halo + dot).clamp(0.0, 1.0);
                let tr = if dot > 0.5 { 255.0 } else { color.0 as f32 };
                let tg = if dot > 0.5 { 255.0 } else { color.1 as f32 };
                let tb = if dot > 0.5 { 255.0 } else { color.2 as f32 };
                p.r = (p.r as f32 * (1.0 - a) + tr * a) as u8;
                p.g = (p.g as f32 * (1.0 - a) + tg * a) as u8;
                p.b = (p.b as f32 * (1.0 - a) + tb * a) as u8;
            }
        }
    }

    Image::from_rgba8(buf)
}
