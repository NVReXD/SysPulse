// Процедурная векторно-пиксельная графика 1-в-1 как в Helium:
// 1) Логотип SysPulse с волной пульса
// 2) Кольцо здоровья ПК и мини-кольца Readiness Hub с градиентной дугой
// 3) Изометрический светящийся микрочип для карточки Hardware Architecture
// 4) Плавные линейные графики (6 штук) с тонкой X/Y сеткой, градиентной заливкой и точкой
// 5) Конвертация RGBA иконок `.exe` в `slint::Image`

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::f32::consts::PI;

fn blend(dst: &mut Rgba8Pixel, r: f32, g: f32, b: f32, a: f32) {
    let a = a.clamp(0.0, 1.0);
    if a <= 0.001 {
        return;
    }
    dst.r = (dst.r as f32 * (1.0 - a) + r * a).round() as u8;
    dst.g = (dst.g as f32 * (1.0 - a) + g * a).round() as u8;
    dst.b = (dst.b as f32 * (1.0 - a) + b * a).round() as u8;
    dst.a = dst.a.max((a * 255.0).round() as u8);
}

fn seg_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (vx, vy) = (bx - ax, by - ay);
    let (wx, wy) = (px - ax, py - ay);
    let l2 = vx * vx + vy * vy;
    let t = if l2 > 0.0 { ((wx * vx + wy * vy) / l2).clamp(0.0, 1.0) } else { 0.0 };
    let (dx, dy) = (px - (ax + t * vx), py - (ay + t * vy));
    (dx * dx + dy * dy).sqrt()
}

/// 1. Фирменный градиентный логотип SysPulse с волной пульса
pub fn render_pulse_logo(size: u32) -> Image {
    let s = size as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
    let px = buf.make_mut_slice();
    let scale = s as f32 / 64.0;
    let pts: [(f32, f32); 7] = [
        (11.0 * scale, 34.0 * scale),
        (22.0 * scale, 34.0 * scale),
        (28.5 * scale, 16.0 * scale),
        (36.0 * scale, 47.0 * scale),
        (42.5 * scale, 26.0 * scale),
        (47.0 * scale, 34.0 * scale),
        (53.0 * scale, 34.0 * scale),
    ];
    let half = 32.0 * scale;
    let box_ext = 15.0 * scale;
    let corner_r = 15.0 * scale;

    for y in 0..s {
        for x in 0..s {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (qx, qy) = ((fx - half).abs() - box_ext, (fy - half).abs() - box_ext);
            let sdf = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.min(0.0).max(qy.min(0.0)) - corner_r;
            let bg_a = (0.5 - sdf).clamp(0.0, 1.0);
            if bg_a <= 0.0 {
                continue;
            }
            let g = ((fx + fy) / (2.0 * s as f32)).clamp(0.0, 1.0);
            let mut r = 186.0 * (1.0 - g) + 122.0 * g;
            let mut gr = 148.0 * (1.0 - g) + 140.0 * g;
            let mut b = 255.0;

            let mut d = f32::MAX;
            for w in pts.windows(2) {
                d = d.min(seg_dist(fx, fy, w[0].0, w[0].1, w[1].0, w[1].1));
            }
            let glow = (1.0 - d / (5.2 * scale)).clamp(0.0, 1.0) * 0.4;
            let core = (2.4 * scale - d).clamp(0.0, 1.0);
            let wm = (glow + core).clamp(0.0, 1.0);
            r = r * (1.0 - wm) + 255.0 * wm;
            gr = gr * (1.0 - wm) + 255.0 * wm;
            b = b * (1.0 - wm) + 255.0 * wm;

            px[y * s + x] = Rgba8Pixel::new(r as u8, gr as u8, b as u8, (bg_a * 255.0) as u8);
        }
    }
    Image::from_rgba8(buf)
}

/// 2. Градиентное кольцо здоровья / Readiness Hub (прогресс 0.0..=1.0)
pub fn render_gradient_ring(
    size: u32,
    frac: f32,
    thickness: f32,
    c_start: (u8, u8, u8),
    c_end: (u8, u8, u8),
    track: (u8, u8, u8),
) -> Image {
    let s = size as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
    let px = buf.make_mut_slice();
    let cx = s as f32 * 0.5;
    let cy = s as f32 * 0.5;
    let r_mid = (s as f32 * 0.5) - thickness * 0.5 - 3.0;
    let half_t = thickness * 0.5;
    let frac = frac.clamp(0.0, 1.0);

    for y in 0..s {
        for x in 0..s {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let ring_d = (dist - r_mid).abs();
            if ring_d > half_t + 4.0 {
                continue;
            }
            let aa = (half_t + 0.6 - ring_d).clamp(0.0, 1.0);
            // Угол по часовой стрелке от 12 часов (0..1)
            let mut ang = dy.atan2(dx) + PI * 0.5;
            if ang < 0.0 {
                ang += 2.0 * PI;
            }
            let t = ang / (2.0 * PI);

            let p = &mut px[y * s + x];
            if aa > 0.0 {
                *p = Rgba8Pixel::new(track.0, track.1, track.2, (aa * 180.0) as u8);
            }
            if t <= frac && frac > 0.001 {
                let u = (t / frac.max(0.01)).clamp(0.0, 1.0);
                let cr = c_start.0 as f32 * (1.0 - u) + c_end.0 as f32 * u;
                let cg = c_start.1 as f32 * (1.0 - u) + c_end.1 as f32 * u;
                let cb = c_start.2 as f32 * (1.0 - u) + c_end.2 as f32 * u;
                let glow = (1.0 - (ring_d - half_t).max(0.0) / 3.8).clamp(0.0, 1.0) * 0.30;
                if aa > 0.0 {
                    *p = Rgba8Pixel::new(cr as u8, cg as u8, cb as u8, (aa * 255.0) as u8);
                } else if glow > 0.01 {
                    *p = Rgba8Pixel::new(cr as u8, cg as u8, cb as u8, (glow * 255.0) as u8);
                }
            }
        }
    }
    Image::from_rgba8(buf)
}

/// 3. Изометрический светящийся микрочип (1-в-1 с правой частью Hardware Architecture в Helium)
pub fn render_isometric_chip(size: u32) -> Image {
    let s = size as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
    let px = buf.make_mut_slice();
    let cx = s as f32 * 0.5;
    let cy = s as f32 * 0.5;
    let rad = s as f32 * 0.44;

    // Мягкий радиальный фон-кружок
    for y in 0..s {
        for x in 0..s {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let d = (dx * dx + dy * dy).sqrt();
            if d < rad {
                let f = (1.0 - d / rad).powf(1.4);
                px[y * s + x] = Rgba8Pixel::new(
                    (28.0 + 35.0 * f) as u8,
                    (32.0 + 48.0 * f) as u8,
                    (58.0 + 82.0 * f) as u8,
                    (170.0 * (1.0 - (d / rad).powi(4))) as u8,
                );
            }
        }
    }

    let draw_line = |px: &mut [Rgba8Pixel], ax: f32, ay: f32, bx: f32, by: f32, col: (f32, f32, f32), w: f32| {
        let min_x = (ax.min(bx) - w - 2.0).max(0.0) as usize;
        let max_x = (ax.max(bx) + w + 2.0).min((s - 1) as f32) as usize;
        let min_y = (ay.min(by) - w - 2.0).max(0.0) as usize;
        let max_y = (ay.max(by) + w + 2.0).min((s - 1) as f32) as usize;
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let d = seg_dist(x as f32 + 0.5, y as f32 + 0.5, ax, ay, bx, by);
                let a = (w - d).clamp(0.0, 1.0);
                if a > 0.01 {
                    blend(&mut px[y * s + x], col.0, col.1, col.2, a);
                }
            }
        }
    };

    let draw_diamond = |px: &mut [Rgba8Pixel], cy_off: f32, rx: f32, ry: f32, fill: (f32, f32, f32, f32), stroke: (f32, f32, f32)| {
        let top = (cx, cy + cy_off - ry);
        let right = (cx + rx, cy + cy_off);
        let bot = (cx, cy + cy_off + ry);
        let left = (cx - rx, cy + cy_off);
        for y in 0..s {
            for x in 0..s {
                let dx = (x as f32 + 0.5 - cx).abs() / rx;
                let dy = (y as f32 + 0.5 - (cy + cy_off)).abs() / ry;
                if dx + dy <= 1.0 {
                    blend(&mut px[y * s + x], fill.0, fill.1, fill.2, fill.3);
                }
            }
        }
        draw_line(px, top.0, top.1, right.0, right.1, stroke, 1.4);
        draw_line(px, right.0, right.1, bot.0, bot.1, stroke, 1.4);
        draw_line(px, bot.0, bot.1, left.0, left.1, stroke, 1.4);
        draw_line(px, left.0, left.1, top.0, top.1, stroke, 1.4);
    };

    // Контакты-лучи вокруг чипа (бирюзовые и фиолетовые)
    let scale = s as f32 / 140.0;
    for i in -3..=3 {
        let off = i as f32 * 8.5 * scale;
        let c = if i % 2 == 0 { (56.0, 189.0, 248.0) } else { (168.0, 85.0, 247.0) };
        draw_line(px, cx + off - 22.0 * scale, cy + off * 0.5 + 14.0 * scale, cx + off - 42.0 * scale, cy + off * 0.5 + 24.0 * scale, c, 1.3);
        draw_line(px, cx + off + 22.0 * scale, cy + off * 0.5 - 14.0 * scale, cx + off + 42.0 * scale, cy + off * 0.5 - 24.0 * scale, c, 1.3);
        draw_line(px, cx + off + 22.0 * scale, cy - off * 0.5 + 14.0 * scale, cx + off + 42.0 * scale, cy - off * 0.5 + 24.0 * scale, c, 1.3);
        draw_line(px, cx + off - 22.0 * scale, cy - off * 0.5 - 14.0 * scale, cx + off - 42.0 * scale, cy - off * 0.5 - 24.0 * scale, c, 1.3);
    }

    // 3 изометрических слоя чипа + светящееся ядро
    draw_diamond(px, 12.0 * scale, 40.0 * scale, 22.0 * scale, (18.0, 22.0, 42.0, 0.95), (124.0, 108.0, 255.0));
    draw_diamond(px, 4.0 * scale, 38.0 * scale, 20.0 * scale, (24.0, 30.0, 56.0, 0.96), (56.0, 189.0, 248.0));
    draw_diamond(px, -4.0 * scale, 34.0 * scale, 18.0 * scale, (30.0, 42.0, 74.0, 0.97), (168.0, 85.0, 247.0));
    draw_diamond(px, -5.0 * scale, 16.0 * scale, 9.0 * scale, (125.0, 211.0, 252.0, 0.95), (255.0, 255.0, 255.0));

    Image::from_rgba8(buf)
}

/// 4. Линейный график 1-в-1 как в Helium (сетка X+Y, плавная цветная линия, заливка и точка)
pub fn render_sparkline(
    samples: &[f32],
    width: u32,
    height: u32,
    color: (u8, u8, u8),
    bg: (u8, u8, u8),
    grid: (u8, u8, u8),
) -> Image {
    let w = width.max(80) as usize;
    let h = height.max(36) as usize;
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w as u32, h as u32);
    let pixels = buf.make_mut_slice();

    for p in pixels.iter_mut() {
        *p = Rgba8Pixel::new(bg.0, bg.1, bg.2, 255);
    }

    // Горизонтальная сетка (0%, 50%, 100% как в OCCT)
    for frac in [0.05f32, 0.50, 0.95] {
        let gy = ((h as f32 - 1.0) * frac).round() as usize;
        if gy < h {
            for x in 0..w {
                blend(&mut pixels[gy * w + x], grid.0 as f32, grid.1 as f32, grid.2 as f32, 0.55);
            }
        }
    }

    if samples.len() < 2 {
        return Image::from_rgba8(buf);
    }

    let pad_top = 4.0f32;
    let pad_bot = 2.0f32;
    let usable_h = (h as f32 - pad_top - pad_bot).max(4.0);
    let end_x = w - 2;
    let usable_w = (end_x as f32).max(4.0);

    let n = samples.len();
    let mut ys = vec![0.0f32; w];
    for x in 0..w {
        let t = (x as f32 / usable_w).clamp(0.0, 1.0);
        let pos = t * (n - 1) as f32;
        let idx = (pos.floor() as usize).min(n - 2);
        let frac = pos - idx as f32;
        let v = samples[idx] * (1.0 - frac) + samples[idx + 1] * frac;
        ys[x] = pad_top + usable_h * (1.0 - v.clamp(0.0, 1.0));
    }

    // Плотная OCCT-заливка под кривой для чёткого визуального контраста
    for x in 0..=end_x {
        let ly = ys[x];
        let y0 = (ly.ceil() as usize).min(h - 1);
        for y in y0..h {
            let depth = ((y as f32 - ly) / (h as f32 - ly).max(1.0)).clamp(0.0, 1.0);
            blend(&mut pixels[y * w + x], color.0 as f32, color.1 as f32, color.2 as f32, 0.36 * (1.0 - depth * 0.45));
        }
    }

    // Чёткая яркая верхняя линия (1.6px)
    for x in 1..=end_x {
        let y0 = ys[x - 1];
        let y1 = ys[x];
        let min_y = (y0.min(y1) - 3.0).max(0.0) as usize;
        let max_y = (y0.max(y1) + 3.0).min((h - 1) as f32) as usize;
        let seg_len = (1.0 + (y1 - y0).powi(2)).sqrt();
        for y in min_y..=max_y {
            let dist = (y as f32 - y1).abs() / seg_len;
            let a = (1.6 - dist).clamp(0.0, 1.0);
            if a > 0.01 {
                blend(&mut pixels[y * w + x], color.0 as f32, color.1 as f32, color.2 as f32, a);
            }
        }
    }

    Image::from_rgba8(buf)
}

/// 5. Конвертация RGBA иконки `.exe` в `slint::Image`
pub fn rgba_to_slint_image(w: usize, h: usize, rgba: &[u8]) -> Image {
    if w == 0 || h == 0 || rgba.len() < w * h * 4 {
        return Image::default();
    }
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(w as u32, h as u32);
    let dst = buf.make_mut_slice();
    for i in 0..(w * h) {
        dst[i] = Rgba8Pixel::new(rgba[i * 4], rgba[i * 4 + 1], rgba[i * 4 + 2], rgba[i * 4 + 3]);
    }
    Image::from_rgba8(buf)
}
