use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() != "windows" {
        return;
    }

    let Ok(out_dir) = env::var("OUT_DIR").map(PathBuf::from) else {
        return;
    };

    let ico_path = out_dir.join("syspulse.ico");
    let rc_path = out_dir.join("syspulse.rc");

    if write_ico_file(&ico_path).is_err() {
        return;
    }

    let escaped_ico = ico_path.display().to_string().replace('\\', "\\\\");
    let rc_content = format!("1 ICON \"{}\"\n", escaped_ico);
    if fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_path = out_dir.join("syspulse.res");
        let status = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res_path)
            .arg(&rc_path)
            .status()
            .or_else(|_| {
                Command::new("llvm-rc.exe")
                    .arg("/FO")
                    .arg(&res_path)
                    .arg(&rc_path)
                    .status()
            });
        if matches!(status, Ok(s) if s.success()) && res_path.exists() {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
    } else {
        let obj_path = out_dir.join("syspulse_res.o");
        let status = Command::new("llvm-windres")
            .arg(&rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&obj_path)
            .status()
            .or_else(|_| {
                Command::new("x86_64-w64-mingw32-windres")
                    .arg(&rc_path)
                    .arg("-O")
                    .arg("coff")
                    .arg("-o")
                    .arg(&obj_path)
                    .status()
            })
            .or_else(|_| {
                Command::new("windres")
                    .arg(&rc_path)
                    .arg("-O")
                    .arg("coff")
                    .arg("-o")
                    .arg(&obj_path)
                    .status()
            });
        if matches!(status, Ok(s) if s.success()) && obj_path.exists() {
            println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        }
    }
}

fn render_icon_bgra_bottom_up(size: usize) -> Vec<u8> {
    let mut bgra = vec![0u8; size * size * 4];
    let scale = size as f32 / 64.0;
    let pts: [(f32, f32); 7] = [
        (12.0 * scale, 34.0 * scale),
        (23.0 * scale, 34.0 * scale),
        (29.0 * scale, 17.0 * scale),
        (36.5 * scale, 46.0 * scale),
        (42.5 * scale, 27.0 * scale),
        (47.0 * scale, 34.0 * scale),
        (52.0 * scale, 34.0 * scale),
    ];

    let seg_dist = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let (vx, vy) = (bx - ax, by - ay);
        let (wx, wy) = (px - ax, py - ay);
        let l2 = vx * vx + vy * vy;
        let t = if l2 > 0.0 { ((wx * vx + wy * vy) / l2).clamp(0.0, 1.0) } else { 0.0 };
        let (dx, dy) = (px - (ax + t * vx), py - (ay + t * vy));
        (dx * dx + dy * dy).sqrt()
    };

    let half = 32.0 * scale;
    let box_ext = 14.0 * scale;
    let corner_r = 15.0 * scale;

    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (qx, qy) = ((fx - half).abs() - box_ext, (fy - half).abs() - box_ext);
            let sdf = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt()
                + qx.min(0.0).max(qy.min(0.0))
                - corner_r;
            let bg_alpha = (0.5 - sdf).clamp(0.0, 1.0);
            if bg_alpha <= 0.0 {
                continue;
            }

            let g = ((fx + fy) / (2.0 * size as f32)).clamp(0.0, 1.0);
            let mut r = 138.0 * (1.0 - g) + 86.0 * g;
            let mut gr = 104.0 * (1.0 - g) + 148.0 * g;
            let mut b = 255.0;

            let mut d = f32::MAX;
            for w in pts.windows(2) {
                d = d.min(seg_dist(fx, fy, w[0].0, w[0].1, w[1].0, w[1].1));
            }
            let glow = (1.0 - (d / (5.0 * scale))).clamp(0.0, 1.0) * 0.35;
            let core = ((2.35 * scale) - d).clamp(0.0, 1.0);
            let w_mix = (glow + core).clamp(0.0, 1.0);

            r = r * (1.0 - w_mix) + 255.0 * w_mix;
            gr = gr * (1.0 - w_mix) + 255.0 * w_mix;
            b = b * (1.0 - w_mix) + 255.0 * w_mix;

            let dst_y = size - 1 - y;
            let idx = (dst_y * size + x) * 4;
            bgra[idx] = b.round() as u8;
            bgra[idx + 1] = gr.round() as u8;
            bgra[idx + 2] = r.round() as u8;
            bgra[idx + 3] = (bg_alpha * 255.0).round() as u8;
        }
    }
    bgra
}

fn encode_ico_dib_frame(size: usize) -> Vec<u8> {
    let pixels = render_icon_bgra_bottom_up(size);
    let mask_row_bytes = ((size + 31) / 32) * 4;
    let mask_len = mask_row_bytes * size;
    let mut dib = Vec::with_capacity(40 + pixels.len() + mask_len);

    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    dib.extend_from_slice(&pixels);
    dib.resize(40 + pixels.len() + mask_len, 0u8);
    dib
}

fn write_ico_file(path: &Path) -> std::io::Result<()> {
    let sizes = [64usize, 32usize];
    let frames: Vec<Vec<u8>> = sizes.iter().map(|&s| encode_ico_dib_frame(s)).collect();

    let mut ico = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&(sizes.len() as u16).to_le_bytes());

    let mut offset = 6 + (16 * sizes.len()) as u32;
    for (i, &sz) in sizes.iter().enumerate() {
        let len = frames[i].len() as u32;
        ico.push(sz as u8);
        ico.push(sz as u8);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&len.to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += len;
    }

    for frame in frames {
        ico.extend_from_slice(&frame);
    }

    fs::write(path, ico)
}

