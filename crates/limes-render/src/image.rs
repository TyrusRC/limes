//! Validation of the renderer's answer. The bytes come from a browser that has just run a stranger's page, so they are
//! decoded and written out again: only the pixels survive, with no extra chunk and no trailing data.

use crate::{HEIGHT, MAX_CAPTURE_BYTES, WIDTH};

/// Cap on a stored image; the database has the same kind of check with more room.
pub const MAX_STORED_BYTES: usize = 1536 * 1024;

/// An image safe to store and serve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the renderer's answer is not an acceptable image")]
pub struct ImageRefused;

/// Decodes a PNG of at most [`WIDTH`] by [`HEIGHT`] and encodes it again as 8-bit RGB. An image that is still larger
/// than [`MAX_STORED_BYTES`] is halved.
pub fn reencode(bytes: &[u8]) -> Result<Screenshot, ImageRefused> {
    if bytes.len() > MAX_CAPTURE_BYTES {
        return Err(ImageRefused);
    }
    let mut decoder = png::Decoder::new_with_limits(
        std::io::Cursor::new(bytes),
        png::Limits {
            bytes: MAX_CAPTURE_BYTES * 2,
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|_| ImageRefused)?;
    let (mut width, mut height) = (reader.info().width, reader.info().height);
    if width == 0 || height == 0 || width > WIDTH || height > HEIGHT {
        return Err(ImageRefused);
    }
    let mut frame = vec![0; reader.output_buffer_size().ok_or(ImageRefused)?];
    let info = reader.next_frame(&mut frame).map_err(|_| ImageRefused)?;
    frame.truncate(info.buffer_size());
    let mut rgb: Vec<u8> = match info.color_type {
        png::ColorType::Rgb => frame,
        png::ColorType::Rgba => frame
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2]])
            .collect(),
        png::ColorType::Grayscale => frame.iter().flat_map(|&v| [v; 3]).collect(),
        png::ColorType::GrayscaleAlpha => frame
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0]; 3])
            .collect(),
        png::ColorType::Indexed => return Err(ImageRefused),
    };
    loop {
        let png = encode(&rgb, width, height)?;
        if png.len() <= MAX_STORED_BYTES {
            return Ok(Screenshot { png, width, height });
        }
        if width < 2 || height < 2 {
            return Err(ImageRefused);
        }
        rgb = halve(&rgb, width as usize, height as usize);
        (width, height) = (width / 2, height / 2);
    }
}

fn encode(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, ImageRefused> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|_| ImageRefused)?;
    writer.write_image_data(rgb).map_err(|_| ImageRefused)?;
    writer.finish().map_err(|_| ImageRefused)?;
    Ok(out)
}

/// Every other pixel of every other row.
fn halve(rgb: &[u8], width: usize, height: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(width / 2 * (height / 2) * 3);
    for row in 0..height / 2 {
        for column in 0..width / 2 {
            let at = (row * 2 * width + column * 2) * 3;
            out.extend_from_slice(&rgb[at..at + 3]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_chunks_and_trailing_bytes_do_not_survive() {
        let mut plain = encode(&[7; 12], 2, 2).unwrap();
        let clean = reencode(&plain).unwrap();
        plain.extend_from_slice(b"<script>alert(1)</script>");
        assert_eq!(reencode(&plain).unwrap(), clean);
        assert_eq!((clean.width, clean.height), (2, 2));
    }

    #[test]
    fn other_formats_broken_and_oversized_images_are_refused() {
        for bytes in [&b"GIF89a"[..], b"<svg/>", b"", b"\x89PNG\r\n\x1a\n"] {
            assert_eq!(reencode(bytes), Err(ImageRefused));
        }
        let wide = encode(&vec![0; (WIDTH as usize + 1) * 3], WIDTH + 1, 1).unwrap();
        assert_eq!(reencode(&wide), Err(ImageRefused));
    }

    #[test]
    fn an_image_that_does_not_compress_is_halved_under_the_cap() {
        let mut state = 1_u32;
        let noise: Vec<u8> = (0..WIDTH * HEIGHT * 3)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let shot = reencode(&encode(&noise, WIDTH, HEIGHT).unwrap()).unwrap();
        assert!(shot.png.len() <= MAX_STORED_BYTES);
        assert_eq!((shot.width, shot.height), (WIDTH / 2, HEIGHT / 2));
    }
}
