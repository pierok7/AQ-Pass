//! 100% offline QR image decoder for `otpauth://totp/...` URIs (ADR-002).
//!
//! Uses `image` (PNG/JPEG/WebP/BMP only) + `rqrr` purely in RAM with strict size caps
//! (`MAX_QR_IMAGE_BYTES`) and zeroizes raw image bytes and intermediate QR payloads.

use std::io::Cursor;

use aq_mfa::{OtpAuthMode, OtpAuthUri};
use image::{ImageReader, Limits};
use zeroize::{Zeroize, Zeroizing};

use crate::dto::DecodedQrTotpDto;
use crate::path_guard::MAX_QR_IMAGE_BYTES;

/// Decodes a PNG/JPEG/WebP/BMP QR code image in RAM and validates that it contains a valid
/// `otpauth://totp/...` URI.
pub fn decode_qr_image_offline_core(
    image_bytes: Zeroizing<Vec<u8>>,
) -> Result<DecodedQrTotpDto, String> {
    if image_bytes.is_empty() {
        return Err("Immagine QR vuota".to_owned());
    }
    if (image_bytes.len() as u64) > MAX_QR_IMAGE_BYTES {
        return Err(format!(
            "Immagine QR troppo grande (limite massimo {} byte)",
            MAX_QR_IMAGE_BYTES
        ));
    }

    let mut reader = ImageReader::new(Cursor::new(image_bytes.as_slice()))
        .with_guessed_format()
        .map_err(|_| {
            "Immagine QR non valida o formato non supportato (formati supportati: PNG, JPEG, WebP, BMP)"
                .to_owned()
        })?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);

    let img = reader.decode().map_err(|_| {
        "Immagine QR non valida, troppo grande (max 4096x4096 / 32 MiB) o formato non supportato"
            .to_owned()
    })?;
    let gray = img.to_luma8();
    let mut img_raw = img.into_bytes();
    img_raw.zeroize();

    let (width, height) = (gray.width() as usize, gray.height() as usize);
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            gray.get_pixel(x as u32, y as u32)[0]
        });
    let mut gray_raw = gray.into_raw();
    gray_raw.zeroize();
    let grids = prepared.detect_grids();

    if grids.is_empty() {
        return Err("Nessun codice QR rilevato nell'immagine".to_owned());
    }

    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let payload = Zeroizing::new(content);
            let trimmed = payload.trim();
            if let Ok(parsed) = OtpAuthUri::parse(trimmed) {
                let period = match parsed.mode {
                    OtpAuthMode::Totp { period } => period,
                    OtpAuthMode::Hotp { .. } => {
                        return Err(
                            "Il QR rilevato è di tipo HOTP; l'Authenticator integrato supporta TOTP"
                                .to_owned(),
                        );
                    }
                };

                let (label_issuer, account_name) = match parsed.label.split_once(':') {
                    Some((iss, acc)) => (Some(iss.trim().to_owned()), acc.trim().to_owned()),
                    None => (None, parsed.label.trim().to_owned()),
                };
                let issuer = parsed
                    .issuer
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| label_issuer.filter(|s| !s.is_empty()));

                return Ok(DecodedQrTotpDto {
                    otpauth_uri: trimmed.to_owned(),
                    issuer,
                    account_name,
                    algorithm: parsed.algorithm.as_uri_str().to_owned(),
                    digits: parsed.digits,
                    period,
                });
            }
        }
    }

    Err("Codice QR trovato, ma non contiene un URI otpauth://totp/ valido".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aq_mfa::generate_qr_matrix;
    use image::{ImageBuffer, ImageFormat, Luma};
    use std::io::Cursor;

    #[test]
    fn offline_qr_png_roundtrip_decodes_otpauth_totp() {
        let uri = "otpauth://totp/GitHub:alice@example.local?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=6&period=30";
        let matrix = generate_qr_matrix(uri).unwrap();
        let scale = 6u32;
        let quiet = 4u32;
        let dim = (matrix.size + 2 * quiet) * scale;

        let mut img: ImageBuffer<Luma<u8>, Vec<u8>> = ImageBuffer::from_pixel(dim, dim, Luma([255u8]));
        for y in 0..matrix.size {
            for x in 0..matrix.size {
                if matrix.modules[(y * matrix.size + x) as usize] {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel(
                                (x + quiet) * scale + dx,
                                (y + quiet) * scale + dy,
                                Luma([0u8]),
                            );
                        }
                    }
                }
            }
        }

        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let decoded = decode_qr_image_offline_core(Zeroizing::new(png_bytes)).unwrap();
        assert_eq!(decoded.otpauth_uri, uri);
        assert_eq!(decoded.issuer.as_deref(), Some("GitHub"));
        assert_eq!(decoded.account_name, "alice@example.local");
        assert_eq!(decoded.algorithm, "SHA256");
        assert_eq!(decoded.digits, 6);
        assert_eq!(decoded.period, 30);

        // Verify redacted Debug never leaks secret
        let dbg = format!("{decoded:?}");
        assert!(!dbg.contains("JBSWY3DPEHPK3PXP"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_empty_and_oversized_qr_images() {
        assert!(decode_qr_image_offline_core(Zeroizing::new(Vec::new())).is_err());
        let oversized = Zeroizing::new(vec![0u8; (MAX_QR_IMAGE_BYTES as usize) + 1]);
        assert!(decode_qr_image_offline_core(oversized).is_err());
    }
}
