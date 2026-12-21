use std::fmt;

use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::MfaError;

const REDACTED: &str = "[REDACTED]";

/// 100% offline QR code matrix DTO (`size x size` row-major dark/light modules).
///
/// Security hygiene: `Debug` and `Display` redact `modules` so `otpauth://` payloads
/// encoded in the matrix are never leaked to logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrMatrixDto {
    pub size: u32,
    pub modules: Vec<bool>,
}

impl Zeroize for QrMatrixDto {
    fn zeroize(&mut self) {
        self.size.zeroize();
        for bit in &mut self.modules {
            // Volatile write prevents dead-store elimination before the buffer is released.
            unsafe {
                core::ptr::write_volatile(bit, false);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.modules.clear();
    }
}

impl ZeroizeOnDrop for QrMatrixDto {}

impl Drop for QrMatrixDto {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for QrMatrixDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrMatrixDto")
            .field("size", &self.size)
            .field("modules", &REDACTED)
            .finish()
    }
}

impl fmt::Display for QrMatrixDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Generates a deterministic QR code boolean matrix completely offline (no network, no SVG/image crate).
pub fn generate_qr_matrix(content: &str) -> Result<QrMatrixDto, MfaError> {
    if content.is_empty() {
        return Err(MfaError::QrGenerationError(
            "QR content cannot be empty".to_owned(),
        ));
    }

    let code =
        QrCode::new(content.as_bytes()).map_err(|e| MfaError::QrGenerationError(e.to_string()))?;
    let size = u32::try_from(code.width())
        .map_err(|_| MfaError::QrGenerationError("QR matrix width overflow".to_owned()))?;
    let modules: Vec<bool> = code
        .to_colors()
        .into_iter()
        .map(|c| matches!(c, Color::Dark))
        .collect();

    Ok(QrMatrixDto { size, modules })
}
