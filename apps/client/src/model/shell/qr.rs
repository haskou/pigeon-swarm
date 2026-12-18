// SPDX-License-Identifier: AGPL-3.0-only
//! The QR code of the own contact card, as a grid of modules.
//!
//! The grid is made from the same text the person copies, so the code and the
//! text cannot differ. The text is public data (an account id and node
//! addresses); the code holds no more. The quiet zone is not in the grid: the
//! screen draws it. The one name of the encoder crate in the client is here.

use qrcode::{Color, EcLevel, QrCode};

/// The error-correction level of the code: about 15% of the modules can be
/// lost or hidden and the code still reads.
const LEVEL: EcLevel = EcLevel::M;

/// A square grid of dark and light modules, row by row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    side: usize,
    dark: Vec<bool>,
}

impl QrMatrix {
    /// The code of `text`, or `None` when the text does not fit in the
    /// largest code at the chosen level.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let code = QrCode::with_error_correction_level(text.as_bytes(), LEVEL).ok()?;
        let side = code.width();
        let dark = code
            .to_colors()
            .into_iter()
            .map(|module| module == Color::Dark)
            .collect();
        Self::from_modules(side, dark)
    }

    /// A grid of `side` by `side` modules, `dark` row by row; `None` when the
    /// count of modules is not `side` squared.
    #[must_use]
    pub fn from_modules(side: usize, dark: Vec<bool>) -> Option<Self> {
        (side.checked_mul(side) == Some(dark.len())).then_some(Self { side, dark })
    }

    /// The number of modules on one side.
    #[must_use]
    pub const fn side(&self) -> usize {
        self.side
    }

    /// The modules, row by row: `true` is dark.
    #[must_use]
    pub fn modules(&self) -> &[bool] {
        &self.dark
    }
}

/// The QR code of the card, or the fact that there is none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Qr {
    /// The code of the card text.
    Matrix(QrMatrix),
    /// The text is too long for a code; the person still has the text.
    Unavailable,
}

impl Qr {
    /// The code of `text`.
    #[must_use]
    pub fn of(text: &str) -> Self {
        QrMatrix::of(text).map_or(Self::Unavailable, Self::Matrix)
    }
}
