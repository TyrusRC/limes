//! Size-checked JSON decoding shared by the parsers.

use serde::de::DeserializeOwned;

use crate::error::ParseError;
use crate::sanitize::{MAX_DOCUMENT_BYTES, MAX_LINE_BYTES};

/// Decodes one JSONL line; `Ok(None)` for a blank line. Unknown fields are ignored by the target types.
pub(crate) fn decode_line<T: DeserializeOwned>(line: &str) -> Result<Option<T>, ParseError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ParseError::LineTooLong {
            max: MAX_LINE_BYTES,
        });
    }
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(line)?))
}

pub(crate) fn decode_document<T: DeserializeOwned>(document: &str) -> Result<T, ParseError> {
    check_document_size(document)?;
    Ok(serde_json::from_str(document)?)
}

pub(crate) fn check_document_size(document: &str) -> Result<(), ParseError> {
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(ParseError::DocumentTooLarge {
            max: MAX_DOCUMENT_BYTES,
        });
    }
    Ok(())
}
