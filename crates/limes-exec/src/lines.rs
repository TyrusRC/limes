//! Bounded line reading and the stderr tail buffer.

use std::collections::VecDeque;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// Reads the next line into `line` (without its newline), keeping at most `max_len` bytes of it.
/// The rest of an over-long line is read and discarded. Returns `false` at end of input.
pub(crate) async fn read_capped_line<R>(
    reader: &mut R,
    max_len: usize,
    line: &mut Vec<u8>,
) -> std::io::Result<bool>
where
    R: AsyncBufRead + Unpin,
{
    line.clear();
    let mut has_data = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(has_data);
        }
        has_data = true;
        let newline = chunk.iter().position(|byte| *byte == b'\n');
        let content = &chunk[..newline.unwrap_or(chunk.len())];
        let room = max_len.saturating_sub(line.len());
        line.extend_from_slice(&content[..content.len().min(room)]);
        let consumed = newline.map_or(chunk.len(), |index| index + 1);
        reader.consume(consumed);
        if newline.is_some() {
            return Ok(true);
        }
    }
}

/// Keeps the last `capacity` bytes pushed into it.
pub(crate) struct TailBuffer {
    capacity: usize,
    bytes: VecDeque<u8>,
}

impl TailBuffer {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            bytes: VecDeque::with_capacity(capacity),
        }
    }

    pub(crate) fn push_line(&mut self, line: &str) {
        for byte in line.bytes().chain(std::iter::once(b'\n')) {
            if self.bytes.len() == self.capacity {
                self.bytes.pop_front();
            }
            self.bytes.push_back(byte);
        }
    }

    pub(crate) fn into_string(mut self) -> String {
        String::from_utf8_lossy(self.bytes.make_contiguous()).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn splits_lines_and_caps_long_ones() {
        let mut reader: &[u8] = b"one\nabcdefghij\n\nlast";
        let mut line = Vec::new();
        let mut seen = Vec::new();
        while read_capped_line(&mut reader, 4, &mut line).await.unwrap() {
            seen.push(String::from_utf8(line.clone()).unwrap());
        }
        assert_eq!(seen, ["one", "abcd", "", "last"]);
    }

    #[test]
    fn tail_keeps_only_the_last_bytes() {
        let mut tail = TailBuffer::new(6);
        tail.push_line("abcd");
        tail.push_line("efgh");
        assert_eq!(tail.into_string(), "\nefgh\n");
    }
}
