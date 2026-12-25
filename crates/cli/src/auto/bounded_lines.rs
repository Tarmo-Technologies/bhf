// SPDX-License-Identifier: Apache-2.0

//! Reading a runtrace log a line at a time: every process of a run appends to
//! it, so the log of a long run does not fit in memory with room to spare.

use std::io::{BufRead, BufReader, Read};

/// The lines of a log, one at a time, none held longer than its turn. A line
/// longer than [`BoundedLines::MAX_LINE_BYTES`] is no record of bhf's: it is
/// passed over without being read into memory.
pub(crate) struct BoundedLines<R> {
    reader: BufReader<R>,
    line: Vec<u8>,
}

impl<R: Read> BoundedLines<R> {
    /// Far above a record's size (an event line is a few hundred bytes).
    const MAX_LINE_BYTES: u64 = 1024 * 1024;

    pub(crate) fn new(source: R) -> Self {
        Self {
            reader: BufReader::new(source),
            line: Vec::new(),
        }
    }

    /// The next line, without its line ending; `None` at the end of the log,
    /// or where it cannot be read.
    pub(crate) fn next_line(&mut self) -> Option<&[u8]> {
        loop {
            self.line.clear();
            let read = (&mut self.reader)
                .take(Self::MAX_LINE_BYTES)
                .read_until(b'\n', &mut self.line)
                .ok()?;
            if read == 0 {
                return None;
            }
            if self.line.last() != Some(&b'\n') && read as u64 == Self::MAX_LINE_BYTES {
                // Too long to be a record: skip to the end of the line.
                loop {
                    let buffered = self.reader.fill_buf().ok()?;
                    if buffered.is_empty() {
                        return None;
                    }
                    match buffered.iter().position(|byte| *byte == b'\n') {
                        Some(newline) => {
                            self.reader.consume(newline + 1);
                            break;
                        }
                        None => {
                            let skipped = buffered.len();
                            self.reader.consume(skipped);
                        }
                    }
                }
                continue;
            }
            if self.line.last() == Some(&b'\n') {
                self.line.pop();
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                }
            }
            return Some(&self.line);
        }
    }
}
