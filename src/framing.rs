//! Newline-delimited messages, as the MCP stdio transport frames them, read with a size bound so a peer that never
//! sends a newline cannot grow the broker's memory without limit.

use std::io::{BufRead, Result};

#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A complete line in the buffer, without its `\n` (a trailing `\r` is removed too).
    Complete,
    /// The stream ended. Bytes after the last newline, if any, are left in the buffer.
    End,
    /// The line exceeded the bound; the buffer holds its first `max` bytes and the rest is unread.
    TooLong,
}

pub fn read_line(reader: &mut impl BufRead, buf: &mut Vec<u8>, max: usize) -> Result<Line> {
    buf.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(Line::End);
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(at) => {
                if buf.len() + at > max {
                    let take = max - buf.len();
                    buf.extend_from_slice(&available[..take]);
                    reader.consume(take);
                    return Ok(Line::TooLong);
                }
                buf.extend_from_slice(&available[..at]);
                reader.consume(at + 1);
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                return Ok(Line::Complete);
            }
            None => {
                let n = available.len();
                if buf.len() + n > max {
                    let take = max - buf.len();
                    buf.extend_from_slice(&available[..take]);
                    reader.consume(take);
                    return Ok(Line::TooLong);
                }
                buf.extend_from_slice(available);
                reader.consume(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn lines_are_split_and_bounded() {
        let mut r = BufReader::with_capacity(4, &b"ab\r\ncdefgh\nij"[..]);
        let mut buf = Vec::new();
        assert_eq!(read_line(&mut r, &mut buf, 16).unwrap(), Line::Complete);
        assert_eq!(buf, b"ab");
        assert_eq!(read_line(&mut r, &mut buf, 16).unwrap(), Line::Complete);
        assert_eq!(buf, b"cdefgh");
        assert_eq!(read_line(&mut r, &mut buf, 16).unwrap(), Line::End);
        assert_eq!(buf, b"ij");
    }

    #[test]
    fn a_line_over_the_bound_stops_at_the_bound() {
        let mut r = BufReader::with_capacity(4, &b"0123456789\n"[..]);
        let mut buf = Vec::new();
        assert_eq!(read_line(&mut r, &mut buf, 6).unwrap(), Line::TooLong);
        assert_eq!(buf, b"012345");
        let mut r = BufReader::new(&b"0123456\n"[..]);
        assert_eq!(read_line(&mut r, &mut buf, 6).unwrap(), Line::TooLong);
        let mut r = BufReader::new(&b"012345\n"[..]);
        assert_eq!(read_line(&mut r, &mut buf, 6).unwrap(), Line::Complete);
    }
}
