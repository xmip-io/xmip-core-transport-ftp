//! RFC 959 replies on the control connection: a three-digit code, one line
//! or several, and the passive-mode address a `227` carries.

use std::io::BufRead;
use std::net::{Ipv4Addr, SocketAddrV4};

use net::{read, reply};
use transport::error::{Result, protocol_error};

/// One reply, its code and its text with the code stripped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

impl Reply {
    /// Positive preliminary, `1xx`: the data transfer is about to start.
    #[must_use]
    pub const fn is_preliminary(&self) -> bool {
        self.code / 100 == 1
    }

    /// Positive completion, `2xx`.
    #[must_use]
    pub const fn is_completion(&self) -> bool {
        self.code / 100 == 2
    }

    /// Positive intermediate, `3xx`: send the next command of the sequence.
    #[must_use]
    pub const fn is_intermediate(&self) -> bool {
        self.code / 100 == 3
    }

    /// Whether a failure is worth trying again: `4xx` is transient, `5xx`
    /// is not.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        self.code / 100 == 4
    }

    /// The `h1,h2,h3,h4,p1,p2` a `227 Entering Passive Mode` carries: six
    /// bytes, the port's high one first.
    ///
    /// # Errors
    /// A 227 without six numbers in it, or with one that is no byte.
    pub fn passive_address(&self) -> Result<SocketAddrV4> {
        let numbers = self
            .text
            .split_once('(')
            .map_or(self.text.as_str(), |(_, inside)| inside);
        let mut parts = numbers
            .split(|c: char| !c.is_ascii_digit())
            .filter(|part| !part.is_empty());
        let mut bytes = [0_u8; 6];
        for byte in &mut bytes {
            let part = parts
                .next()
                .ok_or_else(|| protocol_error("a 227 without a passive address in it"))?;
            *byte = part
                .parse()
                .map_err(|e| protocol_error(format!("a 227 whose {part} is no byte: {e}")))?;
        }
        let [h1, h2, h3, h4, p1, p2] = bytes;
        Ok(SocketAddrV4::new(
            Ipv4Addr::new(h1, h2, h3, h4),
            u16::from_be_bytes([p1, p2]),
        ))
    }
}

/// Read one reply, multi-line replies (`123-` ... `123 `) joined.
///
/// # Errors
/// A connection that closed, or a line that does not open with a code
/// (`net::reply::code`).
pub fn read(reader: &mut impl BufRead) -> Result<Reply> {
    let mut text = line(reader)?;
    let (code, continued) = reply::code(&text)?;
    // The code and its separator go, the line's own text kept in place; a
    // line of the code alone keeps none.
    let cut = if text.is_char_boundary(4) {
        4
    } else {
        text.len()
    };
    text.drain(..cut);
    if continued {
        loop {
            let next = line(reader)?;
            text.push('\n');
            if reply::code(&next).ok() == Some((code, false)) {
                text.push_str(next.get(4..).unwrap_or_default());
                break;
            }
            text.push_str(&next);
        }
    }
    Ok(Reply { code, text })
}

fn line(reader: &mut impl BufRead) -> Result<String> {
    read::line(reader)?.ok_or_else(|| protocol_error("the peer closed the control connection"))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn replies_read_single_and_multi_line() {
        let reply = read(&mut &b"220 Service ready\r\n"[..]).expect("reply");
        assert_eq!(reply.code, 220);
        assert_eq!(reply.text, "Service ready");
        assert!(reply.is_completion());
        let multi =
            read(&mut &b"211-Features:\r\n UTF8\r\n211 End\r\n215 next\r\n"[..]).expect("multi");
        assert_eq!(multi.code, 211);
        assert_eq!(multi.text, "Features:\n UTF8\nEnd");
        let bare = read(&mut &b"200\r\n"[..]).expect("a code alone");
        assert_eq!((bare.code, bare.text.as_str()), (200, ""));
        assert_matches!(read(&mut &b"hello\r\n"[..]), Err(_));
        assert_matches!(read(&mut &b""[..]), Err(_));
        assert_matches!(read(&mut &b"999 no\r\n"[..]), Err(_));
    }

    #[test]
    fn a_227_carries_the_passive_address() {
        let reply = Reply {
            code: 227,
            text: "Entering Passive Mode (127,0,0,1,195,80).".into(),
        };
        let address = reply.passive_address().expect("address");
        assert_eq!(address.to_string(), "127.0.0.1:50000");
        let bare = Reply {
            code: 227,
            text: "=127,0,0,1,4,1".into(),
        };
        let address = bare.passive_address().expect("address");
        assert_eq!(address.to_string(), "127.0.0.1:1025");
        let none = Reply {
            code: 227,
            text: "Entering Passive Mode".into(),
        };
        assert_matches!(none.passive_address(), Err(_));
        let overflowing = Reply {
            code: 227,
            text: "Entering Passive Mode (127,0,0,1,300,0)".into(),
        };
        assert_matches!(
            overflowing.passive_address(),
            Err(_),
            "refused, not wrapped"
        );
        let host = Reply {
            code: 227,
            text: "Entering Passive Mode (127,0,0,256,4,1)".into(),
        };
        assert_matches!(host.passive_address(), Err(_), "a host part is a byte");
        assert!(
            Reply {
                code: 421,
                text: String::new()
            }
            .is_transient()
        );
        assert!(
            Reply {
                code: 331,
                text: String::new()
            }
            .is_intermediate()
        );
        assert!(
            Reply {
                code: 150,
                text: String::new()
            }
            .is_preliminary()
        );
    }
}
