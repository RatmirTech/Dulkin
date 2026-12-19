//! Length-prefixed framing of the control channel: a big-endian `u32` length followed by the body.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::MAX_CONTROL_FRAME;

pub const LEN_PREFIX: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the limit of {MAX_CONTROL_FRAME}")]
    TooLarge(u32),
}

pub fn encode(out: &mut Vec<u8>, body: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(u32::MAX))?;
    if body.len() > MAX_CONTROL_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    out.reserve(LEN_PREFIX + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// Accumulates bytes until whole frames can be cut out of them.
///
/// State lives here, not in the reader future, so a cancelled read loses nothing.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    start: usize,
}

impl Decoder {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Returns `Ok(None)` when more bytes are needed.
    pub fn pop(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let available = self.buf.len() - self.start;
        if available < LEN_PREFIX {
            self.compact();
            return Ok(None);
        }
        let len = u32::from_be_bytes(
            self.buf[self.start..self.start + LEN_PREFIX]
                .try_into()
                .unwrap(),
        ) as usize;
        if len > MAX_CONTROL_FRAME {
            return Err(FrameError::TooLarge(len as u32));
        }
        if available < LEN_PREFIX + len {
            return Ok(None);
        }
        let frame = self.buf[self.start + LEN_PREFIX..self.start + LEN_PREFIX + len].to_vec();
        self.start += LEN_PREFIX + len;
        self.compact();
        Ok(Some(frame))
    }

    fn compact(&mut self) {
        if self.start > 0 && self.start >= self.buf.len() / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
    }
}

/// Reads exactly one frame; `Ok(None)` means a clean end of stream.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut Decoder,
) -> io::Result<Option<Vec<u8>>> {
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match decoder.pop() {
            Ok(Some(frame)) => return Ok(Some(frame)),
            Ok(None) => {}
            Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        decoder.push(&chunk[..n]);
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(LEN_PREFIX + body.len());
    encode(&mut buf, body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    writer.write_all(&buf).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_bytes(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(&mut out, body).unwrap();
        out
    }

    #[test]
    fn frames_survive_arbitrary_splitting() {
        let stream: Vec<u8> = frame_bytes(b"hello")
            .into_iter()
            .chain(frame_bytes(b"world"))
            .chain(frame_bytes(&[]))
            .collect();
        for split in 0..=stream.len() {
            let mut decoder = Decoder::default();
            decoder.push(&stream[..split]);
            let mut frames = Vec::new();
            for chunk in [&stream[split..]] {
                decoder.push(chunk);
                while let Some(frame) = decoder.pop().unwrap() {
                    frames.push(frame);
                }
            }
            assert_eq!(
                frames,
                vec![b"hello".to_vec(), b"world".to_vec(), Vec::<u8>::new()]
            );
        }
    }

    #[test]
    fn oversized_frames_are_refused() {
        let mut decoder = Decoder::default();
        decoder.push(&(MAX_CONTROL_FRAME as u32 + 1).to_be_bytes());
        assert!(matches!(decoder.pop(), Err(FrameError::TooLarge(_))));

        let mut out = Vec::new();
        assert!(encode(&mut out, &vec![0u8; MAX_CONTROL_FRAME]).is_ok());
        assert!(encode(&mut out, &vec![0u8; MAX_CONTROL_FRAME + 1]).is_err());
    }
}
