use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::types::{SignalError, SignalMsg, MAX_SIGNAL_FRAME_LEN};

const INITIAL_FRAME_BUF_CAP: usize = 4_096;

pub fn encode_signal_frame(msg: &SignalMsg) -> Result<Vec<u8>, SignalError> {
    let payload = serde_json::to_vec(msg)?;
    if payload.is_empty() {
        return Err(SignalError::InvalidFrame("empty JSON payload".into()));
    }
    if payload.len() > MAX_SIGNAL_FRAME_LEN {
        return Err(SignalError::FrameTooLarge(payload.len()));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_signal_frame(bytes: &[u8]) -> Result<SignalMsg, SignalError> {
    if bytes.len() < 4 {
        return Err(SignalError::InvalidFrame(
            "frame shorter than 4-byte header".into(),
        ));
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if len == 0 {
        return Err(SignalError::InvalidFrame(
            "frame length must be >= 1".into(),
        ));
    }
    if len > MAX_SIGNAL_FRAME_LEN {
        return Err(SignalError::FrameTooLarge(len));
    }
    if bytes.len() != 4 + len {
        return Err(SignalError::InvalidFrame(format!(
            "frame length mismatch: header={len}, actual={}",
            bytes.len() - 4
        )));
    }
    Ok(serde_json::from_slice(&bytes[4..])?)
}

pub async fn read_signal_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<SignalMsg>, SignalError> {
    let mut header = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut header[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(SignalError::InvalidFrame(
                "unexpected EOF while reading frame header".into(),
            ));
        }
        filled += n;
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(SignalError::InvalidFrame(
            "frame length must be >= 1".into(),
        ));
    }
    if len > MAX_SIGNAL_FRAME_LEN {
        return Err(SignalError::FrameTooLarge(len));
    }

    let mut payload = Vec::with_capacity(len.min(INITIAL_FRAME_BUF_CAP));
    let mut limited = (&mut *reader).take(len as u64);
    limited.read_to_end(&mut payload).await?;
    if payload.len() != len {
        return Err(SignalError::InvalidFrame(format!(
            "unexpected EOF while reading frame payload: expected {len} bytes, got {}",
            payload.len()
        )));
    }
    let msg = serde_json::from_slice(&payload)?;
    Ok(Some(msg))
}

pub async fn write_signal_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &SignalMsg,
) -> Result<(), SignalError> {
    let frame = encode_signal_frame(msg)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub(super) async fn write_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &SignalMsg,
    timeout: Duration,
) {
    let _ = tokio::time::timeout(timeout, write_signal_frame(writer, msg)).await;
}
