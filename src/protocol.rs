//! Raw Little-Endian binary wire protocol for Jam Kyber.
//!
//! Zero Serde/JSON on the critical media path.
//!
//! - **Audio packet (QUIC Datagram — 140 bytes fixed)**:
//!   - `0..2`: `magic: u16` (`0x4A41`, "JA")
//!   - `2..4`: `peer_id: u16`
//!   - `4..8`: `seq_num: u32`
//!   - `8..10`: `sample_count: u16` (`64`)
//!   - `10..12`: `flags: u16` (Bit 0 = mute)
//!   - `12..140`: `payload: [i16; 64]` (raw 16-bit PCM mono)
//!
//! - **Video packet (QUIC Unidirectional Stream)**:
//!   - `0..2`: `peer_id: u16`
//!   - `2..6`: `frame_id: u32`
//!   - `6..10`: `payload_len: u32`
//!   - `10..10+N`: `nal_data: [u8; N]` (H.264 Annex-B)

use thiserror::Error;

/// Magic header for Jam Audio packets ("JA" = 0x4A41).
pub const AUDIO_MAGIC: u16 = 0x4A41;

/// Fixed audio sample rate (48 kHz).
pub const AUDIO_SAMPLE_RATE: u32 = 48_000;

/// Fixed number of PCM samples per frame (64 samples = 1.333 ms @ 48 kHz).
pub const AUDIO_FRAME_SAMPLES: usize = 64;

/// Fixed wire size of an audio datagram in bytes (12-byte header + 128-byte payload).
pub const AUDIO_PACKET_SIZE: usize = 140;

/// Bit 0 of `AudioPacket::flags`: sender microphone is muted.
pub const AUDIO_FLAG_MUTE: u16 = 0x0001;

/// Fixed wire size of a video stream header in bytes.
pub const VIDEO_HEADER_SIZE: usize = 10;

/// Maximum accepted H.264 video frame payload size (2 MiB) to protect against malformed frames.
pub const VIDEO_MAX_PAYLOAD_LEN: usize = 2 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid audio packet length: expected {expected} bytes, got {actual}")]
    InvalidAudioLength { expected: usize, actual: usize },

    #[error("invalid audio magic: expected 0x{expected:04X}, got 0x{actual:04X}")]
    InvalidMagic { expected: u16, actual: u16 },

    #[error("invalid sample count: expected {expected}, got {actual}")]
    InvalidSampleCount { expected: u16, actual: u16 },

    #[error("truncated video header: expected {expected} bytes, got {actual}")]
    TruncatedVideoHeader { expected: usize, actual: usize },

    #[error("video payload too large: {len} bytes exceeds maximum {max} bytes")]
    VideoPayloadTooLarge { len: usize, max: usize },

    #[error("truncated video payload: expected {expected} bytes, got {actual}")]
    TruncatedVideoPayload { expected: usize, actual: usize },
}

/// Fixed-size, RT-safe 64-sample 16-bit mono PCM audio frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioFrame {
    pub samples: [i16; AUDIO_FRAME_SAMPLES],
}

impl Default for AudioFrame {
    #[inline]
    fn default() -> Self {
        Self {
            samples: [0i16; AUDIO_FRAME_SAMPLES],
        }
    }
}

impl AudioFrame {
    pub const SILENCE: Self = Self {
        samples: [0i16; AUDIO_FRAME_SAMPLES],
    };

    #[inline]
    pub const fn new(samples: [i16; AUDIO_FRAME_SAMPLES]) -> Self {
        Self { samples }
    }
}

/// Fixed 140-byte audio datagram payload (Copy & stack-allocated for RT safety).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioPacket {
    pub peer_id: u16,
    pub seq_num: u32,
    pub sample_count: u16,
    pub flags: u16,
    pub payload: AudioFrame,
}

impl AudioPacket {
    #[inline]
    pub fn new(peer_id: u16, seq_num: u32, muted: bool, payload: AudioFrame) -> Self {
        Self {
            peer_id,
            seq_num,
            sample_count: AUDIO_FRAME_SAMPLES as u16,
            flags: if muted { AUDIO_FLAG_MUTE } else { 0 },
            payload,
        }
    }

    #[inline]
    pub fn is_muted(&self) -> bool {
        (self.flags & AUDIO_FLAG_MUTE) != 0
    }

    /// Zero-allocation Little-Endian serialization into a fixed 140-byte buffer.
    #[inline]
    pub fn encode(&self, out: &mut [u8; AUDIO_PACKET_SIZE]) {
        out[0..2].copy_from_slice(&AUDIO_MAGIC.to_le_bytes());
        out[2..4].copy_from_slice(&self.peer_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.seq_num.to_le_bytes());
        out[8..10].copy_from_slice(&self.sample_count.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());

        let mut offset = 12;
        for &sample in &self.payload.samples {
            out[offset..offset + 2].copy_from_slice(&sample.to_le_bytes());
            offset += 2;
        }
    }

    /// Returns a stack-allocated 140-byte Little-Endian representation.
    #[inline]
    pub fn to_bytes(&self) -> [u8; AUDIO_PACKET_SIZE] {
        let mut buf = [0u8; AUDIO_PACKET_SIZE];
        self.encode(&mut buf);
        buf
    }

    /// Zero-allocation Little-Endian deserialization from a 140-byte datagram slice.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() != AUDIO_PACKET_SIZE {
            return Err(ProtocolError::InvalidAudioLength {
                expected: AUDIO_PACKET_SIZE,
                actual: buf.len(),
            });
        }

        let magic = u16::from_le_bytes([buf[0], buf[1]]);
        if magic != AUDIO_MAGIC {
            return Err(ProtocolError::InvalidMagic {
                expected: AUDIO_MAGIC,
                actual: magic,
            });
        }

        let peer_id = u16::from_le_bytes([buf[2], buf[3]]);
        let seq_num = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let sample_count = u16::from_le_bytes([buf[8], buf[9]]);
        if sample_count as usize != AUDIO_FRAME_SAMPLES {
            return Err(ProtocolError::InvalidSampleCount {
                expected: AUDIO_FRAME_SAMPLES as u16,
                actual: sample_count,
            });
        }

        let flags = u16::from_le_bytes([buf[10], buf[11]]);

        let mut samples = [0i16; AUDIO_FRAME_SAMPLES];
        let mut offset = 12;
        for slot in &mut samples {
            *slot = i16::from_le_bytes([buf[offset], buf[offset + 1]]);
            offset += 2;
        }

        Ok(Self {
            peer_id,
            seq_num,
            sample_count,
            flags,
            payload: AudioFrame { samples },
        })
    }
}

/// Decoded header of a video stream packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoHeader {
    pub peer_id: u16,
    pub frame_id: u32,
    pub payload_len: u32,
}

impl VideoHeader {
    #[inline]
    pub fn encode(&self) -> [u8; VIDEO_HEADER_SIZE] {
        let mut out = [0u8; VIDEO_HEADER_SIZE];
        out[0..2].copy_from_slice(&self.peer_id.to_le_bytes());
        out[2..6].copy_from_slice(&self.frame_id.to_le_bytes());
        out[6..10].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < VIDEO_HEADER_SIZE {
            return Err(ProtocolError::TruncatedVideoHeader {
                expected: VIDEO_HEADER_SIZE,
                actual: buf.len(),
            });
        }

        let peer_id = u16::from_le_bytes([buf[0], buf[1]]);
        let frame_id = u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let payload_len = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]);

        if payload_len as usize > VIDEO_MAX_PAYLOAD_LEN {
            return Err(ProtocolError::VideoPayloadTooLarge {
                len: payload_len as usize,
                max: VIDEO_MAX_PAYLOAD_LEN,
            });
        }

        Ok(Self {
            peer_id,
            frame_id,
            payload_len,
        })
    }
}

/// Video packet transmitted over a dedicated QUIC unidirectional stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoPacket {
    pub peer_id: u16,
    pub frame_id: u32,
    pub nal_data: Vec<u8>,
}

impl VideoPacket {
    pub fn new(peer_id: u16, frame_id: u32, nal_data: Vec<u8>) -> Self {
        Self {
            peer_id,
            frame_id,
            nal_data,
        }
    }

    pub fn header(&self) -> VideoHeader {
        VideoHeader {
            peer_id: self.peer_id,
            frame_id: self.frame_id,
            payload_len: self.nal_data.len() as u32,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(VIDEO_HEADER_SIZE + self.nal_data.len());
        buf.extend_from_slice(&self.header().encode());
        buf.extend_from_slice(&self.nal_data);
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        let header = VideoHeader::decode(buf)?;
        let expected_total = VIDEO_HEADER_SIZE + header.payload_len as usize;
        if buf.len() < expected_total {
            return Err(ProtocolError::TruncatedVideoPayload {
                expected: header.payload_len as usize,
                actual: buf.len() - VIDEO_HEADER_SIZE,
            });
        }
        Ok(Self {
            peer_id: header.peer_id,
            frame_id: header.frame_id,
            nal_data: buf[VIDEO_HEADER_SIZE..expected_total].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_packet_roundtrip_and_exact_wire_offsets() {
        let mut samples = [0i16; AUDIO_FRAME_SAMPLES];
        for (i, s) in samples.iter_mut().enumerate() {
            *s = (i as i16).wrapping_mul(511).wrapping_sub(16000);
        }

        let pkt = AudioPacket::new(0x1234, 0x89AB_CDEF, true, AudioFrame::new(samples));
        let wire = pkt.to_bytes();

        assert_eq!(wire.len(), 140);
        // Offset 0..2: magic = 0x4A41 in LE -> [0x41, 0x4A]
        assert_eq!(&wire[0..2], &[0x41, 0x4A]);
        // Offset 2..4: peer_id = 0x1234 in LE -> [0x34, 0x12]
        assert_eq!(&wire[2..4], &[0x34, 0x12]);
        // Offset 4..8: seq_num = 0x89ABCDEF in LE
        assert_eq!(&wire[4..8], &[0xEF, 0xCD, 0xAB, 0x89]);
        // Offset 8..10: sample_count = 64 in LE
        assert_eq!(&wire[8..10], &[64, 0]);
        // Offset 10..12: flags = 1 (mute bit) in LE
        assert_eq!(&wire[10..12], &[1, 0]);
        // Offset 12..14: first sample
        assert_eq!(&wire[12..14], &samples[0].to_le_bytes());

        let decoded = AudioPacket::decode(&wire).expect("valid audio packet");
        assert_eq!(decoded, pkt);
        assert!(decoded.is_muted());
    }

    #[test]
    fn audio_packet_rejects_bad_length_magic_and_sample_count() {
        let pkt = AudioPacket::new(1, 0, false, AudioFrame::SILENCE);
        let mut wire = pkt.to_bytes();

        assert_eq!(
            AudioPacket::decode(&wire[..139]),
            Err(ProtocolError::InvalidAudioLength {
                expected: 140,
                actual: 139,
            })
        );

        wire[0] = 0x00;
        assert_eq!(
            AudioPacket::decode(&wire),
            Err(ProtocolError::InvalidMagic {
                expected: AUDIO_MAGIC,
                actual: 0x4A00,
            })
        );

        let mut wire2 = pkt.to_bytes();
        wire2[8..10].copy_from_slice(&128u16.to_le_bytes());
        assert_eq!(
            AudioPacket::decode(&wire2),
            Err(ProtocolError::InvalidSampleCount {
                expected: 64,
                actual: 128,
            })
        );
    }

    #[test]
    fn video_packet_roundtrip_and_validation() {
        let nal = vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1E];
        let pkt = VideoPacket::new(0x0042, 123_456, nal.clone());
        let wire = pkt.to_bytes();

        assert_eq!(wire.len(), 10 + nal.len());
        assert_eq!(&wire[0..2], &0x0042u16.to_le_bytes());
        assert_eq!(&wire[2..6], &123_456u32.to_le_bytes());
        assert_eq!(&wire[6..10], &(nal.len() as u32).to_le_bytes());

        let decoded = VideoPacket::decode(&wire).expect("valid video packet");
        assert_eq!(decoded, pkt);

        // Truncated header
        assert!(matches!(
            VideoHeader::decode(&wire[..9]),
            Err(ProtocolError::TruncatedVideoHeader { .. })
        ));

        // Truncated payload
        assert!(matches!(
            VideoPacket::decode(&wire[..wire.len() - 1]),
            Err(ProtocolError::TruncatedVideoPayload { .. })
        ));

        // Oversized payload
        let mut huge_hdr = [0u8; VIDEO_HEADER_SIZE];
        huge_hdr[6..10].copy_from_slice(&((VIDEO_MAX_PAYLOAD_LEN as u32) + 1).to_le_bytes());
        assert!(matches!(
            VideoHeader::decode(&huge_hdr),
            Err(ProtocolError::VideoPayloadTooLarge { .. })
        ));
    }
}
