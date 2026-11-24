// SPDX-License-Identifier: Apache-2.0
//! The errors of the codec.
//!
//! This module owns the error types only. It must not contain encoding or
//! decoding logic.

use std::io;

use crate::InvalidPeerName;

/// Frame limits that the codec cannot honour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLimits {
    /// `max_frame` is outside [`Limits::MIN_FRAME`](super::Limits::MIN_FRAME)
    /// to [`Limits::HARD_MAX_FRAME`](super::Limits::HARD_MAX_FRAME).
    #[error("max_frame {0} is out of range")]
    MaxFrame(u32),
    /// `max_batch` is zero or above
    /// [`Limits::HARD_MAX_BATCH`](super::Limits::HARD_MAX_BATCH).
    #[error("max_batch {0} is out of range")]
    MaxBatch(u32),
}

/// Why bytes are not a valid message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The input ends before the structure does.
    #[error("truncated input")]
    Truncated,
    /// Bytes remain after the structure ended.
    #[error("{0} trailing bytes")]
    Trailing(usize),
    /// An id that no table assigns (zero included).
    #[error("unknown {kind} id {id}")]
    UnknownId {
        /// The id table.
        kind: &'static str,
        /// The value read.
        id: u8,
    },
    /// The frame length exceeds the limit; nothing was allocated for it.
    #[error("frame length {len} exceeds the limit {max}")]
    FrameTooLarge {
        /// The length the header claims.
        len: u32,
        /// The limit in force.
        max: u32,
    },
    /// A count exceeds a limit or cannot fit in the bytes that remain.
    #[error("{what} count {count} is too large")]
    CountTooLarge {
        /// What is counted.
        what: &'static str,
        /// The count read.
        count: u32,
    },
    /// The stream does not begin with the magic.
    #[error("bad stream magic")]
    BadMagic,
    /// A list of ids is not strictly ascending.
    #[error("{0} ids are not strictly ascending")]
    NotAscending(&'static str),
    /// A boolean octet that is neither 0 nor 1.
    #[error("invalid boolean octet {0}")]
    BadBool(u8),
    /// A flags octet with a reserved bit set.
    #[error("invalid flags octet {0:#04x}")]
    BadFlags(u8),
    /// A string that is not UTF-8.
    #[error("string is not valid UTF-8")]
    Utf8,
    /// A general name whose tag number is above 30, which the low-tag form
    /// of the wire format cannot carry.
    #[error("general name tag {0} is above 30")]
    GeneralNameTag(u8),
    /// An index of a path request that is not less than the number of
    /// certificates of its pool.
    #[error("path index {0} is outside the pool")]
    BadIndex(u32),
    /// A peer name of a path context that is not ASCII (DNS, email) or not
    /// 4 or 16 octets (IP).
    #[error("invalid peer name: {0}")]
    PeerName(#[from] InvalidPeerName),
    /// A HELLO with limits outside the allowed range.
    #[error("invalid limits: {0}")]
    InvalidLimits(#[from] InvalidLimits),
}

/// Why a message cannot be encoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// The frame payload exceeds the limit.
    #[error("frame length {len} exceeds the limit {max}")]
    FrameTooLarge {
        /// The payload length.
        len: usize,
        /// The limit in force.
        max: u32,
    },
    /// A general name whose tag number is above 30.
    #[error("general name tag {0} is above 30")]
    GeneralNameTag(u8),
    /// An index of a path request that is not less than the number of
    /// certificates of its pool.
    #[error("path index {0} is outside the pool")]
    BadIndex(u32),
    /// A peer name of a path context that is not ASCII (DNS, email) or not
    /// 4 or 16 octets (IP).
    #[error("invalid peer name: {0}")]
    PeerName(#[from] InvalidPeerName),
    /// A length or count does not fit its field.
    #[error("{0} is too long")]
    TooLong(&'static str),
    /// A batch has more requests than the limit.
    #[error("batch of {count} requests exceeds the limit {max}")]
    BatchTooLarge {
        /// The number of requests.
        count: usize,
        /// The limit in force.
        max: u32,
    },
    /// The limits of a HELLO are outside the allowed range.
    #[error("invalid limits: {0}")]
    InvalidLimits(#[from] InvalidLimits),
}

/// Why reading a message from a stream failed.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The stream failed or ended inside a header.
    #[error("read failed: {0}")]
    Io(#[from] io::Error),
    /// The bytes are not a valid message.
    #[error("{0}")]
    Decode(#[from] DecodeError),
}
