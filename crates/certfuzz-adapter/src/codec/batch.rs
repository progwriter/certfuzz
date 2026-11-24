// SPDX-License-Identifier: Apache-2.0
//! The requests of a BATCH, as the codec holds them.
//!
//! A [`Request::Path`] borrows its certificate list, its index lists and its
//! context, which a decoded frame has to own: the wire holds them as
//! length-prefixed items, not as slices of the type the request needs. A
//! [`Batch`] owns what a decoded path request borrows and lends it back as
//! [`Request`]s, so the same type serves the driver that encodes a batch and
//! the worker that decodes one.
//!
//! This module owns that storage only. It must not contain the byte layout,
//! which is in `payload`.

use crate::{PathContext, Request};

/// The requests of a BATCH message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch<'a> {
    entries: Vec<Entry<'a>>,
}

/// One request of a [`Batch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Entry<'a> {
    /// A parse or a verify, which borrow nothing but byte strings.
    Plain(Request<'a>),
    Path(PathParts<'a>),
}

/// The parts of a path request that a [`Request`] borrows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PathParts<'a> {
    pub(super) certs: Vec<&'a [u8]>,
    pub(super) leaf: u32,
    pub(super) intermediates: Vec<u32>,
    pub(super) anchors: Vec<u32>,
    pub(super) context: PathContext,
}

impl<'a> Batch<'a> {
    /// A batch of `requests`. A path request is copied (its certificates by
    /// reference); the other requests are not.
    #[must_use]
    pub fn new(requests: &[Request<'a>]) -> Self {
        let entries = requests
            .iter()
            .map(|request| match *request {
                Request::Path {
                    certs,
                    leaf,
                    intermediates,
                    anchors,
                    context,
                } => Entry::Path(PathParts {
                    certs: certs.to_vec(),
                    leaf,
                    intermediates: intermediates.to_vec(),
                    anchors: anchors.to_vec(),
                    context: context.clone(),
                }),
                plain => Entry::Plain(plain),
            })
            .collect();
        Batch { entries }
    }

    pub(super) fn from_entries(entries: Vec<Entry<'a>>) -> Self {
        Batch { entries }
    }

    /// The number of requests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the batch has no request.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The requests, in order, borrowing from the batch.
    #[must_use]
    pub fn requests(&self) -> Vec<Request<'_>> {
        self.entries
            .iter()
            .map(|entry| match entry {
                Entry::Plain(request) => *request,
                Entry::Path(parts) => Request::Path {
                    certs: &parts.certs,
                    leaf: parts.leaf,
                    intermediates: &parts.intermediates,
                    anchors: &parts.anchors,
                    context: &parts.context,
                },
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_batch_lends_back_the_requests_it_was_made_from() {
        let context = PathContext {
            time: 5,
            ..PathContext::default()
        };
        let certs: [&[u8]; 2] = [&[0x30], &[0x30, 0]];
        let requests = [
            Request::Parse { der: &[1] },
            Request::Path {
                certs: &certs,
                leaf: 1,
                intermediates: &[0],
                anchors: &[0, 1],
                context: &context,
            },
            Request::Verify {
                cert: &[],
                issuer_spki: &[2],
            },
        ];
        let batch = Batch::new(&requests);
        assert_eq!(batch.len(), 3);
        assert!(!batch.is_empty());
        assert_eq!(batch.requests(), requests);
        assert!(Batch::new(&[]).is_empty());
    }
}
