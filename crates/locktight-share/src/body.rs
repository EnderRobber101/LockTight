//! What an answer consists of: a few bytes, a file that is read while it is being sent, or a long
//! list that is written while it is being sent.

use crate::fs::{PIECE, Rel, ScopedFs};
use crate::webdav::WebDavState;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

pub enum Body {
    Whole(Option<Bytes>),
    File(Box<FileBody>),
    /// The next piece, and what is still to be written.
    List(Option<(Bytes, Lines)>),
}

type Lines = Box<dyn Iterator<Item = String> + Send>;

/// How much of a list is in memory at once.
const LIST_PIECE: usize = 64 * 1024;

/// A part of a file. Only one piece of it is in memory at a time.
pub struct FileBody {
    pub state: Arc<WebDavState>,
    pub scoped: Arc<ScopedFs>,
    pub rel: Rel,
    /// The version that the client was told of.
    pub etag: String,
    pub at: u64,
    pub left: u64,
    pub reading: Option<Reading>,
}

type Reading = Pin<Box<dyn Future<Output = crate::Result<Bytes>> + Send>>;

impl From<String> for Body {
    fn from(text: String) -> Body {
        Body::Whole(Some(text.into()))
    }
}

impl Body {
    pub fn empty() -> Body {
        Body::Whole(None)
    }

    /// A list, which can have any number of lines. Only a long one is sent in pieces.
    pub fn list(lines: impl Iterator<Item = String> + Send + 'static) -> Body {
        let mut lines: Lines = Box::new(lines);
        match next_piece(&mut lines) {
            Some(all) if all.len() < LIST_PIECE => Body::Whole(Some(all)),
            first => Body::List(first.map(|f| (f, lines))),
        }
    }
}

fn next_piece(lines: &mut Lines) -> Option<Bytes> {
    let mut piece = String::new();
    while piece.len() < LIST_PIECE
        && let Some(line) = lines.next()
    {
        piece.push_str(&line);
    }
    (!piece.is_empty()).then(|| piece.into())
}

impl FileBody {
    fn next(&mut self, cx: &mut Context<'_>) -> Poll<Option<std::io::Result<Bytes>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let reading = self.reading.get_or_insert_with(|| {
            let (scoped, rel) = (self.scoped.clone(), self.rel.clone());
            let (etag, at, len) = (self.etag.clone(), self.at, self.left.min(PIECE));
            self.state.touch();
            Box::pin(async move { scoped.read_range(&rel, &etag, at, len).await })
        });
        let piece = ready!(reading.as_mut().poll(cx));
        self.reading = None;
        self.state.touch();
        Poll::Ready(Some(match piece {
            // An error ends the connection before everything has come, so the client can tell that
            // something is missing.
            Err(e) => Err(std::io::Error::other(e)),
            Ok(b) if b.is_empty() || b.len() as u64 > self.left => {
                Err(std::io::ErrorKind::UnexpectedEof.into())
            }
            Ok(b) => {
                self.at += b.len() as u64;
                self.left -= b.len() as u64;
                Ok(b)
            }
        }))
    }
}

impl http_body::Body for Body {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        let next = match self.get_mut() {
            Body::Whole(bytes) => bytes.take().map(Ok),
            Body::File(file) => ready!(file.next(cx)),
            Body::List(list) => list.take().map(|(piece, mut lines)| {
                *list = next_piece(&mut lines).map(|next| (next, lines));
                Ok(piece)
            }),
        };
        Poll::Ready(next.map(|r| r.map(Frame::data)))
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Body::Whole(bytes) => bytes.is_none(),
            Body::File(file) => file.left == 0,
            Body::List(list) => list.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(match self {
            Body::Whole(bytes) => bytes.as_ref().map_or(0, |b| b.len() as u64),
            Body::File(file) => file.left,
            // Nobody knows before it is written.
            Body::List(_) => return SizeHint::default(),
        })
    }
}
