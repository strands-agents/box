//! Response bodies with bounded, ordered credential redaction.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use credentials::ResponseRedactor;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::body::{Body, Bytes, Frame, SizeHint};

use crate::client::http::UpstreamBody;
use crate::effect::ReplyObserver;

type Stream = UnsyncBoxBody<Bytes, io::Error>;

/// The input block size for each transform, independent of its credential matching state.
const REDACTION_BLOCK_BYTES: usize = 8 * 1024;

/// A captured response or a stream processed by the selected credential controls.
pub(crate) enum ResponseBody {
    Captured(Full<Bytes>),
    Streaming(Stream),
}

impl ResponseBody {
    /// The stream of `body` through each of `redactors`, which ends with an error in place of
    /// its first byte when `refuses_wide_mark` is set and it starts with a UTF-16 or UTF-32
    /// byte-order mark.
    pub(crate) fn streaming(
        body: UpstreamBody,
        redactors: Vec<ResponseRedactor>,
        refuses_wide_mark: bool,
    ) -> Self {
        Self::Streaming(Self::processed(
            body.boxed_unsync(),
            redactors,
            refuses_wide_mark,
        ))
    }

    /// The transforms of [`streaming`](Self::streaming) over any stream.
    fn processed(
        mut body: Stream,
        redactors: Vec<ResponseRedactor>,
        refuses_wide_mark: bool,
    ) -> Stream {
        if refuses_wide_mark {
            body = UnmarkedBody {
                source: body,
                held: Some(Vec::new()),
                queued: None,
                ended: false,
            }
            .boxed_unsync();
        }
        for redactor in redactors {
            let finished = body.is_end_stream();
            body = RedactedBody {
                source: body,
                redactor: Some(redactor),
                pending: Bytes::new(),
                finished,
            }
            .boxed_unsync();
        }
        body
    }

    /// Hand a copy of every byte that reaches the workload, up to `limit` and within `budget`, to
    /// `observer`.
    pub(crate) fn observed(
        self,
        observer: Box<dyn ReplyObserver>,
        limit: usize,
        budget: Arc<CopyBudget>,
    ) -> Self {
        let source = match self {
            Self::Captured(body) => body.map_err(|never| match never {}).boxed_unsync(),
            Self::Streaming(body) => body,
        };
        Self::Streaming(
            ObservedBody {
                source,
                copy: Vec::new(),
                limit,
                budget,
                observer: Some(observer),
            }
            .boxed_unsync(),
        )
    }
}

/// The bytes all reply copies may hold at once, so concurrent tool calls cannot make the trusted
/// process hold one full-size copy per connection.
pub(crate) struct CopyBudget {
    available: AtomicUsize,
}

impl CopyBudget {
    /// Four replies at `limit` each.
    pub(crate) fn for_limit(limit: usize) -> Self {
        Self {
            available: AtomicUsize::new(limit.saturating_mul(4)),
        }
    }

    /// Take `bytes` from the budget, or nothing when it has fewer.
    fn reserve(&self, bytes: usize) -> bool {
        self.available
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |available| {
                available.checked_sub(bytes)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        self.available.fetch_add(bytes, Ordering::AcqRel);
    }
}

/// Copies a reply as it streams, and reports it when the stream ends or is dropped.
struct ObservedBody {
    source: Stream,
    copy: Vec<u8>,
    limit: usize,
    budget: Arc<CopyBudget>,
    observer: Option<Box<dyn ReplyObserver>>,
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.source).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && this.observer.is_some()
                {
                    if this.copy.len() + data.len() > this.limit || !this.budget.reserve(data.len())
                    {
                        this.abandon();
                    } else {
                        this.copy.extend_from_slice(data);
                    }
                }
                // A server may hold the stream open after its answer, so finish as soon as the
                // observer has it rather than waiting for an end that may never come. A server
                // writing a sized body stops polling once the last byte is out, so the reply also
                // finishes when the source says it has ended, not only on a final `None`.
                let copy = &this.copy;
                if this
                    .observer
                    .as_mut()
                    .is_some_and(|observer| observer.complete(copy))
                    || this.source.is_end_stream()
                {
                    this.finish();
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => this.abandon(),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.source.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.source.size_hint()
    }
}

impl ObservedBody {
    /// Hand the copy to the observer and free it.
    fn finish(&mut self) {
        let copy = std::mem::take(&mut self.copy);
        if let Some(observer) = self.observer.take() {
            observer.finished(&copy);
        }
        self.budget.release(copy.len());
    }

    /// Tell the observer the reply did not finish, and free the copy.
    fn abandon(&mut self) {
        self.budget.release(std::mem::take(&mut self.copy).len());
        if let Some(observer) = self.observer.take() {
            observer.abandoned();
        }
    }
}

impl Drop for ObservedBody {
    fn drop(&mut self) {
        self.abandon();
    }
}

impl From<Vec<u8>> for ResponseBody {
    fn from(body: Vec<u8>) -> Self {
        Self::Captured(Full::new(Bytes::from(body)))
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match self.get_mut() {
            Self::Captured(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|frame| frame.map(|frame| frame.map_err(|never| match never {}))),
            Self::Streaming(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Captured(body) => body.is_end_stream(),
            Self::Streaming(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Captured(body) => body.size_hint(),
            Self::Streaming(body) => body.size_hint(),
        }
    }
}

/// A body whose first bytes are held while they can still be the start of a UTF-16 or UTF-32
/// byte-order mark, and which ends with an error in place of those bytes when they are one.
struct UnmarkedBody {
    source: Stream,
    /// The bytes read so far, until the start is checked.
    held: Option<Vec<u8>>,
    /// A frame that arrived before the start was checked and follows the held bytes.
    queued: Option<Frame<Bytes>>,
    /// Whether the source has ended, or this body has ended with an error.
    ended: bool,
}

impl UnmarkedBody {
    /// Check the held start: an error for a marked body, or the held bytes as its first frame.
    fn release(&mut self) -> Option<io::Result<Frame<Bytes>>> {
        let held = self.held.take()?;
        if crate::charset::starts_with_wide_mark(&held) {
            self.queued = None;
            self.ended = true;
            return Some(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the response body starts with a UTF-16 or UTF-32 byte-order mark, so it is in a \
                 charset the response scan cannot read; it is not delivered",
            )));
        }
        (!held.is_empty()).then(|| Ok(Frame::data(Bytes::from(held))))
    }
}

impl Body for UnmarkedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        while let Some(held) = &mut this.held {
            match ready!(Pin::new(&mut this.source).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        held.extend_from_slice(&data);
                        if crate::charset::may_start_wide_mark(held) {
                            continue;
                        }
                    }
                    // Trailers end the data, so the start is checked with the bytes there are.
                    Err(other) => this.queued = Some(other),
                },
                Some(Err(error)) => {
                    this.held = None;
                    this.ended = true;
                    return Poll::Ready(Some(Err(error)));
                }
                None => this.ended = true,
            }
            if let Some(first) = this.release() {
                return Poll::Ready(Some(first));
            }
        }
        if let Some(frame) = this.queued.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if this.ended {
            return Poll::Ready(None);
        }
        let polled = ready!(Pin::new(&mut this.source).poll_frame(cx));
        this.ended = polled.is_none();
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.held.as_ref().is_none_or(Vec::is_empty)
            && self.queued.is_none()
            && (self.ended || self.source.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let held = self.held.as_ref().map_or(0, Vec::len) as u64;
        let source = self.source.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(source.lower().saturating_add(held));
        if let Some(upper) = source.upper() {
            hint.set_upper(upper.saturating_add(held));
        }
        hint
    }
}

/// One transform that retains at most one source frame and a credential-sized tail.
struct RedactedBody {
    source: Stream,
    redactor: Option<ResponseRedactor>,
    pending: Bytes,
    finished: bool,
}

impl Body for RedactedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        for _ in 0..16 {
            if this.finished {
                return Poll::Ready(None);
            }
            if !this.pending.is_empty() {
                let chunk = this
                    .pending
                    .split_to(this.pending.len().min(REDACTION_BLOCK_BYTES));
                let output = this.redactor.as_mut().unwrap().push(&chunk);
                if !output.is_empty() {
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(output)))));
                }
                continue;
            }
            match ready!(Pin::new(&mut this.source).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        this.pending = data;
                    }
                }
                Some(Err(error)) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    this.finished = true;
                    let output = this.redactor.take().unwrap().finish();
                    return Poll::Ready(
                        (!output.is_empty()).then(|| Ok(Frame::data(Bytes::from(output)))),
                    );
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.finished
    }

    fn size_hint(&self) -> SizeHint {
        if self.finished {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body_util::BodyExt;
    use hyper::body::{Body, Bytes, Frame, SizeHint};

    use super::{CopyBudget, ResponseBody};
    use crate::effect::ReplyObserver;

    /// Records how an observer ended: the copy it was given, or `None` when abandoned.
    struct Ending(Arc<Mutex<Vec<Option<usize>>>>);

    impl ReplyObserver for Ending {
        fn finished(self: Box<Self>, reply: &[u8]) {
            self.0.lock().unwrap().push(Some(reply.len()));
        }

        fn abandoned(self: Box<Self>) {
            self.0.lock().unwrap().push(None);
        }
    }

    fn drain(reply: &[u8], budget: &Arc<CopyBudget>) -> Vec<Option<usize>> {
        let ended = Arc::new(Mutex::new(Vec::new()));
        let body = ResponseBody::from(reply.to_vec()).observed(
            Box::new(Ending(Arc::clone(&ended))),
            1024,
            Arc::clone(budget),
        );
        let ResponseBody::Streaming(body) = body else {
            panic!("an observed body streams");
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let delivered = runtime.block_on(body.collect()).unwrap().to_bytes();
        assert_eq!(
            delivered.as_ref(),
            reply,
            "the workload gets the whole reply"
        );
        std::mem::take(&mut *ended.lock().unwrap())
    }

    /// A body that yields each of its frames or errors in turn, and is not ready once for each
    /// `None`.
    struct Frames(std::collections::VecDeque<Option<std::io::Result<Frame<Bytes>>>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
            match self.0.pop_front() {
                Some(None) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Some(frame)) => Poll::Ready(Some(frame)),
                None => Poll::Ready(None),
            }
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }

        fn size_hint(&self) -> SizeHint {
            let frames = self
                .0
                .iter()
                .flatten()
                .filter_map(|frame| frame.as_ref().ok());
            let left = frames.filter_map(Frame::data_ref);
            SizeHint::with_exact(left.map(|data| data.len() as u64).sum())
        }
    }

    /// The transforms of a credentialed reply with no scrubber over `frames`.
    fn checked_stream(frames: Vec<Option<Frame<Bytes>>>, refuses_wide_mark: bool) -> super::Stream {
        checked_source(
            frames.into_iter().map(|frame| frame.map(Ok)).collect(),
            refuses_wide_mark,
        )
    }

    /// [`checked_stream`] over a source that can also fail.
    fn checked_source(
        frames: Vec<Option<std::io::Result<Frame<Bytes>>>>,
        refuses_wide_mark: bool,
    ) -> super::Stream {
        let source = Frames(frames.into()).boxed_unsync();
        ResponseBody::processed(source, Vec::new(), refuses_wide_mark)
    }

    /// The bytes that data `frames` deliver through [`checked_stream`], or its error.
    fn checked(frames: &[&[u8]], refuses_wide_mark: bool) -> std::io::Result<Vec<u8>> {
        let frames = frames
            .iter()
            .map(|frame| Some(Frame::data(Bytes::copy_from_slice(frame))))
            .collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime
            .block_on(checked_stream(frames, refuses_wide_mark).collect())
            .map(|collected| collected.to_bytes().to_vec())
    }

    /// A body that ends while its first byte is held keeps its trailers after that byte, and a
    /// body counts the bytes it holds in its size and is not ended while it holds them.
    #[test]
    fn a_checked_body_keeps_its_trailers_and_its_size() {
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("x-end", hyper::header::HeaderValue::from_static("1"));
        let frames = vec![
            Some(Frame::data(Bytes::from_static(&[0x00]))),
            Some(Frame::trailers(trailers.clone())),
        ];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let collected = runtime
            .block_on(checked_stream(frames, true).collect())
            .unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), [0x00]);

        let frames = vec![
            Some(Frame::data(Bytes::from_static(&[0x00]))),
            None,
            Some(Frame::data(Bytes::from_static(b"\0abc"))),
        ];
        let mut body = checked_stream(frames, true);
        assert_eq!(body.size_hint().exact(), Some(5));
        assert!(!body.is_end_stream());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut body).poll_frame(&mut cx).is_pending());
        assert_eq!(body.size_hint().exact(), Some(5), "one byte is held");
        assert!(!body.is_end_stream());
        let Poll::Ready(Some(Ok(first))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("the held byte and the next frame arrive as one frame");
        };
        assert_eq!(first.into_data().unwrap().as_ref(), b"\0\0abc");
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(Pin::new(&mut body).poll_frame(&mut cx).is_ready());
        assert!(body.is_end_stream());

        // A body whose source has ended has not ended while it holds a byte.
        let frames = vec![Some(Frame::data(Bytes::from_static(&[0xff]))), None];
        let mut body = checked_stream(frames, true);
        assert!(Pin::new(&mut body).poll_frame(&mut cx).is_pending());
        assert!(!body.is_end_stream());
        let Poll::Ready(Some(Ok(held))) = Pin::new(&mut body).poll_frame(&mut cx) else {
            panic!("the held byte arrives when the source ends");
        };
        assert_eq!(held.into_data().unwrap().as_ref(), [0xff]);
        assert!(body.is_end_stream());
    }

    /// A checked body ends once: after its trailers, after its source fails while a byte is held,
    /// after a mark, and at once for a source with no frame.
    #[test]
    fn a_checked_body_ends_once_however_its_source_ends() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut poll = |body: &mut super::Stream| Pin::new(body).poll_frame(&mut cx);

        // The held byte arrives first, and the body has not ended while its trailers wait.
        let frames = vec![
            Some(Frame::data(Bytes::from_static(&[0x00]))),
            Some(Frame::trailers(hyper::HeaderMap::new())),
        ];
        let mut body = checked_stream(frames, true);
        let Poll::Ready(Some(Ok(first))) = poll(&mut body) else {
            panic!("the held byte arrives first");
        };
        assert_eq!(first.into_data().unwrap().as_ref(), [0x00]);
        assert!(!body.is_end_stream());
        let Poll::Ready(Some(Ok(last))) = poll(&mut body) else {
            panic!("the trailers arrive after the byte");
        };
        assert!(last.is_trailers());
        assert!(matches!(poll(&mut body), Poll::Ready(None)));

        // A source that fails while a byte is held passes its error on, and not the byte.
        let frames = vec![
            Some(Ok(Frame::data(Bytes::from_static(&[0xff])))),
            Some(Err(std::io::Error::other("cut"))),
        ];
        let mut body = checked_source(frames, true);
        let Poll::Ready(Some(Err(error))) = poll(&mut body) else {
            panic!("the source's error arrives, and no byte before it");
        };
        assert_eq!(error.to_string(), "cut");
        assert!(matches!(poll(&mut body), Poll::Ready(None)));

        // A marked body ends with its error, also when frames follow the mark.
        let frames = vec![
            Some(Frame::data(Bytes::from_static(&[0xff, 0xfe]))),
            Some(Frame::data(Bytes::from_static(b"a\0"))),
            Some(Frame::trailers(hyper::HeaderMap::new())),
        ];
        let mut body = checked_stream(frames, true);
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Err(_)))));
        assert!(body.is_end_stream());
        assert!(matches!(poll(&mut body), Poll::Ready(None)));

        // A source with no frame ends with no frame.
        let mut body = checked_stream(Vec::new(), true);
        assert!(matches!(poll(&mut body), Poll::Ready(None)));
        // The same for a mark start cut by trailers before the mark is whole.
        let frames = vec![
            Some(Frame::data(Bytes::new())),
            Some(Frame::trailers(hyper::HeaderMap::new())),
        ];
        let mut body = checked_stream(frames, true);
        let Poll::Ready(Some(Ok(only))) = poll(&mut body) else {
            panic!("the trailers arrive with no data frame before them");
        };
        assert!(only.is_trailers());
    }

    /// A first frame that cannot start a mark is passed on at once, however short, so a reply
    /// that sends a few bytes and then waits is not held back.
    #[test]
    fn a_short_first_frame_that_starts_no_mark_is_not_held() {
        for first in [
            &b"["[..],
            b"ok",
            b":\n",
            &[0xef],
            &[0x00, b'a'],
            &[0xff, 0xff],
        ] {
            let frames = vec![Some(Frame::data(Bytes::copy_from_slice(first))), None];
            let mut body = checked_stream(frames, true);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let Poll::Ready(Some(Ok(frame))) = Pin::new(&mut body).poll_frame(&mut cx) else {
                panic!("{first:02x?} must arrive before the source's next frame");
            };
            assert_eq!(frame.into_data().unwrap().as_ref(), first);
        }
    }

    /// A body that starts with a UTF-16 or UTF-32 byte-order mark ends with an error and no
    /// byte, however its first bytes are split into frames.
    #[test]
    fn a_body_that_starts_with_a_wide_mark_ends_with_an_error() {
        for frames in [
            &[&[0xff, 0xfe, b'a', 0x00][..]][..],
            &[&[0xfe, 0xff, 0x00, b'a']],
            &[&[0x00, 0x00, 0xfe, 0xff, 0x00, 0x00, 0x00, b'a']],
            &[&[0xff, 0xfe, 0x00, 0x00, b'a', 0x00, 0x00, 0x00]],
            // Split after each byte, and with an empty frame between.
            &[&[0xff], &[0xfe], b"a", &[0x00]],
            &[
                &[0x00],
                &[],
                &[0x00],
                &[0xfe],
                &[0xff],
                &[0x00, 0x00, 0x00, b'a'],
            ],
            // A body that is only the mark, shorter than the bytes held.
            &[&[0xff, 0xfe]],
            &[&[0xfe], &[0xff]],
        ] {
            let error = checked(frames, true).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "{frames:02x?}"
            );
            // A reply whose route has no credential is not checked.
            assert_eq!(checked(frames, false).unwrap(), frames.concat());
        }
    }

    /// A body with any other start arrives byte for byte, however it is split and however short.
    #[test]
    fn a_body_with_no_wide_mark_arrives_unchanged() {
        for frames in [
            &[][..],
            &[&[][..]],
            &[&b"{"[..]],
            &[&b"{\"a\":1}"[..]],
            &[&b"{"[..], &b"\""[..], &b"a"[..], &b"\":1}"[..]],
            &[&[0xef, 0xbb, 0xbf, b'{']],
            &[&[0xff]],
            &[&[0x00, 0x00, 0xfe]],
            &[&[0x00], &[0x00], &[0xfe], &[0x00, 0xff]],
            &[&[b'a', 0xff, 0xfe]],
        ] {
            assert_eq!(
                checked(frames, true).unwrap(),
                frames.concat(),
                "{frames:02x?}"
            );
        }
    }

    #[test]
    fn a_reply_over_the_shared_copy_budget_is_abandoned_and_still_delivered() {
        let budget = Arc::new(CopyBudget::for_limit(10));
        assert!(
            budget.reserve(35),
            "another observer holds most of the budget"
        );
        assert_eq!(drain(&[b'x'; 8], &budget), [None]);
        budget.release(35);
        assert_eq!(drain(&[b'x'; 8], &budget), [Some(8)]);
        assert!(
            budget.reserve(40),
            "a finished or abandoned copy returns its bytes"
        );
    }
}
