//! Incremental response redaction with credential-sized retained state.

use std::collections::VecDeque;
use std::fmt;

use zeroize::Zeroizing;

use crate::attach::{REDACTION, mask_in_str};
use crate::{InjectMode, Secret};

/// An owned response scrubber that finds every form of its credentials in the original body bytes
/// and writes one marker over each stretch they cover, retaining a credential-sized tail between
/// body chunks.
pub struct ResponseRedactor {
    forms: Vec<Form>,
    /// The longest form's byte length, which sets how far back a later match can start.
    longest: usize,
    /// The body bytes not yet released, at most `longest - 1` between chunks.
    held: Zeroizing<Vec<u8>>,
    /// How many body bytes have been pushed.
    seen: usize,
    /// The merged stretches, as body offsets, that end after the released bytes, in order.
    stretches: VecDeque<(usize, usize)>,
}

/// One wire form and its matching state.
struct Form {
    needle: Zeroizing<String>,
    /// The Knuth-Morris-Pratt failure table of `needle`.
    fallback: Zeroizing<Vec<usize>>,
    matched: usize,
    /// Whether this form is scanned only in an error response, as [`ResponseRedactor::for_status`]
    /// decides.
    error_only: bool,
}

impl Form {
    fn new(needle: Zeroizing<String>, error_only: bool) -> Self {
        let bytes = needle.as_bytes();
        let mut fallback = Zeroizing::new(vec![0; bytes.len()]);
        for index in 1..bytes.len() {
            let mut matched = fallback[index - 1];
            while matched > 0 && bytes[index] != bytes[matched] {
                matched = fallback[matched - 1];
            }
            if bytes[index] == bytes[matched] {
                matched += 1;
            }
            fallback[index] = matched;
        }
        Self {
            needle,
            fallback,
            matched: 0,
            error_only,
        }
    }

    /// Feed one byte, returning whether a copy of the form ends with it.
    fn step(&mut self, byte: u8) -> bool {
        let needle = self.needle.as_bytes();
        while self.matched > 0 && byte != needle[self.matched] {
            self.matched = self.fallback[self.matched - 1];
        }
        if byte != needle[self.matched] {
            return false;
        }
        self.matched += 1;
        if self.matched < needle.len() {
            return false;
        }
        // Keep the longest proper prefix that is also a suffix, so an overlapping copy still counts.
        self.matched = self.fallback[needle.len() - 1];
        true
    }
}

impl ResponseRedactor {
    /// Build one scrubber for every wire form of `secret` under `inject`.
    pub(crate) fn new(secret: &Secret, inject: &InjectMode) -> Self {
        Self::from_forms(crate::legs::wire_forms(inject, secret.as_str()), Vec::new())
            .expect("a credential always has its literal form")
    }

    /// Scan for the non-empty `forms`, and the non-empty `error_forms` in an error response, or
    /// `None` without a form.
    pub(crate) fn from_forms(
        forms: Vec<Zeroizing<String>>,
        error_forms: Vec<Zeroizing<String>>,
    ) -> Option<Self> {
        let forms = forms
            .into_iter()
            .map(|form| (form, false))
            .chain(error_forms.into_iter().map(|form| (form, true)))
            .filter(|(form, _)| !form.is_empty())
            .map(|(form, error_only)| Form::new(form, error_only));
        Self::with_forms(forms.collect())
    }

    /// Scan for `later`'s forms too, against the original body, before either has scanned a byte.
    pub(crate) fn followed_by(self, later: Self) -> Self {
        assert!(
            self.is_fresh() && later.is_fresh(),
            "scrubbers are joined before the body"
        );
        let mut forms = self.forms;
        forms.extend(later.forms);
        Self::with_forms(forms).expect("both scrubbers hold a form")
    }

    /// Join `redactors` into one scrubber that matches all their forms against the original body,
    /// or `None` when there are none, panicking if any has scanned a byte.
    pub fn join(redactors: Vec<Self>) -> Option<Self> {
        assert!(
            redactors.iter().all(Self::is_fresh),
            "scrubbers are joined before the body"
        );
        redactors.into_iter().reduce(Self::followed_by)
    }

    /// A fresh scrubber for `forms`, sized for the longest, or `None` when there are none.
    fn with_forms(forms: Vec<Form>) -> Option<Self> {
        let longest = forms.iter().map(|form| form.needle.len()).max()?;
        Some(Self {
            forms,
            longest,
            held: Zeroizing::new(Vec::with_capacity(longest - 1)),
            seen: 0,
            // Stretches are disjoint and end within the last `longest` offsets.
            stretches: VecDeque::with_capacity(longest),
        })
    }

    fn is_fresh(&self) -> bool {
        self.seen == 0
    }

    /// Keep the error-only forms for an error `status` (400 or above), and drop them otherwise.
    ///
    /// Returns `None` when no form is left. Call it before the first body chunk: a scrubber that
    /// has already scanned bytes is returned whole.
    pub fn for_status(self, status: u16) -> Option<Self> {
        if status >= 400 || !self.is_fresh() {
            return Some(self);
        }
        let mut forms = self.forms;
        forms.retain(|form| !form.error_only);
        Self::with_forms(forms)
    }

    /// Replace secret occurrences in one header value, returning `None` when it needs no edit.
    pub fn redact_header(&self, value: &str) -> Option<String> {
        Self::redact_header_all(std::slice::from_ref(self), value)
    }

    /// Mask every wire form of every scrubber in `redactors` in one header value at once, returning
    /// `None` when it needs no edit.
    pub fn redact_header_all(redactors: &[Self], value: &str) -> Option<String> {
        mask_in_str(
            value,
            redactors
                .iter()
                .flat_map(|redactor| &redactor.forms)
                .map(|form| form.needle.as_str()),
        )
    }

    /// Consume a body chunk and return safe bytes, with allocation bounded by the chunk and credential sizes.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        // A byte is released once `longest - 1` later bytes are seen: no later match can reach it.
        let window = self.longest - 1;
        let held_from = self.seen - self.held.len();
        let releasing = (self.seen + chunk.len()).saturating_sub(window) - held_from;
        let mut output = Vec::with_capacity(releasing);
        let chunk_from = self.seen;
        for &byte in chunk {
            self.seen += 1;
            for form in &mut self.forms {
                if form.step(byte) {
                    let start = self.seen - form.needle.len();
                    cover(&mut self.stretches, start, self.seen);
                }
            }
            if let Some(offset) = self.seen.checked_sub(self.longest) {
                let original = if offset < chunk_from {
                    self.held[offset - held_from]
                } else {
                    chunk[offset - chunk_from]
                };
                release(&mut self.stretches, offset, original, &mut output);
            }
        }
        // Keep the last `window` bytes. The capacity reserved for them is never exceeded, so no
        // copy of a secret prefix is freed unwiped.
        let keep_from = self.seen.saturating_sub(window).max(held_from);
        if keep_from <= chunk_from {
            self.held.drain(..keep_from - held_from);
            self.held.extend_from_slice(chunk);
        } else {
            self.held.clear();
            self.held
                .extend_from_slice(&chunk[keep_from - chunk_from..]);
        }
        output
    }

    /// Release the retained tail at clean body completion; drop the scrubber instead on failure.
    pub fn finish(mut self) -> Vec<u8> {
        let held_from = self.seen - self.held.len();
        let mut output = Vec::with_capacity(self.held.len());
        for (index, &original) in self.held.iter().enumerate() {
            release(
                &mut self.stretches,
                held_from + index,
                original,
                &mut output,
            );
        }
        output
    }
}

/// Add the match `start..end`, which ends at or after every recorded stretch, merging it with each
/// stretch it overlaps but not with one it only touches, as whole-body masking does.
fn cover(stretches: &mut VecDeque<(usize, usize)>, start: usize, end: usize) {
    let mut merged = start;
    while let Some(&(earlier_start, earlier_end)) = stretches.back() {
        if earlier_end <= start {
            break;
        }
        merged = merged.min(earlier_start);
        stretches.pop_back();
    }
    stretches.push_back((merged, end));
}

/// Write the body byte at `offset`, which no later match can cover, as itself, as the marker that
/// starts its stretch, or not at all inside a stretch.
fn release(
    stretches: &mut VecDeque<(usize, usize)>,
    offset: usize,
    original: u8,
    output: &mut Vec<u8>,
) {
    match stretches.front() {
        Some(&(start, end)) if start <= offset => {
            if offset == start {
                output.extend_from_slice(REDACTION.as_bytes());
            }
            if offset + 1 == end {
                stretches.pop_front();
            }
        }
        _ => output.push(original),
    }
}

impl fmt::Debug for ResponseRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseRedactor").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attach::mask_in_bytes;
    use crate::{Destination, Inbound, Redactions};

    fn secret(value: &str) -> Secret {
        Secret::new(Zeroizing::new(value.to_owned()), "test://redaction").unwrap()
    }

    /// A placement whose only wire form is the literal secret.
    fn bearer() -> InjectMode {
        InjectMode::header("Bearer {}", None).unwrap()
    }

    fn whole_body(secret: &Secret, inject: &InjectMode, body: &[u8]) -> Vec<u8> {
        Redactions::scan(
            &Inbound {
                destination: Destination {
                    host: "api.example.com",
                    port: 443,
                    path: "/",
                },
                headers: &[],
                body,
            },
            secret,
            inject,
        )
        .and_then(|redactions| redactions.body().map(<[u8]>::to_vec))
        .unwrap_or_else(|| body.to_vec())
    }

    #[test]
    fn events_stream_with_a_credential_sized_tail() {
        let mut redactor = ResponseRedactor::new(&secret("sk_secret_abcdef"), &bearer());
        let event = b"data: {\"text\":\"hello\"}\n\n";
        let mut output = redactor.push(event);
        assert_eq!(output, event[..event.len() - 15]);
        for chunk in [
            b"data: sk_sec".as_slice(),
            b"ret_abc",
            b"def\n\n",
            b"last: sk_sec",
        ] {
            output.extend(redactor.push(chunk));
        }
        output.extend(redactor.finish());
        assert_eq!(
            output,
            b"data: {\"text\":\"hello\"}\n\ndata: [REDACTED]\n\nlast: sk_sec"
        );
    }

    #[test]
    fn partial_matches_do_not_change_chunk_release() {
        let chunks: &[&[u8]] = &[b"data: abc", b"d", b"", b"efg", b" more abc"];
        for value in ["abcdefX", "abcdYYY", "abZZZZZ", "XXXXXXX"] {
            let mut redactor = ResponseRedactor::new(&secret(value), &bearer());
            let mut received = Vec::new();
            let mut released = 0;
            for chunk in chunks {
                received.extend_from_slice(chunk);
                let ready = received.len().saturating_sub(value.len() - 1);
                assert_eq!(
                    redactor.push(chunk),
                    received[released..ready],
                    "partial matches must not affect which bytes are ready"
                );
                released = ready;
            }
            assert_eq!(redactor.finish(), received[released..]);
        }
    }

    #[test]
    fn every_partition_matches_whole_body_masking() {
        for secret_len in 1..=4 {
            for secret_bits in 0..(1 << secret_len) {
                let value: String = (0..secret_len)
                    .map(|index| {
                        if secret_bits & (1 << index) == 0 {
                            'a'
                        } else {
                            'b'
                        }
                    })
                    .collect();
                let secret = secret(&value);
                for body_len in 0..=7 {
                    for body_bits in 0..(1 << body_len) {
                        let body: Vec<u8> = (0..body_len)
                            .map(|index| {
                                if body_bits & (1 << index) == 0 {
                                    b'a'
                                } else {
                                    b'b'
                                }
                            })
                            .collect();
                        let expected = whole_body(&secret, &bearer(), &body);
                        for first in 0..=body.len() {
                            for second in first..=body.len() {
                                let mut redactor = ResponseRedactor::new(&secret, &bearer());
                                let mut actual = redactor.push(&body[..first]);
                                actual.extend(redactor.push(&body[first..second]));
                                actual.extend(redactor.push(&body[second..]));
                                actual.extend(redactor.finish());
                                assert_eq!(
                                    actual, expected,
                                    "secret {value:?}, body {body:?}, splits {first}/{second}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn byte_boundaries_preserve_binary_data_and_redact_utf8_secrets() {
        let secret = secret("clé🔑");
        let mut body = vec![0, 255, b'c'];
        body.extend_from_slice("clé🔑clé🔑!".as_bytes());
        body.extend_from_slice(&[128, 0]);
        let mut redactor = ResponseRedactor::new(&secret, &bearer());
        let mut actual = Vec::new();
        for byte in &body {
            actual.extend(redactor.push(std::slice::from_ref(byte)));
        }
        actual.extend(redactor.finish());
        assert_eq!(actual, whole_body(&secret, &bearer(), &body));
    }

    /// The capacities of every buffer `redactor` retains, checking each holds credential-sized state.
    fn retained(redactor: &ResponseRedactor) -> Vec<usize> {
        assert!(redactor.held.len() < redactor.longest);
        assert!(redactor.stretches.len() <= redactor.longest);
        let forms = redactor.forms.iter().flat_map(|form| {
            assert!(form.matched < form.needle.len());
            [form.needle.capacity(), form.fallback.capacity()]
        });
        [redactor.held.capacity(), redactor.stretches.capacity()]
            .into_iter()
            .chain(forms)
            .collect()
    }

    #[test]
    fn a_long_stream_retains_only_credential_sized_state() {
        let secret = secret(&format!("{}B", "A".repeat(127)));
        let mut redactor = ResponseRedactor::new(&secret, &bearer());
        let initial = retained(&redactor);
        let chunk = [b'A'; 8192];
        let mut emitted = 0;
        for _ in 0..4096 {
            let output = redactor.push(&chunk);
            assert!(output.iter().all(|byte| *byte == b'A'));
            emitted += output.len();
            assert_eq!(retained(&redactor), initial);
        }
        emitted += redactor.finish().len();
        assert_eq!(emitted, chunk.len() * 4096);
    }

    /// Dense matches keep the retained state credential-sized: overlapping copies grow one stretch,
    /// and touching copies close each stretch as its bytes are released.
    #[test]
    fn dense_matches_retain_only_credential_sized_state() {
        for (values, body, expected) in [
            // Every byte starts a copy of `aa`, so the whole body is one stretch.
            (&["aa", "abcdefgh"][..], b'a', b"[REDACTED]".to_vec()),
            // Every byte is a copy of `b`, so each gets its own marker.
            (
                &["b", "abcdefgh"][..],
                b'b',
                b"[REDACTED]".repeat(4096 * 64),
            ),
        ] {
            let mut redactor = ResponseRedactor::from_forms(forms(values), Vec::new()).unwrap();
            let initial = retained(&redactor);
            let chunk = [body; 4096];
            let mut output = Vec::new();
            for _ in 0..64 {
                output.extend(redactor.push(&chunk));
                assert_eq!(retained(&redactor), initial, "{values:?}");
            }
            output.extend(redactor.finish());
            assert_eq!(output, expected, "{values:?}");
        }
    }

    /// The password `pw` sits inside the base64 text `dTpwdw==`, so one marker covers both.
    #[test]
    fn every_partition_of_a_basic_auth_body_matches_whole_body_redaction() {
        let secret = secret("u:pw");
        let inject = InjectMode::basic_auth();
        let body = b"a u:pw b dTpwdw== c pw d dTpwdw=u:p";
        let expected = whole_body(&secret, &inject, body);
        assert_eq!(
            expected,
            b"a [REDACTED] b [REDACTED] c [REDACTED] d dT[REDACTED]dw=u:p"
        );
        for first in 0..=body.len() {
            for second in first..=body.len() {
                let mut redactor = ResponseRedactor::new(&secret, &inject);
                let mut actual = redactor.push(&body[..first]);
                actual.extend(redactor.push(&body[first..second]));
                actual.extend(redactor.push(&body[second..]));
                actual.extend(redactor.finish());
                assert_eq!(actual, expected, "splits {first}/{second}");
            }
        }
    }

    #[test]
    fn a_basic_auth_stream_retains_only_credential_sized_state() {
        let mut redactor = ResponseRedactor::new(
            &secret("fake-user:fake-pass-0123"),
            &InjectMode::basic_auth(),
        );
        assert_eq!(
            redactor.forms.len(),
            3,
            "the pair, its base64, and the password"
        );
        let initial = retained(&redactor);
        let chunk = [b'f'; 8192];
        let mut emitted = 0;
        for _ in 0..256 {
            emitted += redactor.push(&chunk).len();
            assert_eq!(retained(&redactor), initial);
        }
        emitted += redactor.finish().len();
        assert_eq!(emitted, chunk.len() * 256);
    }

    /// The bodies of up to `max_len` bytes over `a` and `b`.
    fn bodies(max_len: usize) -> impl Iterator<Item = Vec<u8>> {
        (0..=max_len).flat_map(|len| {
            (0..1u32 << len).map(move |bits| {
                (0..len)
                    .map(|index| if bits & (1 << index) == 0 { b'a' } else { b'b' })
                    .collect()
            })
        })
    }

    /// Scan `body` split at `first` and `second` through `redactor`.
    fn split_scan(
        mut redactor: ResponseRedactor,
        body: &[u8],
        first: usize,
        second: usize,
    ) -> Vec<u8> {
        let mut out = redactor.push(&body[..first]);
        out.extend(redactor.push(&body[first..second]));
        out.extend(redactor.push(&body[second..]));
        out.extend(redactor.finish());
        out
    }

    /// Several forms, overlapping, nested, touching, or repeated, are each found in the original
    /// body: every chunk split gives what masking the whole body at once gives.
    #[test]
    fn every_partition_of_several_forms_matches_whole_body_masking() {
        let candidates: Vec<Vec<u8>> = bodies(3).filter(|form| !form.is_empty()).collect();
        for first_form in &candidates {
            for second_form in &candidates {
                let values = [first_form, second_form].map(|form| str::from_utf8(form).unwrap());
                for body in bodies(6) {
                    let expected = mask_in_bytes(&body, values.iter().map(|form| form.as_bytes()))
                        .unwrap_or_else(|| body.clone());
                    for first in 0..=body.len() {
                        for second in first..=body.len() {
                            let redactor =
                                ResponseRedactor::from_forms(forms(&values), Vec::new()).unwrap();
                            assert_eq!(
                                split_scan(redactor, &body, first, second),
                                expected,
                                "forms {values:?}, body {body:?}, splits {first}/{second}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Two credentials joined in one scrubber whose secrets overlap, staggered or nested, leave no
    /// fragment of either, for every chunk split and in either order.
    #[test]
    fn joined_credentials_with_overlapping_secrets_leave_no_fragment() {
        for (one, other, body, expected) in [
            ("abc123", "123xyz", "x abc123xyz y", "x [REDACTED] y"),
            ("red", "fred-blue", "a fred-blue b", "a [REDACTED] b"),
            (
                "tok-1",
                "tok-1-long",
                "<tok-1-long|tok-1>",
                "<[REDACTED]|[REDACTED]>",
            ),
        ] {
            for (first_secret, second_secret) in [(one, other), (other, one)] {
                let build = || {
                    ResponseRedactor::new(&secret(first_secret), &bearer())
                        .followed_by(ResponseRedactor::new(&secret(second_secret), &bearer()))
                };
                let body = body.as_bytes();
                for first in 0..=body.len() {
                    for second in first..=body.len() {
                        let scrubbed = split_scan(build(), body, first, second);
                        assert_eq!(
                            scrubbed,
                            expected.as_bytes(),
                            "{first_secret} then {second_secret}, splits {first}/{second}"
                        );
                    }
                }
            }
        }
    }

    /// `join` makes one scrubber of any number, masking their overlapping secrets as one stretch,
    /// and makes none of none.
    #[test]
    fn join_masks_the_secrets_of_every_scrubber_against_the_original_body() {
        assert!(ResponseRedactor::join(Vec::new()).is_none());
        let body = b"<abc123xyz|fred-blue|solo>";
        let expected = b"<[REDACTED]|[REDACTED]|[REDACTED]>";
        for first in 0..=body.len() {
            for second in first..=body.len() {
                let redactors = ["abc123", "123xyz", "red", "fred-blue", "solo"]
                    .map(|value| ResponseRedactor::new(&secret(value), &bearer()));
                let joined = ResponseRedactor::join(redactors.into()).unwrap();
                assert_eq!(
                    split_scan(joined, body, first, second),
                    expected,
                    "splits {first}/{second}"
                );
            }
        }
        let one = ResponseRedactor::new(&secret("solo"), &bearer());
        assert_eq!(
            scanned(ResponseRedactor::join(vec![one]).unwrap(), b"a solo"),
            b"a [REDACTED]"
        );
    }

    /// Joining a scrubber that has scanned bytes would lose the bytes it holds, so it panics.
    #[test]
    fn a_started_scrubber_cannot_be_joined() {
        let started = || {
            let mut redactor = ResponseRedactor::new(&secret("private-value"), &bearer());
            assert!(redactor.push(b"private").is_empty());
            redactor
        };
        let fresh = || ResponseRedactor::new(&secret("other-value"), &bearer());
        type Join = Box<dyn FnOnce() -> Option<ResponseRedactor>>;
        let cases: [(&str, Join); 4] = [
            (
                "alone",
                Box::new(move || ResponseRedactor::join(vec![started()])),
            ),
            (
                "first",
                Box::new(move || ResponseRedactor::join(vec![started(), fresh()])),
            ),
            (
                "last",
                Box::new(move || ResponseRedactor::join(vec![fresh(), started()])),
            ),
            (
                "followed_by",
                Box::new(move || Some(fresh().followed_by(started()))),
            ),
        ];
        for (case, join) in cases {
            let joined = std::panic::catch_unwind(std::panic::AssertUnwindSafe(join));
            let message = joined.expect_err("a started scrubber is refused");
            assert_eq!(
                message.downcast_ref::<&str>(),
                Some(&"scrubbers are joined before the body"),
                "{case}"
            );
        }
    }

    /// A form that spells part of the marker is matched in the original body only, so no marker the
    /// scrubber wrote is rewritten.
    #[test]
    fn a_form_that_spells_part_of_the_marker_never_rewrites_one() {
        for (values, body, expected) in [
            (&["u:RED", "RED"][..], "u:RED", "[REDACTED]"),
            (&["u:]x1", "]x1"][..], "u:]x1x1", "[REDACTED]x1"),
            (&["s", "ACTED]"][..], "s ACTED]", "[REDACTED] [REDACTED]"),
        ] {
            let body = body.as_bytes();
            for first in 0..=body.len() {
                for second in first..=body.len() {
                    let redactor = ResponseRedactor::from_forms(forms(values), Vec::new()).unwrap();
                    assert_eq!(
                        split_scan(redactor, body, first, second),
                        expected.as_bytes(),
                        "{values:?}, splits {first}/{second}"
                    );
                }
            }
        }
    }

    /// The held tail is released only by `finish`; a scrubber dropped on failure releases nothing
    /// more than `push` already returned.
    #[test]
    fn the_tail_is_held_until_a_clean_finish() {
        let mut redactor = ResponseRedactor::new(&secret("private-value"), &bearer());
        assert_eq!(redactor.push(b"hello private-val"), b"hello");
        assert_eq!(redactor.finish(), b" private-val");
    }

    fn forms(values: &[&str]) -> Vec<Zeroizing<String>> {
        values
            .iter()
            .map(|value| Zeroizing::new((*value).to_owned()))
            .collect()
    }

    /// Scan `body` whole through `redactor`.
    fn scanned(mut redactor: ResponseRedactor, body: &[u8]) -> Vec<u8> {
        let mut out = redactor.push(body);
        out.extend(redactor.finish());
        out
    }

    /// The error-only forms are scanned from status 400 up and dropped below it.
    #[test]
    fn error_forms_are_scanned_only_in_an_error_response() {
        let build = || ResponseRedactor::from_forms(forms(&["text"]), forms(&["hexed"])).unwrap();
        let body = b"text hexed";
        for (status, expected) in [
            (200, "[REDACTED] hexed".as_bytes()),
            (399, b"[REDACTED] hexed"),
            (400, b"[REDACTED] [REDACTED]"),
            (503, b"[REDACTED] [REDACTED]"),
        ] {
            let redactor = build().for_status(status).unwrap();
            assert_eq!(scanned(redactor, body), expected, "status {status}");
        }
    }

    /// A scrubber whose forms are all error-only scans nothing in a success response.
    #[test]
    fn a_scrubber_of_only_error_forms_has_nothing_for_a_success_response() {
        let redactor = ResponseRedactor::from_forms(Vec::new(), forms(&["hexed"])).unwrap();
        assert!(redactor.for_status(200).is_none());
        assert!(ResponseRedactor::from_forms(forms(&[""]), Vec::new()).is_none());
    }

    /// A scrubber that has scanned bytes keeps every form, so no held byte is lost.
    #[test]
    fn a_started_scrubber_keeps_its_error_forms() {
        let mut redactor =
            ResponseRedactor::from_forms(forms(&["text"]), forms(&["hexed"])).unwrap();
        let mut out = redactor.push(b"he");
        let mut redactor = redactor.for_status(200).unwrap();
        out.extend(redactor.push(b"xed"));
        out.extend(redactor.finish());
        assert_eq!(out, b"[REDACTED]");
    }

    /// A joined scrubber matches the forms of both against the original body, and a success
    /// response drops the error-only forms of both.
    #[test]
    fn followed_by_scans_the_forms_of_both_and_drops_their_error_forms() {
        let signed = ResponseRedactor::from_forms(forms(&["token"]), forms(&["hex"])).unwrap();
        let fixed = ResponseRedactor::from_forms(forms(&["fixed"]), forms(&["code"])).unwrap();
        let body = b"token hex fixed code";

        let success = signed.followed_by(fixed).for_status(200).unwrap();
        assert_eq!(scanned(success, body), b"[REDACTED] hex [REDACTED] code");

        let signed = ResponseRedactor::from_forms(forms(&["token"]), forms(&["hex"])).unwrap();
        let fixed = ResponseRedactor::from_forms(forms(&["fixed"]), forms(&["code"])).unwrap();
        let error = signed.followed_by(fixed).for_status(403).unwrap();
        assert_eq!(
            scanned(error, body),
            b"[REDACTED] [REDACTED] [REDACTED] [REDACTED]"
        );
    }

    /// A prefix held from an earlier chunk is released into the buffer `push` already sized for it.
    #[test]
    fn a_released_prefix_does_not_grow_the_output_buffer() {
        let mut redactor = ResponseRedactor::new(&secret("private-value"), &bearer());
        assert!(redactor.push(b"private-valu").is_empty());
        // The mismatch releases the one held byte no later match can reach, into a buffer sized
        // for that byte alone.
        let released = redactor.push(b"X");
        assert_eq!(released, b"p");
        assert_eq!(released.capacity(), 1);
    }

    /// Several scrubbers mask one header value against its original text, so two overlapping
    /// secrets leave no fragment of either, whatever their order.
    #[test]
    fn redact_header_all_masks_overlapping_secrets_of_several_scrubbers() {
        let first = ResponseRedactor::new(&secret("abc123"), &bearer());
        let second = ResponseRedactor::new(&secret("123xyz"), &bearer());
        let value = "echo abc123xyz end";
        assert_eq!(
            first.redact_header(value).as_deref(),
            Some("echo [REDACTED]xyz end")
        );
        let both = [first, second];
        assert_eq!(
            ResponseRedactor::redact_header_all(&both, value).as_deref(),
            Some("echo [REDACTED] end")
        );
        let [first, second] = both;
        assert_eq!(
            ResponseRedactor::redact_header_all(&[second, first], value).as_deref(),
            Some("echo [REDACTED] end")
        );
        assert_eq!(ResponseRedactor::redact_header_all(&[], value), None);
    }

    #[test]
    fn header_edits_and_debug_do_not_expose_the_credential() {
        let mut redactor = ResponseRedactor::new(&secret("private-value"), &bearer());
        assert_eq!(
            redactor.redact_header("echo private-value, private-value"),
            Some("echo [REDACTED], [REDACTED]".to_owned())
        );
        assert_eq!(redactor.redact_header("application/json"), None);
        assert!(redactor.push(b"private-").is_empty());
        let debug = format!("{redactor:?}");
        assert!(!debug.contains("private"));
    }
}
