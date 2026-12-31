//! Incremental response redaction with retained state bounded by the credential's size.

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::attach::{REDACTION, mask_in_str};
use crate::legs::Spelling;
use crate::rotating::RotatingToken;
use crate::{InjectMode, Secret};

/// An owned response scrubber that retains a tail between body chunks, as long as the longest
/// form it searches for less one byte, or one such tail per form when it scans them in a chain.
pub struct ResponseRedactor {
    secret: Zeroizing<String>,
    fallback: Zeroizing<Vec<usize>>,
    matched: usize,
    pending: Zeroizing<Vec<u8>>,
    /// Whether this form is scanned only in an error response, as [`Self::for_status`] decides.
    error_only: bool,
    /// Whether a header name is searched for this form, as [`Self::finds_in_header_name`] decides.
    in_names: bool,
    /// How this form is searched for between zero bytes and its bytes then, with `secret` empty,
    /// or `None` for a form searched for as written.
    wide: Option<(Wide, Zeroizing<Vec<u8>>)>,
    /// Whether this form is not searched for yet: one between zero bytes waits for the first
    /// zero byte, so a body without one is held back by the forms as written alone.
    asleep: bool,
    /// The scrubber for the credential's next wire form, fed this one's output.
    next: Option<Box<ResponseRedactor>>,
    /// Several forms scanned together instead of the single form above, which is then empty.
    joint: Option<Box<JointScan>>,
    /// The rotating token whose later reads this scrubber adds while a response streams.
    rotation: Option<Box<Rotation>>,
    /// The rotating token this scrubber searches for a form of, so it is removed once that token
    /// is no longer redacted.
    token: Option<Arc<Secret>>,
}

/// A rotating token a scrubber follows, and the token generation it last covered.
struct Rotation {
    /// Asserted unwind-safe so the public scrubber keeps `UnwindSafe` and `RefUnwindSafe`: the
    /// scrubber only reads the token's generation and its held set, and every lock on the token
    /// recovers from poisoning.
    token: std::panic::AssertUnwindSafe<Arc<RotatingToken>>,
    inject: InjectMode,
    generation: u64,
    /// The token the request carried, which its response is scanned for until it ends.
    carried: Option<Arc<Secret>>,
}

impl Rotation {
    /// The token the request carried, then every other token the followed token now redacts.
    fn wanted(&self) -> Vec<Arc<Secret>> {
        let mut secrets: Vec<Arc<Secret>> = self.carried.iter().cloned().collect();
        for secret in self.token.redactable() {
            if !secrets
                .iter()
                .any(|known| known.as_str() == secret.as_str())
            {
                secrets.push(secret);
            }
        }
        secrets
    }
}

/// A way a UTF-16 or UTF-32 body writes a form: its characters with zero bytes between them.
///
/// The zero bytes before the first character or after the last are not part of it, so one search
/// finds the form in either byte order and leaves each character around it whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wide {
    /// One zero byte between two characters, as UTF-16 writes them.
    Utf16,
    /// Three zero bytes between two characters, as UTF-32 writes them.
    Utf32,
}

impl Wide {
    /// Both, in the order a form is searched for in them.
    pub(crate) const ALL: [Self; 2] = [Self::Utf16, Self::Utf32];

    /// How many bytes one character of a form takes.
    pub(crate) fn width(self) -> usize {
        match self {
            Self::Utf16 => 2,
            Self::Utf32 => 4,
        }
    }

    /// Whether `text` is searched for with zero bytes between its characters too: it has two
    /// characters or more, each below U+0100, so a copy holds a zero byte right after its first byte.
    pub(crate) fn reads(text: &str) -> bool {
        text.chars().count() > 1 && text.chars().all(|c| matches!(u32::from(c), 1..=0xff))
    }

    /// The characters of `text`, which [`Self::reads`] accepts, with the zero bytes between them.
    pub(crate) fn encode(self, text: &str) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * self.width()));
        for (index, character) in text.chars().enumerate() {
            if index > 0 {
                bytes.extend(std::iter::repeat_n(0, self.width() - 1));
            }
            bytes.extend(u8::try_from(u32::from(character)));
        }
        bytes
    }

    /// The marker written over a form found written as `wide`, with the same zero bytes between
    /// its characters, so the text around it still reads.
    pub(crate) fn marker(wide: Option<Self>) -> Vec<u8> {
        match wide {
            Some(wide) => std::mem::take(&mut *wide.encode(REDACTION)),
            None => REDACTION.as_bytes().to_vec(),
        }
    }
}

/// One wire form and how much of it the bytes just seen match.
struct Form {
    needle: Spelling,
    /// How this form is searched for between zero bytes and its bytes then, or `None` as written.
    wide: Option<(Wide, Zeroizing<Vec<u8>>)>,
    fallback: Zeroizing<Vec<usize>>,
    matched: usize,
}

impl Form {
    fn new(needle: Spelling) -> Self {
        Self::of(needle, None)
    }

    /// The form `needle` as written, or as `wide` writes it.
    fn of(needle: Spelling, wide: Option<Wide>) -> Self {
        let wide = wide.map(|wide| (wide, wide.encode(&needle.text)));
        let bytes = match &wide {
            Some((_, bytes)) => bytes.as_slice(),
            None => needle.text.as_bytes(),
        };
        let mut fallback = Zeroizing::new(vec![0; bytes.len()]);
        for index in 1..bytes.len() {
            let mut matched = fallback[index - 1];
            while matched > 0 && !Self::alike(&needle, bytes[index], bytes[matched]) {
                matched = fallback[matched - 1];
            }
            if Self::alike(&needle, bytes[index], bytes[matched]) {
                matched += 1;
            }
            fallback[index] = matched;
        }
        Self {
            needle,
            wide,
            fallback,
            matched: 0,
        }
    }

    /// The bytes searched for.
    fn bytes(&self) -> &[u8] {
        match &self.wide {
            Some((_, bytes)) => bytes,
            None => self.needle.text.as_bytes(),
        }
    }

    /// How this form is searched for between zero bytes, or `None` as written.
    fn encoding(&self) -> Option<Wide> {
        self.wide.as_ref().map(|(wide, _)| *wide)
    }

    /// Whether the bytes `byte_at` reads are a copy of this form, with the hex digits after each
    /// `%` matching in either letter case.
    fn spelled_by(&self, byte_at: impl Fn(usize) -> u8) -> bool {
        // Between zero bytes the hex digits after a `%` sit among that many times as many bytes.
        let width = self.encoding().map_or(1, Wide::width);
        let hex = self.needle.hex_after_percent * width;
        crate::legs::is_spelled_by(self.bytes(), hex, byte_at)
    }

    /// Whether two bytes count as one while following `needle`. A form whose hex digits match in
    /// either case is followed without regard to letter case anywhere, which finds every copy
    /// and some text that is not one, so the caller checks each candidate against the form.
    fn alike(needle: &Spelling, left: u8, right: u8) -> bool {
        if needle.hex_after_percent > 0 {
            left.eq_ignore_ascii_case(&right)
        } else {
            left == right
        }
    }

    /// Advance by `byte`, and say whether a candidate copy of the form ends at it. After a
    /// candidate the match continues from its longest border, so overlapping copies all count.
    fn step(&mut self, byte: u8) -> bool {
        let needle = match &self.wide {
            Some((_, bytes)) => bytes.as_slice(),
            None => self.needle.text.as_bytes(),
        };
        while self.matched > 0 && !Self::alike(&self.needle, byte, needle[self.matched]) {
            self.matched = self.fallback[self.matched - 1];
        }
        if Self::alike(&self.needle, byte, needle[self.matched]) {
            self.matched += 1;
        }
        if self.matched == needle.len() {
            self.matched = self.fallback[self.matched - 1];
            return true;
        }
        false
    }
}

/// Several wire forms, of one credential or of every token a route keeps, scanned together over
/// the original bytes, so forms that overlap are masked under one marker, as a header value is.
///
/// It holds a fixed tail of the longest form's length less one byte, whatever matches, so a
/// partial match never changes which bytes are released.
struct JointScan {
    forms: Vec<Form>,
    /// The unreleased bytes, as received.
    pending: Zeroizing<Vec<u8>>,
    /// How many bytes were released before `pending`.
    released: u64,
    /// The longest form's length less one.
    hold: usize,
    /// Byte ranges a form covers that start in `pending`, by absolute offset, each with how its
    /// form was found written.
    covered: Vec<(u64, u64, Option<Wide>)>,
    /// Whether the forms are searched for between zero bytes too, which starts at the first zero
    /// byte, so a body without one is held back by the forms as written alone.
    wide: bool,
    /// The end of the last marker written, so a range that overlaps it writes none.
    masked_to: u64,
}

impl JointScan {
    fn new(forms: Vec<Spelling>) -> Self {
        let forms: Vec<Form> = forms.into_iter().map(Form::new).collect();
        let hold = Self::hold_for(&forms);
        Self {
            forms,
            pending: Zeroizing::new(Vec::with_capacity(hold)),
            released: 0,
            hold,
            covered: Vec::new(),
            wide: false,
            masked_to: 0,
        }
    }

    fn fresh(&self) -> bool {
        self.released == 0 && self.pending.is_empty()
    }

    /// Search for exactly `wanted` from here on: a form already followed keeps its place, and
    /// each new one is also looked for in the held tail.
    fn follow(&mut self, wanted: Vec<Spelling>) {
        let same = |left: &Spelling, right: &Spelling| left.parts() == right.parts();
        self.forms
            .retain(|form| wanted.iter().any(|kept| same(kept, &form.needle)));
        for needle in wanted {
            let known = |forms: &[Form], wide: Option<Wide>| {
                forms
                    .iter()
                    .any(|form| form.encoding() == wide && same(&form.needle, &needle))
            };
            if self.wide && Wide::reads(&needle.text) {
                for wide in Wide::ALL {
                    if !known(&self.forms, Some(wide)) {
                        self.add(Form::of(Self::copy_of(&needle), Some(wide)));
                    }
                }
            }
            if !known(&self.forms, None) {
                self.add(Form::new(needle));
            }
        }
        self.hold = Self::hold_for(&self.forms);
    }

    /// Another [`Spelling`] of the same text, for the same form between zero bytes.
    fn copy_of(needle: &Spelling) -> Spelling {
        Spelling {
            text: needle.text.clone(),
            hex_after_percent: needle.hex_after_percent,
        }
    }

    /// Search for `form` too from here on, and in the held tail.
    fn add(&mut self, mut form: Form) {
        let length = form.bytes().len();
        for (index, &byte) in self.pending.iter().enumerate() {
            if !form.step(byte) {
                continue;
            }
            let (start, end) = (index + 1 - length, index + 1);
            if form.spelled_by(|index| self.pending[start + index]) {
                let offset = self.released;
                self.covered
                    .push((offset + start as u64, offset + end as u64, form.encoding()));
            }
        }
        self.forms.push(form);
    }

    /// Search for each form between zero bytes too from here on, and in the held tail, which
    /// holds the byte before the first zero byte for every form of two characters or more.
    fn widen(&mut self) {
        self.wide = true;
        for index in 0..self.forms.len() {
            if self.forms[index].wide.is_some() || !Wide::reads(&self.forms[index].needle.text) {
                continue;
            }
            for wide in Wide::ALL {
                let needle = Self::copy_of(&self.forms[index].needle);
                self.add(Form::of(needle, Some(wide)));
            }
        }
        self.hold = Self::hold_for(&self.forms);
    }

    /// The tail held for `forms`: the longest one's length less one byte, and none without a form.
    fn hold_for(forms: &[Form]) -> usize {
        let longest = forms.iter().map(|form| form.bytes().len()).max();
        longest.unwrap_or(1) - 1
    }

    /// Scan `chunk`, then release all but the fixed tail.
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if !self.wide && chunk.contains(&0) {
            self.widen();
        }
        let start = self.released + self.pending.len() as u64;
        for (offset, &byte) in chunk.iter().enumerate() {
            let end = start + offset as u64 + 1;
            for form in &mut self.forms {
                let length = form.bytes().len();
                // The candidate's bytes are the held tail then the chunk up to this byte.
                let byte_at = |index: usize| {
                    let index = self.pending.len() + offset + 1 - length + index;
                    self.pending
                        .get(index)
                        .copied()
                        .unwrap_or_else(|| chunk[index - self.pending.len()])
                };
                if !form.step(byte) {
                    continue;
                }
                if form.spelled_by(byte_at) {
                    self.covered
                        .push((end - length as u64, end, form.encoding()));
                }
            }
        }
        let total = self.pending.len() + chunk.len();
        self.release(chunk, total.saturating_sub(self.hold))
    }

    /// Release everything held, at clean body completion.
    fn finish(&mut self) -> Vec<u8> {
        let all = self.pending.len();
        self.release(&[], all)
    }

    /// Write the first `count` bytes of `pending` then `chunk`, with one marker per covered stretch,
    /// and keep the rest as the new tail.
    fn release(&mut self, chunk: &[u8], count: usize) -> Vec<u8> {
        let byte_at = |pending: &[u8], index: usize| {
            pending
                .get(index)
                .copied()
                .unwrap_or_else(|| chunk[index - pending.len()])
        };
        self.covered.sort_unstable();
        let mut output = Vec::with_capacity(count + REDACTION.len());
        let mut next_range = 0;
        for index in 0..count {
            let at = self.released + index as u64;
            while let Some(&(range_start, range_end, wide)) = self.covered.get(next_range)
                && range_start <= at
            {
                if range_start < self.masked_to {
                    self.masked_to = self.masked_to.max(range_end);
                } else {
                    output.extend_from_slice(&Wide::marker(wide));
                    self.masked_to = range_end;
                }
                next_range += 1;
            }
            if at >= self.masked_to {
                output.push(byte_at(&self.pending, index));
            }
        }
        self.covered.drain(..next_range);
        let total = self.pending.len() + chunk.len();
        let mut tail = Zeroizing::new(Vec::with_capacity(self.hold));
        tail.extend((count..total).map(|index| byte_at(&self.pending, index)));
        self.pending = tail;
        self.released += count as u64;
        output
    }
}

impl ResponseRedactor {
    /// Build one scrubber per wire form of `secret` under `inject`, each feeding the next, or one
    /// that scans them together when the placement asks for it.
    pub(crate) fn new(secret: &Secret, inject: &InjectMode) -> Self {
        if crate::legs::scans_forms_together(inject) {
            return Self::joint(crate::legs::spellings(inject, secret.as_str()));
        }
        let nodes = crate::legs::wire_forms(inject, secret.as_str())
            .into_iter()
            .flat_map(|form| Self::in_each_encoding(form.text, false, form.in_names));
        Self::link(nodes.collect()).expect("a credential always has its literal form")
    }

    /// Chain the scrubbers for each of `secrets` under `inject`, in order, or `None` without one.
    fn for_credentials(secrets: &[Arc<Secret>], inject: &InjectMode) -> Option<Self> {
        let nodes = secrets
            .iter()
            .flat_map(|secret| {
                let mut nodes = Self::unlink(Self::new(secret, inject));
                for node in &mut nodes {
                    node.token = Some(Arc::clone(secret));
                }
                nodes
            })
            .collect();
        Self::link(nodes)
    }

    /// One scrubber that scans every one of `forms` together, and passes every byte on when
    /// there is none. No form is empty: a credential is never empty, and neither is an encoding
    /// of it.
    fn joint(forms: Vec<Spelling>) -> Self {
        Self {
            secret: Zeroizing::new(String::new()),
            fallback: Zeroizing::new(Vec::new()),
            matched: 0,
            pending: Zeroizing::new(Vec::new()),
            error_only: false,
            in_names: true,
            wide: None,
            asleep: false,
            next: None,
            joint: Some(Box::new(JointScan::new(forms))),
            rotation: None,
            token: None,
        }
    }

    /// Scan for `attached` and every token `token` still redacts, and for each token it reads
    /// later while the response streams, also when it has no token to scan for yet.
    pub(crate) fn rotating(
        token: &Arc<RotatingToken>,
        inject: &InjectMode,
        attached: Option<&Arc<Secret>>,
    ) -> Self {
        // The generation is read before the tokens, so a read between the two is followed again.
        let rotation = Rotation {
            token: std::panic::AssertUnwindSafe(Arc::clone(token)),
            inject: inject.clone(),
            generation: token.generation(),
            carried: attached.cloned(),
        };
        let secrets = rotation.wanted();
        let mut redactor = if crate::legs::scans_tokens_together(inject) {
            Self::joint(Self::spellings_of(&secrets, inject))
        } else {
            // A first scrubber with no form, so the scrubbers of every token can be removed.
            let mut nodes = vec![Self::joint(Vec::new())];
            if let Some(chain) = Self::for_credentials(&secrets, inject) {
                nodes.extend(Self::unlink(chain));
            }
            Self::link(nodes).expect("the first scrubber is there")
        };
        redactor.rotation = Some(Box::new(rotation));
        redactor
    }

    /// Every spelling of every one of `secrets` under `inject`, in order.
    fn spellings_of(secrets: &[Arc<Secret>], inject: &InjectMode) -> Vec<Spelling> {
        secrets
            .iter()
            .flat_map(|secret| crate::legs::spellings(inject, secret.as_str()))
            .collect()
    }

    /// After the followed token was read again, stop scanning for each token it no longer redacts
    /// and scan for each new one, returning the bytes a chain released.
    ///
    /// The token the request carried stays. Every byte still held is scanned for every token
    /// kept: one joint scan looks through its tail for each new form, and in a chain a removed
    /// scrubber's held bytes pass through the scrubbers after it.
    fn follow_rotation(&mut self) -> Vec<u8> {
        let Some(rotation) = self.rotation.as_mut() else {
            return Vec::new();
        };
        let generation = rotation.token.generation();
        if generation == rotation.generation {
            return Vec::new();
        }
        rotation.generation = generation;
        let inject = rotation.inject.clone();
        let wanted = rotation.wanted();
        if crate::legs::scans_tokens_together(&inject) {
            if let Some(joint) = &mut self.joint {
                joint.follow(Self::spellings_of(&wanted, &inject));
            }
            return Vec::new();
        }
        // The new scrubbers go on first, at the end of the chain, so the bytes a removed scrubber
        // held pass through them too.
        let mut nodes = self
            .next
            .take()
            .map(|rest| Self::unlink(*rest))
            .unwrap_or_default();
        // A token is known by its own scrubbers: one that equals another token's base64 or
        // password form still gets a scrubber for each of its forms.
        let scanned = |nodes: &[Self], secret: &str| {
            nodes
                .iter()
                .filter_map(|node| node.token.as_ref())
                .any(|token| token.as_str() == secret)
        };
        let added: Vec<Arc<Secret>> = wanted
            .iter()
            .filter(|secret| !scanned(&nodes, secret.as_str()))
            .cloned()
            .collect();
        if let Some(added) = Self::for_credentials(&added, &inject) {
            nodes.extend(Self::unlink(added));
        }
        let mut released = Vec::new();
        // Later scrubbers hold earlier bytes, so the chain is walked from its end: each removed
        // scrubber's bytes then reach the kept ones after it in stream order.
        let mut kept: Option<Box<Self>> = None;
        for mut node in nodes.into_iter().rev() {
            let dropped = node.token.as_ref().is_some_and(|token| {
                !wanted
                    .iter()
                    .any(|secret| secret.as_str() == token.as_str())
            });
            if !dropped {
                node.next = kept;
                kept = Some(Box::new(node));
                continue;
            }
            let held = Zeroizing::new(node.finish());
            match &mut kept {
                Some(later) => released.extend(later.push(&held)),
                None => released.extend_from_slice(&held),
            }
        }
        self.next = kept;
        released
    }

    /// Chain the non-empty `forms`, then the non-empty `error_forms`, or `None` without a form.
    pub(crate) fn from_forms(
        forms: Vec<Zeroizing<String>>,
        error_forms: Vec<Zeroizing<String>>,
    ) -> Option<Self> {
        let tagged = forms
            .into_iter()
            .map(|form| (form, false))
            .chain(error_forms.into_iter().map(|form| (form, true)))
            .filter(|(form, _)| !form.is_empty())
            .flat_map(|(form, error_only)| Self::in_each_encoding(form, error_only, true));
        Self::link(tagged.collect())
    }

    /// Scan for `later`'s forms after this scrubber's own.
    pub(crate) fn followed_by(self, later: Self) -> Self {
        let mut nodes = Self::unlink(self);
        nodes.extend(Self::unlink(later));
        Self::link(nodes).expect("both chains hold a scrubber")
    }

    /// Keep the error-only forms for an error `status` (400 or above), and drop them otherwise.
    ///
    /// Returns `None` when no form is left. Call it before the first body chunk: a scrubber that
    /// has already scanned bytes is returned whole.
    pub fn for_status(self, status: u16) -> Option<Self> {
        let fresh = std::iter::successors(Some(&self), |redactor| redactor.next.as_deref()).all(
            |redactor| {
                redactor.matched == 0
                    && redactor.pending.is_empty()
                    && redactor.joint.as_ref().is_none_or(|joint| joint.fresh())
            },
        );
        if status >= 400 || !fresh {
            return Some(self);
        }
        let mut nodes = Self::unlink(self);
        nodes.retain(|node| !node.error_only);
        Self::link(nodes)
    }

    /// Split a chain into its scrubbers, in scan order.
    fn unlink(self) -> Vec<Self> {
        let mut nodes = Vec::new();
        let mut current = Some(self);
        while let Some(mut node) = current {
            current = node.next.take().map(|next| *next);
            nodes.push(node);
        }
        nodes
    }

    /// Join scrubbers into one chain in the given scan order, or `None` when there are none.
    fn link(nodes: Vec<Self>) -> Option<Self> {
        nodes.into_iter().rev().fold(None, |next, mut node| {
            node.next = next.map(Box::new);
            Some(node)
        })
    }

    /// The scrubber for `form` as written, then one for it as each [`Wide`] writes it, which wait
    /// for a zero byte: the scrubber before them then still holds the byte before it.
    fn in_each_encoding(form: Zeroizing<String>, error_only: bool, in_names: bool) -> Vec<Self> {
        let mut nodes = Vec::with_capacity(1 + Wide::ALL.len());
        let wide = Wide::reads(&form).then(|| Wide::ALL.map(|wide| (wide, wide.encode(&form))));
        nodes.push(Self::for_form(form, error_only, in_names, None));
        for (wide, bytes) in wide.into_iter().flatten() {
            // A header holds no zero byte, so its names are not searched for this form.
            let mut node = Self::for_bytes(&bytes, error_only, false);
            node.wide = Some((wide, bytes));
            node.asleep = true;
            nodes.push(node);
        }
        nodes
    }

    fn for_form(
        secret: Zeroizing<String>,
        error_only: bool,
        in_names: bool,
        next: Option<Box<Self>>,
    ) -> Self {
        let mut node = Self::for_bytes(secret.as_bytes(), error_only, in_names);
        node.secret = secret;
        node.next = next;
        node
    }

    /// A scrubber that searches for `needle`, which the caller stores as `secret` or `wide`.
    fn for_bytes(needle: &[u8], error_only: bool, in_names: bool) -> Self {
        let mut fallback = Zeroizing::new(vec![0; needle.len()]);
        for index in 1..needle.len() {
            let mut matched = fallback[index - 1];
            while matched > 0 && needle[index] != needle[matched] {
                matched = fallback[matched - 1];
            }
            if needle[index] == needle[matched] {
                matched += 1;
            }
            fallback[index] = matched;
        }
        Self {
            pending: Zeroizing::new(Vec::with_capacity(needle.len() - 1)),
            secret: Zeroizing::new(String::new()),
            fallback,
            matched: 0,
            error_only,
            in_names,
            wide: None,
            asleep: false,
            next: None,
            joint: None,
            rotation: None,
            token: None,
        }
    }

    /// Replace secret occurrences in one header value, returning `None` when it needs no edit.
    pub fn redact_header(&self, value: &str) -> Option<String> {
        Self::redact_header_all(std::slice::from_ref(self), value)
    }

    /// Mask every wire form of every scrubber in `redactors` in one header value at once, returning
    /// `None` when it needs no edit.
    pub fn redact_header_all(redactors: &[Self], value: &str) -> Option<String> {
        // A header is masked before the first body chunk, so a token read since the request is
        // listed here rather than by `follow_rotation`.
        let read_since: Vec<Spelling> = redactors.iter().flat_map(Self::followed_forms).collect();
        let forms = redactors.iter().flat_map(Self::forms);
        mask_in_str(value, forms.chain(read_since.iter().map(Spelling::parts)))
    }

    /// The wire forms of every token that a rotating token this chain follows now redacts.
    fn followed_forms(&self) -> Vec<Spelling> {
        std::iter::successors(Some(self), |redactor| redactor.next.as_deref())
            .filter_map(|redactor| redactor.rotation.as_deref())
            .flat_map(|rotation| {
                let redacted = rotation.token.redactable();
                redacted
                    .iter()
                    .flat_map(|secret| crate::legs::spellings(&rotation.inject, secret.as_str()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The forms a header name is searched for on behalf of each rotating token this chain
    /// follows: every form of the token the request carried and of each token kept now.
    fn followed_name_forms(&self) -> Vec<Zeroizing<String>> {
        std::iter::successors(Some(self), |redactor| redactor.next.as_deref())
            .filter_map(|redactor| redactor.rotation.as_deref())
            .flat_map(|rotation| {
                let together = crate::legs::scans_tokens_together(&rotation.inject);
                let wanted = rotation.wanted();
                wanted
                    .iter()
                    .flat_map(|secret| -> Vec<Zeroizing<String>> {
                        if together {
                            crate::legs::spellings(&rotation.inject, secret.as_str())
                                .into_iter()
                                .map(|spelling| spelling.text)
                                .collect()
                        } else {
                            crate::legs::wire_forms(&rotation.inject, secret.as_str())
                                .into_iter()
                                .filter(|form| form.in_names)
                                .map(|form| form.text)
                                .collect()
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Whether a header `name` holds a whole wire form of any scrubber in `redactors`, ignoring
    /// ASCII case and counting the error-only forms [`Self::for_status`] would drop, but not the
    /// password of a `basic_auth` pair whose user name is not empty. Every spelling of a
    /// `query_param` credential that the values and the body are scanned for counts. A rotating
    /// token adds the tokens it keeps when this is called to those the scrubber was made with,
    /// which the header values are replaced for.
    pub fn finds_in_header_name(redactors: &[Self], name: &str) -> bool {
        // A header is checked before the first body chunk, so the tokens a rotating token keeps
        // are listed here rather than by `follow_rotation`. They are added to the scrubber's own
        // forms, so a name is never checked for fewer tokens than a header value is.
        let followed: Vec<Zeroizing<String>> = redactors
            .iter()
            .flat_map(Self::followed_name_forms)
            .collect();
        // Compare in place, so no case-folded copy of a credential is made. An empty form is
        // skipped: it would match every name, and `windows` refuses a width of zero. A scrubber
        // that scans several forms together keeps them apart from its own, which is then empty.
        let fixed_forms = redactors.iter().flat_map(|redactor| {
            std::iter::successors(Some(redactor), |node| node.next.as_deref())
                .filter(|node| node.in_names)
                .flat_map(|node| {
                    let joint = node.joint.as_deref().map(|joint| joint.forms.as_slice());
                    let single = joint.is_none().then(|| node.secret.as_str());
                    joint
                        .unwrap_or_default()
                        .iter()
                        .map(|form| form.needle.text.as_str())
                        .chain(single)
                })
                .filter(|form| !form.is_empty())
        });
        let mut name_forms = fixed_forms.chain(followed.iter().map(|form| form.as_str()));
        name_forms.any(|form| {
            name.as_bytes()
                .windows(form.len())
                .any(|window| window.eq_ignore_ascii_case(form.as_bytes()))
        })
    }

    /// The wire forms this scrubber and the ones it feeds search for, each with how many bytes
    /// after each of its `%` match in either letter case.
    fn forms(&self) -> impl Iterator<Item = (&str, usize)> {
        std::iter::successors(Some(self), |redactor| redactor.next.as_deref()).flat_map(
            |redactor| {
                let joint = redactor
                    .joint
                    .as_deref()
                    .map(|joint| joint.forms.as_slice());
                let single = joint.is_none().then(|| (redactor.secret.as_str(), 0));
                joint
                    .unwrap_or_default()
                    .iter()
                    .map(|form| form.needle.parts())
                    .chain(single)
            },
        )
    }

    /// Consume a body chunk and return safe bytes, with allocation bounded by the chunk and credential sizes.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut output = self.follow_rotation();
        if output.is_empty() {
            return self.scan(chunk);
        }
        output.extend(self.scan(chunk));
        output
    }

    /// Scan `chunk` for this scrubber's forms and pass what it releases to the scrubbers it feeds.
    fn scan(&mut self, chunk: &[u8]) -> Vec<u8> {
        // Each scrubber after this one starts before it gets the byte before this zero byte,
        // which a scrubber before it still holds.
        if chunk.contains(&0) {
            self.asleep = false;
            let mut later = self.next.as_deref_mut();
            while let Some(node) = later {
                node.asleep = false;
                later = node.next.as_deref_mut();
            }
        }
        if self.asleep {
            return match &mut self.next {
                Some(next) => next.push(chunk),
                None => chunk.to_vec(),
            };
        }
        if let Some(joint) = &mut self.joint {
            let output = joint.push(chunk);
            return match &mut self.next {
                Some(next) => next.push(&Zeroizing::new(output)),
                None => output,
            };
        }
        let needle = match &self.wide {
            Some((_, bytes)) => bytes.as_slice(),
            None => self.secret.as_bytes(),
        };
        let marker = Wide::marker(self.wide.as_ref().map(|(wide, _)| *wide));
        let mut output = Vec::with_capacity(self.pending.len() + self.matched + chunk.len());
        output.extend_from_slice(&self.pending);
        self.pending.clear();
        for &byte in chunk {
            while self.matched > 0 && byte != needle[self.matched] {
                let retained = self.fallback[self.matched - 1];
                output.extend_from_slice(&needle[..self.matched - retained]);
                self.matched = retained;
            }
            if byte == needle[self.matched] {
                self.matched += 1;
                if self.matched == needle.len() {
                    output.extend_from_slice(&marker);
                    self.matched = 0;
                }
            } else {
                output.push(byte);
            }
        }
        // Pad the held prefix to a fixed tail so partial matches do not change release boundaries.
        let retained = (needle.len() - 1 - self.matched).min(output.len());
        let ready = output.len() - retained;
        self.pending.extend_from_slice(&output[ready..]);
        output.truncate(ready);
        match &mut self.next {
            // A later form can still sit in this output, so the copy is wiped when dropped. Best effort:
            // a form shorter than the marker can grow `output` and release an unwiped allocation.
            Some(next) => next.push(&Zeroizing::new(output)),
            None => output,
        }
    }

    /// Release the retained tail at clean body completion; drop the scrubber instead on failure.
    pub fn finish(mut self) -> Vec<u8> {
        let mut released = self.follow_rotation();
        let output = match &mut self.joint {
            Some(joint) => joint.finish(),
            None => {
                let needle = match &self.wide {
                    Some((_, bytes)) => bytes.as_slice(),
                    None => self.secret.as_bytes(),
                };
                let mut output = Vec::with_capacity(self.pending.len() + self.matched);
                output.extend_from_slice(&self.pending);
                output.extend_from_slice(&needle[..self.matched]);
                output
            }
        };
        match self.next {
            Some(mut next) => {
                released.extend(next.push(&Zeroizing::new(output)));
                released.extend(next.finish());
            }
            None if released.is_empty() => released = output,
            // The bytes can still hold a token of a scrubber that follows this one's chain.
            None => released.extend_from_slice(&Zeroizing::new(output)),
        }
        released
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

    /// `text` in `charset`, as a server that answers in that encoding writes it.
    fn in_wide(charset: &str, text: &str) -> Vec<u8> {
        let units = text.chars().map(u32::from);
        match charset {
            "utf-16le" => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            "utf-16be" => text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
            "utf-32le" => units.flat_map(u32::to_le_bytes).collect(),
            "utf-32be" => units.flat_map(u32::to_be_bytes).collect(),
            other => panic!("no such fixture charset: {other}"),
        }
    }

    /// The encodings that write an ASCII character as its byte beside zero bytes.
    const WIDE: [&str; 4] = ["utf-16le", "utf-16be", "utf-32le", "utf-32be"];

    /// `body` scrubbed in three chunks split at `first` and `second`.
    fn streamed(
        mut redactor: ResponseRedactor,
        body: &[u8],
        first: usize,
        second: usize,
    ) -> Vec<u8> {
        let mut output = redactor.push(&body[..first]);
        output.extend(redactor.push(&body[first..second]));
        output.extend(redactor.push(&body[second..]));
        output.extend(redactor.finish());
        output
    }

    /// A credential written with zero bytes between its characters is replaced in each encoding,
    /// with or without a byte-order mark, whole and across every chunk split, and the marker is
    /// written in the same encoding so the text around it still reads.
    #[test]
    fn a_credential_between_zero_bytes_is_replaced_in_each_encoding() {
        let secret = secret("fake-key-0123");
        for wide in WIDE {
            for mark in ["", "\u{feff}"] {
                let body = in_wide(
                    wide,
                    &format!("{mark}{{\"echo\":\"Bearer fake-key-0123\"}}\n"),
                );
                let expected =
                    in_wide(wide, &format!("{mark}{{\"echo\":\"Bearer [REDACTED]\"}}\n"));
                assert_eq!(whole_body(&secret, &bearer(), &body), expected, "{wide}");
                for first in 0..=body.len() {
                    for second in [first, body.len()] {
                        let redactor = ResponseRedactor::new(&secret, &bearer());
                        assert_eq!(
                            streamed(redactor, &body, first, second),
                            expected,
                            "{wide} {mark:?} split at {first}/{second}"
                        );
                    }
                }
            }
        }
    }

    /// A body of text and zero bytes is scrubbed alike whole and in every three chunks, for a
    /// header credential, for a query one, whose forms are scanned together, and for a
    /// `basic_auth` pair, whose forms are scanned one after another.
    #[test]
    fn every_partition_of_a_body_with_zero_bytes_matches_whole_body_redaction() {
        let query = InjectMode::query_param("key").unwrap();
        let values = ["a", "ab", "ba", "aa", "aab", "aba"];
        let pairs = ["a:b", "ab:a", ":ab"];
        for (inject, values) in [
            (bearer(), &values[..]),
            (query, &values),
            (InjectMode::basic_auth(), &pairs),
        ] {
            for value in values {
                let secret = secret(value);
                for body_len in 0..=6 {
                    for digits in 0..3_usize.pow(body_len) {
                        let body: Vec<u8> = (0..body_len)
                            .map(|index| [b'a', b'b', 0][digits / 3_usize.pow(index) % 3])
                            // A pair's forms are found in text that holds its `:` too.
                            .map(|byte| match (value.contains(':'), byte) {
                                (true, b'b') if digits % 2 == 0 => b':',
                                _ => byte,
                            })
                            .collect();
                        let expected = whole_body(&secret, &inject, &body);
                        for first in 0..=body.len() {
                            for second in first..=body.len() {
                                let redactor = ResponseRedactor::new(&secret, &inject);
                                assert_eq!(
                                    streamed(redactor, &body, first, second),
                                    expected,
                                    "secret {value:?}, body {body:?}, splits {first}/{second}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// A stretch that a form as written and a form between zero bytes both cover is replaced by
    /// one marker, written as the form that starts first is.
    #[test]
    fn a_stretch_two_forms_cover_takes_the_marker_of_the_first() {
        let secret = secret("aa");
        let inject = InjectMode::query_param("key").unwrap();
        for (body, expected) in [
            (&b"aa\0a."[..], &b"[REDACTED]."[..]),
            (b"a\0aa.", b"[\0R\0E\0D\0A\0C\0T\0E\0D\0]."),
        ] {
            assert_eq!(whole_body(&secret, &inject, body), expected);
            for first in 0..=body.len() {
                let redactor = ResponseRedactor::new(&secret, &inject);
                assert_eq!(streamed(redactor, body, first, body.len()), expected);
            }
        }
    }

    /// A stream with no zero byte is held back by the credential's length less one byte, as
    /// before; from its first zero byte it is held back by the longer forms too.
    #[test]
    fn only_a_stream_with_a_zero_byte_is_held_back_for_the_longer_forms() {
        let value = "fake-key-0123";
        let query = InjectMode::query_param("key").unwrap();
        // One tail per form in a chain, and the longest form's tail when they are scanned together.
        let chained = (value.len() - 1) + (2 * value.len() - 2) + (4 * value.len() - 4);
        let together = 4 * value.len() - 4;
        for (inject, wider) in [(bearer(), chained), (query, together)] {
            let mut redactor = ResponseRedactor::new(&secret(value), &inject);
            let mut received = 0;
            let mut released = 0;
            for _ in 0..8 {
                received += 100;
                released += redactor.push(&[b'x'; 100]).len();
                assert_eq!(received - released, value.len() - 1, "text alone");
            }
            for chunk in [&[0_u8][..], &[b'x'; 300], &[b'x'; 300]] {
                received += chunk.len();
                released += redactor.push(chunk).len();
                if chunk.len() > 1 {
                    assert_eq!(received - released, wider, "after a zero byte");
                }
            }
            released += redactor.finish().len();
            assert_eq!(received, released);
        }
    }

    /// A query credential echoed percent-encoded with zero bytes between its characters is
    /// replaced with its hex digits in either letter case, and text that differs elsewhere stays.
    #[test]
    fn a_percent_encoded_query_credential_between_zero_bytes_is_replaced() {
        let secret = secret("fake+key/0123");
        let inject = InjectMode::query_param("key").unwrap();
        for wide in WIDE {
            let body = in_wide(
                wide,
                "a=fake%2Bkey%2f0123&b=FAKE%2Bkey%2F0123&c=fake+key/0123.",
            );
            let expected = in_wide(wide, "a=[REDACTED]&b=FAKE%2Bkey%2F0123&c=[REDACTED].");
            assert_eq!(whole_body(&secret, &inject, &body), expected, "{wide}");
            for first in 0..=body.len() {
                let redactor = ResponseRedactor::new(&secret, &inject);
                let second = body.len();
                assert_eq!(
                    streamed(redactor, &body, first, second),
                    expected,
                    "{wide} {first}"
                );
            }
        }
    }

    /// Each form of a `basic_auth` pair, and each form of a signed route's credentials, is
    /// replaced between zero bytes too; the forms kept for an error response only in that one.
    #[test]
    fn every_form_of_a_chain_is_replaced_between_zero_bytes() {
        let pair = secret("fake-user:fake-pass");
        for wide in WIDE {
            let body = in_wide(
                wide,
                "pair fake-user:fake-pass b64 ZmFrZS11c2VyOmZha2UtcGFzcw== pw fake-pass.",
            );
            let expected = in_wide(wide, "pair [REDACTED] b64 [REDACTED] pw [REDACTED].");
            let redactor = ResponseRedactor::new(&pair, &InjectMode::BasicAuth);
            assert_eq!(streamed(redactor, &body, 7, 60), expected, "{wide}");
            assert_eq!(
                whole_body(&pair, &InjectMode::BasicAuth, &body),
                expected,
                "{wide}"
            );

            let signed = |status| {
                let form = |text: &str| Zeroizing::new(text.to_owned());
                ResponseRedactor::from_forms(vec![form("fake-key")], vec![form("fake%2Fkey")])
                    .unwrap()
                    .for_status(status)
                    .unwrap()
            };
            let body = in_wide(wide, "key fake-key encoded fake%2Fkey.");
            let error = in_wide(wide, "key [REDACTED] encoded [REDACTED].");
            let success = in_wide(wide, "key [REDACTED] encoded fake%2Fkey.");
            assert_eq!(streamed(signed(403), &body, 3, 30), error, "{wide}");
            assert_eq!(streamed(signed(200), &body, 3, 30), success, "{wide}");
        }
    }

    /// A form with a character at or above U+0100 is searched for as written only: its copy in
    /// UTF-16 need not hold a zero byte, which is what starts the search. So is a form of one
    /// character, which is the same bytes with zero bytes between its characters.
    #[test]
    fn a_form_with_a_character_above_latin_1_is_searched_for_as_written_only() {
        let scrubbers = |value: &str| {
            let redactor = ResponseRedactor::new(&secret(value), &bearer());
            std::iter::successors(Some(&redactor), |form| form.next.as_deref()).count()
        };
        assert_eq!(scrubbers("fake-\u{4e2d}-key"), 1);
        assert_eq!(scrubbers("f"), 1);
        assert_eq!(scrubbers("fake-\u{e9}-key"), 3);
        // Neither the form nor the text left when that character is taken out of it is replaced.
        let body = in_wide("utf-16le", "echo fake-\u{4e2d}-key and fake--key.");
        let redactor = ResponseRedactor::new(&secret("fake-\u{4e2d}-key"), &bearer());
        assert_eq!(streamed(redactor, &body, 4, 9), body);
        assert_eq!(
            whole_body(&secret("fake-\u{4e2d}-key"), &bearer(), &body),
            body
        );
        let body = in_wide("utf-16le", "echo fake-\u{e9}-key.");
        let redactor = ResponseRedactor::new(&secret("fake-\u{e9}-key"), &bearer());
        assert_eq!(
            streamed(redactor, &body, 4, 9),
            in_wide("utf-16le", "echo [REDACTED].")
        );
    }

    #[test]
    fn every_partition_matches_whole_body_greedy_redaction() {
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

    #[test]
    fn a_long_stream_retains_only_credential_sized_state() {
        let secret = secret(&format!("{}B", "A".repeat(127)));
        let mut redactor = ResponseRedactor::new(&secret, &bearer());
        let secret_capacity = redactor.secret.capacity();
        let fallback_capacity = redactor.fallback.capacity();
        let pending_capacity = redactor.pending.capacity();
        let chunk = [b'A'; 8192];
        let mut emitted = 0;
        for _ in 0..4096 {
            let output = redactor.push(&chunk);
            assert!(output.iter().all(|byte| *byte == b'A'));
            emitted += output.len();
            assert!(redactor.matched < secret.as_str().len());
            assert!(redactor.pending.len() + redactor.matched < secret.as_str().len());
            assert_eq!(redactor.secret.capacity(), secret_capacity);
            assert_eq!(redactor.fallback.capacity(), fallback_capacity);
            assert_eq!(redactor.pending.capacity(), pending_capacity);
        }
        emitted += redactor.finish().len();
        assert_eq!(emitted, chunk.len() * 4096);
    }

    /// A `QueryParam` secret echoed percent-encoded is redacted whole and across every chunk split,
    /// in either hex case an upstream may emit for the URL it echoes.
    #[test]
    fn a_percent_encoded_query_param_secret_redacts_whole_and_across_chunks() {
        let secret = secret("q+secret/with=chars");
        let inject = InjectMode::query_param("api_key").unwrap();
        let body = b"upper: q%2Bsecret%2Fwith%3Dchars lower: q%2bsecret%2fwith%3dchars";
        let expected = b"upper: [REDACTED] lower: [REDACTED]";
        assert_eq!(whole_body(&secret, &inject, body), expected);
        for split in 0..=body.len() {
            let mut redactor = ResponseRedactor::new(&secret, &inject);
            let mut actual = redactor.push(&body[..split]);
            actual.extend(redactor.push(&body[split..]));
            actual.extend(redactor.finish());
            assert_eq!(actual, expected, "split {split}");
        }
    }

    /// A `QueryParam` secret echoed with each encoding the gateway knows, uppercase hex, lowercase
    /// hex, and `+` for a space, is redacted whole and across every chunk split.
    #[test]
    fn each_encoded_spelling_of_a_query_param_secret_redacts_across_chunks() {
        let secret = secret("pass word+1/x");
        let inject = InjectMode::query_param("api_key").unwrap();
        for (spelling, echoed) in [
            ("uppercase", "pass%20word%2B1%2Fx"),
            ("lowercase", "pass%20word%2b1%2fx"),
            ("plus for a space", "pass+word%2B1%2Fx"),
            ("plus for a space, lowercase", "pass+word%2b1%2fx"),
        ] {
            let body = format!("echo {echoed} end");
            assert_eq!(
                whole_body(&secret, &inject, body.as_bytes()),
                b"echo [REDACTED] end",
                "{spelling}"
            );
            for split in 0..=body.len() {
                let mut redactor = ResponseRedactor::new(&secret, &inject);
                let mut actual = redactor.push(&body.as_bytes()[..split]);
                actual.extend(redactor.push(&body.as_bytes()[split..]));
                actual.extend(redactor.finish());
                assert_eq!(actual, b"echo [REDACTED] end", "{spelling}, split {split}");
            }
        }
    }

    /// A `QueryParam` secret's literal and encoded spellings that overlap in one body are hidden
    /// under one marker, whole and at every chunk split, as in a header value: no part of either
    /// spelling survives.
    #[test]
    fn overlapping_query_param_spellings_leave_no_part_visible() {
        let inject = InjectMode::query_param("api_key").unwrap();
        for (value, body, expected) in [
            // `b+a+b` (a space as `+`) ends where the literal `b a b` starts.
            ("b a b", "x b+a+b a b y", "x [REDACTED] y"),
            // The literal ends where `b%20a%20b` starts.
            ("b a b", "x b a b%20a%20b y", "x [REDACTED] y"),
            // Uppercase and lowercase hex overlapping each other and the literal.
            ("a/a", "a/a%2Fa%2fa end", "[REDACTED] end"),
            // Apart, each spelling keeps a marker of its own.
            (
                "b a b",
                "b a b, b+a+b, b%20a%20b",
                "[REDACTED], [REDACTED], [REDACTED]",
            ),
        ] {
            let secret = secret(value);
            assert_eq!(
                ResponseRedactor::new(&secret, &inject)
                    .redact_header(body)
                    .as_deref(),
                Some(expected),
                "header, {body:?}"
            );
            assert_eq!(
                String::from_utf8(whole_body(&secret, &inject, body.as_bytes())).unwrap(),
                expected,
                "whole body, {body:?}"
            );
            for split in 0..=body.len() {
                let mut redactor = ResponseRedactor::new(&secret, &inject);
                let mut actual = redactor.push(&body.as_bytes()[..split]);
                actual.extend(redactor.push(&body.as_bytes()[split..]));
                actual.extend(redactor.finish());
                assert_eq!(
                    String::from_utf8(actual).unwrap(),
                    expected,
                    "{body:?}, split {split}"
                );
            }
            let mut redactor = ResponseRedactor::new(&secret, &inject);
            let mut actual = Vec::new();
            for byte in body.as_bytes() {
                actual.extend(redactor.push(std::slice::from_ref(byte)));
            }
            actual.extend(redactor.finish());
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                expected,
                "{body:?}, byte by byte"
            );
        }
    }

    /// Check that `body` reads `expected` once scrubbed for the `QueryParam` secret `value`: as a
    /// header value, as a whole body, split in two at every point, and one byte at a time.
    fn assert_query_param_scrub(value: &str, body: &str, expected: &str) {
        let inject = InjectMode::query_param("api_key").unwrap();
        let secret = secret(value);
        let unchanged = body == expected;
        assert_eq!(
            ResponseRedactor::new(&secret, &inject).redact_header(body),
            (!unchanged).then(|| expected.to_string()),
            "header, {value:?} in {body:?}"
        );
        assert_eq!(
            String::from_utf8(whole_body(&secret, &inject, body.as_bytes())).unwrap(),
            expected,
            "whole body, {value:?} in {body:?}"
        );
        for split in 0..=body.len() {
            let mut redactor = ResponseRedactor::new(&secret, &inject);
            let mut actual = redactor.push(&body.as_bytes()[..split]);
            actual.extend(redactor.push(&body.as_bytes()[split..]));
            actual.extend(redactor.finish());
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                expected,
                "{value:?} in {body:?}, split {split}"
            );
        }
        let mut redactor = ResponseRedactor::new(&secret, &inject);
        let mut actual = Vec::new();
        for byte in body.as_bytes() {
            actual.extend(redactor.push(std::slice::from_ref(byte)));
        }
        actual.extend(redactor.finish());
        assert_eq!(
            String::from_utf8(actual).unwrap(),
            expected,
            "{value:?} in {body:?}, byte by byte"
        );
    }

    /// A `QueryParam` secret echoed percent-encoded is replaced whatever letter case each hex
    /// digit has, including both cases mixed in one value and inside one `%XX`.
    #[test]
    fn a_query_param_secret_encoded_with_mixed_hex_case_is_redacted() {
        for (value, body) in [
            ("q+s/x=1", "echo q%2bs%2Fx%3d1 end"),
            ("q+s/x=1", "echo q%2Bs%2fx%3D1 end"),
            // One digit of a pair in each case.
            ("k\u{fa}/z", "echo k%c3%Ba%2fz end"),
            ("k\u{fa}/z", "echo k%C3%bA%2Fz end"),
            // With a space as `+`.
            ("a b/c", "echo a+b%2fc end"),
            // A `%` just before the copy does not hide it.
            ("ab/cd", "echo %ab%2fcd end"),
        ] {
            let expected = if body.contains("%ab") {
                "echo %[REDACTED] end"
            } else {
                "echo [REDACTED] end"
            };
            assert_query_param_scrub(value, body, expected);
        }
    }

    /// Only the hex digits of a `QueryParam` secret's encoded spelling match in either case: text
    /// that differs from the credential in the case of any other letter is left as it is, and so
    /// is a spelling the user page lists as not matched.
    #[test]
    fn text_that_differs_from_a_query_param_secret_outside_its_hex_digits_is_kept() {
        for (value, body) in [
            // The letters of the credential itself, in the other case.
            ("ab/cd", "echo AB%2Fcd end"),
            ("ab/cd", "echo ab%2fCD end"),
            ("ab/cd", "echo AB/CD end"),
            // The credential holds `%` then letters: encoded once, those letters are not hex
            // digits of the encoding.
            ("50%ab", "echo 50%25AB end"),
            ("50%ab", "echo 50%AB end"),
            // Encoded twice, the letters after `%25XX` are not either.
            ("a/bc", "echo a%252FBC end"),
            // Encoded in only some places: the gateway encodes `\u{e9}` too.
            ("\u{e9}/", "echo \u{e9}%2f end"),
            // Some spaces as `%20` and others as `+`: no listed spelling mixes the two.
            ("a b c", "echo a+b%20c end"),
        ] {
            assert_query_param_scrub(value, body, body);
        }
        // The same credentials as written and as encoded are replaced.
        assert_query_param_scrub(
            "50%ab",
            "echo 50%25ab, 50%ab end",
            "echo [REDACTED], [REDACTED] end",
        );
        assert_query_param_scrub("%", "a%25b%2525c", "a[REDACTED]b[REDACTED]c");
    }

    /// A `QueryParam` secret that a server encodes once more, as it does when it puts the URL it
    /// received inside another URL, is replaced with its inner hex digits in either case.
    #[test]
    fn a_query_param_secret_encoded_twice_is_redacted() {
        for body in [
            "next=%2Fcb%3Fapi_key%3Dq%252Bs%252Fx%2520y end",
            "next=%2Fcb%3Fapi_key%3Dq%252bs%252fx%2520y end",
            "next=%2Fcb%3Fapi_key%3Dq%252bs%252Fx%2520y end",
        ] {
            assert_query_param_scrub("q+s/x y", body, "next=%2Fcb%3Fapi_key%3D[REDACTED] end");
        }
        // Two copies side by side keep a marker each.
        assert_query_param_scrub("a/", "a%2Fa%2f", "[REDACTED][REDACTED]");
        // Two copies of one spelling that share a byte, with and without an encoded spelling.
        assert_query_param_scrub("aba", "x ababa y", "x [REDACTED] y");
        assert_query_param_scrub("a a", "x a+a+a y", "x [REDACTED] y");
        assert_query_param_scrub("a/a", "x a%2fa%2Fa y", "x [REDACTED] y");
        // Overlapping the once-encoded spelling, and next to it.
        assert_query_param_scrub("a/a", "a%2Fa%252fa end", "[REDACTED] end");
        assert_query_param_scrub("a/a", "a%2Fa a%252Fa end", "[REDACTED] [REDACTED] end");
    }

    /// A `QueryParam` secret made only of unreserved bytes has no encoded spelling, so for a body
    /// where no two copies of it share a byte its scrubber releases each chunk exactly as another
    /// placement's does.
    #[test]
    fn a_query_param_secret_of_unreserved_bytes_is_scrubbed_as_a_header_secret_is() {
        let value = "plain-key_1.2~3";
        let mut query =
            ResponseRedactor::new(&secret(value), &InjectMode::query_param("api_key").unwrap());
        let mut header = ResponseRedactor::new(&secret(value), &bearer());
        let chunks: &[&[u8]] = &[
            b"key plain-k",
            b"ey_1.2",
            b"~",
            b"3 and plain-key_1.2~",
            b"4",
        ];
        for chunk in chunks {
            assert_eq!(query.push(chunk), header.push(chunk));
        }
        assert_eq!(query.finish(), header.finish());
    }

    /// A `QueryParam` scrubber that holds bytes it has scanned is returned whole for a success
    /// status, so the scrubbers after it keep their error-only forms.
    #[test]
    fn a_query_param_scrubber_that_has_scanned_bytes_keeps_the_forms_after_it() {
        let build = || {
            ResponseRedactor::new(
                &secret("a b/c"),
                &InjectMode::query_param("api_key").unwrap(),
            )
            .followed_by(ResponseRedactor::from_forms(forms(&["text"]), forms(&["hexed"])).unwrap())
        };
        // Unused, a success status drops the error-only form.
        let unused = build().for_status(200).unwrap();
        assert_eq!(
            scanned(unused, b"a%20b%2fc text hexed"),
            b"[REDACTED] [REDACTED] hexed"
        );
        // These bytes are all held by the `QueryParam` scrubber, so no later one has seen any.
        let mut used = build();
        assert_eq!(used.push(b"a%2"), b"");
        let used = used.for_status(200).unwrap();
        assert_eq!(
            scanned(used, b"0b%2fc text hexed"),
            b"[REDACTED] [REDACTED] [REDACTED]"
        );
    }

    /// Bytes a `QueryParam` scrubber releases from `push` go through the scrubbers after it in
    /// that same call, so a later form in them is replaced before the body ends.
    #[test]
    fn a_query_param_scrubber_passes_released_bytes_to_the_forms_after_it() {
        let mut redactor = ResponseRedactor::new(
            &secret("a b/c"),
            &InjectMode::query_param("api_key").unwrap(),
        )
        .followed_by(ResponseRedactor::from_forms(forms(&["text"]), Vec::new()).unwrap());
        // Longer than both held tails, so the start is released by this call.
        let body = b"text a+b%2fc then forty more bytes of ordinary reply words";
        let released = redactor.push(body);
        assert!(
            released.starts_with(b"[REDACTED] [REDACTED] then"),
            "{:?}",
            String::from_utf8_lossy(&released)
        );
        let mut all = released;
        all.extend(redactor.finish());
        assert_eq!(
            all,
            b"[REDACTED] [REDACTED] then forty more bytes of ordinary reply words"
        );
    }

    /// A `QueryParam` scrubber of a one-byte credential holds no tail, so it counts as used once
    /// it has released a byte, and the scrubbers beside it keep their error-only forms.
    #[test]
    fn a_query_param_scrubber_that_holds_no_tail_still_counts_as_used() {
        let mut used = ResponseRedactor::from_forms(forms(&["t"]), forms(&["h"]))
            .unwrap()
            .followed_by(ResponseRedactor::new(
                &secret("k"),
                &InjectMode::query_param("api_key").unwrap(),
            ));
        assert_eq!(used.push(b"x"), b"x");
        let used = used.for_status(200).unwrap();
        assert_eq!(
            scanned(used, b" t h k"),
            b" [REDACTED] [REDACTED] [REDACTED]"
        );
    }

    /// A form found inside a stretch another form covers adds no marker and uncovers nothing.
    #[test]
    fn a_form_inside_another_forms_stretch_is_masked_with_it() {
        let spelling = |text: &str| Spelling {
            text: Zeroizing::new(text.to_owned()),
            hex_after_percent: 0,
        };
        let build = || ResponseRedactor::joint(vec![spelling("abcde"), spelling("c")]);
        assert_eq!(
            scanned(build(), b"x abcde y c z"),
            b"x [REDACTED] y [REDACTED] z"
        );
        let mut redactor = build();
        let mut actual = Vec::new();
        for byte in b"x abcde y" {
            actual.extend(redactor.push(std::slice::from_ref(byte)));
        }
        actual.extend(redactor.finish());
        assert_eq!(actual, b"x [REDACTED] y");
    }

    /// The `QueryParam` scrubber holds a fixed tail as long as its longest spelling less one byte,
    /// so a partial match never changes which bytes are released.
    #[test]
    fn query_param_partial_matches_do_not_change_chunk_release() {
        let inject = InjectMode::query_param("api_key").unwrap();
        let value = "a b/c";
        let longest = "a%2520b%252Fc".len();
        let chunks: &[&[u8]] = &[b"data: a%2", b"0", b"", b"b%2", b"Xc more a+b", b"/", b"q"];
        let mut redactor = ResponseRedactor::new(&secret(value), &inject);
        let mut received = Vec::new();
        let mut released = 0;
        for chunk in chunks {
            received.extend_from_slice(chunk);
            let ready = received.len().saturating_sub(longest - 1);
            assert_eq!(
                redactor.push(chunk),
                received[released..ready],
                "partial matches must not affect which bytes are ready"
            );
            released = ready;
        }
        assert_eq!(redactor.finish(), received[released..]);
    }

    /// A scrubber, including one that follows a rotating token, is `UnwindSafe` and
    /// `RefUnwindSafe`.
    #[test]
    fn a_scrubber_is_unwind_safe() {
        fn unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        unwind_safe::<ResponseRedactor>();
    }

    /// The password `pw` sits inside the base64 text `dTpwdw==`, so the scan order decides the result.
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
        let capacities = |redactor: &ResponseRedactor| -> Vec<[usize; 3]> {
            std::iter::successors(Some(redactor), |form| form.next.as_deref())
                .map(|form| {
                    let wide = form.wide.as_ref().map(|(_, bytes)| bytes.len());
                    let length = wide.unwrap_or(form.secret.len());
                    assert!(form.pending.len() + form.matched < length);
                    [
                        form.secret.capacity(),
                        form.fallback.capacity(),
                        form.pending.capacity(),
                    ]
                })
                .collect()
        };
        let initial = capacities(&redactor);
        assert_eq!(
            initial.len(),
            9,
            "the pair, its base64, and the password, each as written and twice between zero bytes"
        );
        let chunk = [b'f'; 8192];
        let mut emitted = 0;
        for _ in 0..256 {
            emitted += redactor.push(&chunk).len();
            assert_eq!(capacities(&redactor), initial);
        }
        // The same once the forms between zero bytes are searched for too.
        let wide: Vec<u8> = [b'f', 0].repeat(4096);
        for _ in 0..256 {
            emitted += redactor.push(&wide).len();
            assert_eq!(capacities(&redactor), initial);
        }
        emitted += redactor.finish().len();
        assert_eq!(emitted, chunk.len() * 512);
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

    /// A chain of error-only forms scans nothing in a success response.
    #[test]
    fn a_chain_of_only_error_forms_has_nothing_for_a_success_response() {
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

    /// A chained scrubber scans its own forms, then the later chain's, and a success response
    /// drops the error-only forms of both.
    #[test]
    fn followed_by_scans_both_chains_and_drops_their_error_forms() {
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
        // The mismatch releases the twelve held bytes beside the one-byte chunk.
        let released = redactor.push(b"X");
        assert_eq!(released, b"p");
        assert!(released.capacity() <= 12 + 1);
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
    fn a_header_name_is_searched_without_letter_case() {
        let redactors = [ResponseRedactor::new(&secret("fake_Token42"), &bearer())];
        for name in ["fake_Token42", "FAKE_TOKEN42", "x-fake_token42-echo"] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        for name in ["fake_Token4", "x-echo", ""] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
    }

    #[test]
    fn a_header_name_is_not_searched_for_one_part_of_a_basic_auth_pair() {
        let redactors = [ResponseRedactor::new(
            &secret("fake-key-0123456789:X"),
            &InjectMode::basic_auth(),
        )];
        // The password alone is one letter that `x-request-id` holds in another case, and the
        // user name alone is not the credential.
        for name in ["x-request-id", "X", "x-fake-key-0123456789"] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        // `ZmFrZS1rZXktMDEyMzQ1Njc4OTpY`, the base64 value of the pair, has no `=` padding.
        assert!(ResponseRedactor::finds_in_header_name(
            &redactors,
            "x-zmfrzs1rzxktmdeymzq1njc4otpy"
        ));
        // The value scrub still masks the password alone.
        assert_eq!(
            ResponseRedactor::redact_header_all(&redactors, "X").as_deref(),
            Some("[REDACTED]")
        );
    }

    /// With an empty password the user name is the whole credential, and the pair and its base64
    /// value hold `:` or `=`, which a header name cannot.
    #[test]
    fn a_header_name_is_searched_for_a_basic_auth_user_name_with_an_empty_password() {
        let redactors = [ResponseRedactor::new(
            &secret("fake-key-0123456789:"),
            &InjectMode::basic_auth(),
        )];
        for name in [
            "fake-key-0123456789",
            "x-fake-key-0123456789",
            "X-FAKE-KEY-0123456789-echo",
        ] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        for name in ["x-fake-key-012345678", "x-request-id"] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        assert_eq!(
            ResponseRedactor::redact_header_all(&redactors, "fake-key-0123456789").as_deref(),
            Some("[REDACTED]")
        );
    }

    /// With an empty user name the password is the whole credential, as for `:<key>`.
    #[test]
    fn a_header_name_is_searched_for_a_basic_auth_password_with_an_empty_user_name() {
        let redactors = [ResponseRedactor::new(
            &secret(":fake-key-0123456789"),
            &InjectMode::basic_auth(),
        )];
        for name in [
            "fake-key-0123456789",
            "x-fake-key-0123456789",
            "X-FAKE-KEY-0123456789-echo",
        ] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        for name in ["x-fake-key-012345678", "x-request-id"] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        assert_eq!(
            ResponseRedactor::redact_header_all(&redactors, "fake-key-0123456789").as_deref(),
            Some("[REDACTED]")
        );
    }

    /// A scrubber whose names are searched never holds an empty form today. One that did must not
    /// match every name.
    #[test]
    fn a_header_name_is_not_searched_for_an_empty_form() {
        let empty = ResponseRedactor {
            secret: Zeroizing::new(String::new()),
            fallback: Zeroizing::new(Vec::new()),
            matched: 0,
            pending: Zeroizing::new(Vec::new()),
            error_only: false,
            in_names: true,
            wide: None,
            asleep: false,
            next: Some(Box::new(ResponseRedactor::new(
                &secret("fake_Token42"),
                &bearer(),
            ))),
            joint: None,
            rotation: None,
            token: None,
        };
        // The same holds for an empty form among those a scrubber scans together.
        let spelling = |text: &str| Spelling {
            text: Zeroizing::new(text.to_owned()),
            hex_after_percent: 0,
        };
        let together = ResponseRedactor::joint(vec![spelling(""), spelling("fake-joint-value")]);
        let redactors = [empty, together];
        for name in ["x-request-id", ""] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        // The forms after an empty one are still searched for.
        for name in ["x-fake_token42", "x-fake-joint-value"] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
    }

    /// A `query_param` scrubber scans its spellings together and keeps no form of its own. A
    /// name is searched for each spelling, with the hex digits of an encoded one in either case.
    #[test]
    fn a_header_name_is_searched_for_each_query_param_spelling() {
        let inject = InjectMode::query_param("api_key").unwrap();
        let redactors = [ResponseRedactor::new(
            &secret("fake-query-value-0123"),
            &inject,
        )];
        for name in ["x-fake-query-value-0123", "FAKE-QUERY-VALUE-0123"] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        for name in ["x-fake-query-value-012", "x-request-id", ""] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        // The literal holds `/`, which a name cannot, so only its encoded spellings can match:
        // percent-encoded in either hex case, and encoded once more.
        let redactors = [ResponseRedactor::new(
            &secret("fake/query+value 0123"),
            &inject,
        )];
        for name in [
            "x-fake%2Fquery%2Bvalue%200123",
            "x-fake%2fquery%2bvalue%200123",
            "x-fake%2Fquery%2Bvalue+0123",
            "x-fake%252Fquery%252Bvalue%25200123",
        ] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        for name in ["x-fake%2Fquery%2Bvalue%20012", "x-request-id", ""] {
            assert!(
                !ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
    }

    /// A name is searched for every scrubber passed, not only the first.
    #[test]
    fn a_header_name_is_searched_for_every_scrubber() {
        let redactors = [
            ResponseRedactor::new(&secret("fake-first-value"), &bearer()),
            ResponseRedactor::new(&secret("fake-second-value"), &bearer()),
        ];
        for name in ["x-fake-first-value", "x-fake-second-value"] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        assert!(!ResponseRedactor::finds_in_header_name(
            &redactors,
            "x-fake-third-value"
        ));
    }

    /// A name is searched for the error-only forms whatever the status, so the search runs on the
    /// scrubber before `for_status` drops them.
    #[test]
    fn a_header_name_is_searched_for_the_error_only_forms_too() {
        let redactors =
            [ResponseRedactor::from_forms(forms(&["text"]), forms(&["hexed"])).unwrap()];
        for name in ["x-text", "x-HEXED"] {
            assert!(
                ResponseRedactor::finds_in_header_name(&redactors, name),
                "{name}"
            );
        }
        assert!(!ResponseRedactor::finds_in_header_name(
            &redactors, "x-hexe"
        ));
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
