pub(super) struct Click {
    button: u32,
    pub(super) column: u32,
    pub(super) row: u32,
    pub(super) release: bool,
}

impl Click {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?.strip_prefix("\x1b[<")?;
        let release = text.ends_with('m');
        let text = text.strip_suffix(['M', 'm'])?;
        let mut fields = text.split(';');
        let click = Self {
            button: fields.next()?.parse().ok()?,
            column: fields.next()?.parse().ok()?,
            row: fields.next()?.parse().ok()?,
            release,
        };
        fields.next().is_none().then_some(click)
    }

    pub(super) fn left_press(&self) -> bool {
        self.button == 0 && !self.release
    }

    /// Whether this can be the rest of the click before: a move with the left button down, or a release.
    pub(super) fn continues(&self) -> bool {
        self.release || self.button & !0x1c == 32
    }

    pub(super) fn scroll(&self) -> Option<i32> {
        if self.release {
            return None;
        }
        match self.button & !0x1c {
            64 => Some(3),
            65 => Some(-3),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sgr_reports_parse_presses_releases_and_the_wheel() {
        let press = Click::parse(b"\x1b[<0;12;3M").unwrap();
        assert!(press.left_press() && !press.release);
        assert_eq!((press.column, press.row), (12, 3));
        assert!(Click::parse(b"\x1b[<0;12;3m").unwrap().release);
        assert_eq!(Click::parse(b"\x1b[<64;1;1M").unwrap().scroll(), Some(3));
        assert_eq!(Click::parse(b"\x1b[<65;1;1M").unwrap().scroll(), Some(-3));
        assert!(Click::parse(b"\x1b[<0;1;1;1M").is_none());
        assert!(Click::parse(b"\x1b[M !!").is_none());
    }
}
