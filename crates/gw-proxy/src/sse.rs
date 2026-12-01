use std::fmt::Write as _;

use bytes::Bytes;

/// A single decoded Server-Sent Events (SSE) frame.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SseFrame {
    Event(SseEvent),
    Comment(String),
}

/// Structured representation of an SSE event block.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub retry: Option<String>,
    pub data_lines: Vec<String>,
}

impl SseEvent {
    /// Returns the joined `data` payload (lines separated by `\n`).
    pub fn data(&self) -> String {
        self.data_lines.join("\n")
    }

    /// Returns a clone of this event with its `data` lines replaced by `new_data`.
    pub fn with_data(&self, new_data: &str) -> Self {
        let mut cloned = self.clone();
        cloned.data_lines = if new_data.is_empty() {
            Vec::new()
        } else {
            new_data.split('\n').map(str::to_owned).collect()
        };
        cloned
    }

    /// Serializes this event back to wire SSE format ending with `\n\n`.
    pub fn to_bytes(&self) -> Bytes {
        let mut out = String::new();
        if let Some(ev) = &self.event {
            let _ = writeln!(out, "event: {ev}");
        }
        if let Some(id) = &self.id {
            let _ = writeln!(out, "id: {id}");
        }
        if let Some(retry) = &self.retry {
            let _ = writeln!(out, "retry: {retry}");
        }
        if self.data_lines.is_empty() && self.event.is_none() {
            out.push('\n');
        } else {
            for line in &self.data_lines {
                let _ = writeln!(out, "data: {line}");
            }
        }
        out.push('\n');
        Bytes::from(out)
    }
}

impl SseFrame {
    /// Serializes either an event or comment frame back to wire SSE bytes.
    pub fn to_bytes(&self) -> Bytes {
        match self {
            Self::Event(ev) => ev.to_bytes(),
            Self::Comment(c) => Bytes::from(format!(":{c}\n\n")),
        }
    }
}

/// Incremental SSE decoder supporting `\n\n`, `\r\n\r\n`, comments, and arbitrary chunk splits.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
    cur: SseEvent,
    has_fields: bool,
    pending_comments: Vec<String>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds raw bytes into the decoder and returns any complete SSE frames.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseFrame> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();

        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = self.buf.drain(..=pos).collect();
            line_bytes.pop(); // remove '\n'
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes).into_owned();
            self.process_line(&line, &mut frames);
        }

        frames
    }

    /// Flushes any trailing buffered event at EOF.
    pub fn finish(&mut self) -> Vec<SseFrame> {
        let mut frames = Vec::new();
        if !self.buf.is_empty() {
            let mut line_bytes = std::mem::take(&mut self.buf);
            if line_bytes.last() == Some(&b'\r') {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes).into_owned();
            self.process_line(&line, &mut frames);
        }
        self.flush_current(&mut frames);
        frames
    }

    fn process_line(&mut self, line: &str, frames: &mut Vec<SseFrame>) {
        if line.is_empty() {
            self.flush_current(frames);
            return;
        }
        if let Some(comment) = line.strip_prefix(':') {
            if !self.has_fields {
                frames.push(SseFrame::Comment(comment.to_owned()));
            } else {
                self.pending_comments.push(comment.to_owned());
            }
            return;
        }

        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        self.has_fields = true;
        match field {
            "event" => self.cur.event = Some(value.to_owned()),
            "data" => self.cur.data_lines.push(value.to_owned()),
            "id" => self.cur.id = Some(value.to_owned()),
            "retry" => self.cur.retry = Some(value.to_owned()),
            _ => {}
        }
    }

    fn flush_current(&mut self, frames: &mut Vec<SseFrame>) {
        if self.has_fields {
            let ev = std::mem::take(&mut self.cur);
            self.has_fields = false;
            frames.push(SseFrame::Event(ev));
        }
        for c in self.pending_comments.drain(..) {
            frames.push(SseFrame::Comment(c));
        }
    }
}
