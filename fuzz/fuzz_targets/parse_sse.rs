#![no_main]

use kctl_ai::stream::{SseDelta, StreamAccumulator, Utf8LineBuffer, parse_sse_delta, parse_sse_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut buf = Utf8LineBuffer::new();
    let mut acc = StreamAccumulator::new();
    let mut i = 0;
    while i < data.len() {
        let step = (usize::from(data[i]) % 17).max(1);
        let end = (i + step).min(data.len());
        buf.push(&data[i..end]);
        while let Some(line) = buf.next_line() {
            let _ = parse_sse_line(&line);
            if let SseDelta::Chunk(c) = parse_sse_delta(&line) {
                let _ = acc.apply(c);
            }
        }
        i = end;
    }
    if let Some(tail) = buf.finish() {
        let _ = parse_sse_line(&tail);
        if let SseDelta::Chunk(c) = parse_sse_delta(&tail) {
            let _ = acc.apply(c);
        }
    }
    let _ = acc.finish();
});
