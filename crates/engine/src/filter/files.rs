//! Reads filter lists from disk in small pieces, so memory does not grow with their size.
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read},
    path::Path,
};

const CHUNK: usize = 64 * 1024;

/// Names the list but not its folder: the message reaches the host's UI.
fn named(path: &Path, error: io::Error) -> io::Error {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    io::Error::new(error.kind(), format!("{name}: {error}"))
}
pub(super) fn count_lines(path: &Path) -> io::Result<usize> {
    let count = || {
        let mut file = File::open(path)?;
        let mut buffer = vec![0; CHUNK];
        let mut lines = 1;
        loop {
            match file.read(&mut buffer)? {
                0 => return Ok(lines),
                length => lines += buffer[..length].iter().filter(|b| **b == b'\n').count(),
            }
        }
    };
    count().map_err(|error| named(path, error))
}
/// Calls `each` for every line, line ending included. Invalid UTF-8 is replaced, not rejected.
pub(super) fn each_line(path: &Path, mut each: impl FnMut(&str)) -> io::Result<()> {
    let mut read = || {
        let mut reader = BufReader::with_capacity(CHUNK, File::open(path)?);
        let mut line = vec![];
        while reader.read_until(b'\n', &mut line)? > 0 {
            each(&String::from_utf8_lossy(&line));
            line.clear();
        }
        Ok(())
    };
    read().map_err(|error| named(path, error))
}
