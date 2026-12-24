//! A PDF report's document properties (title, author, what made it). Chromium names only
//! itself in a PDF it prints, so they are added afterwards as an incremental update: a new
//! information dictionary and a cross-reference section after the file's own bytes.

use super::Report;
use crate::about;

/// A PDF string: plain where printable ASCII, else UTF-16 with a byte order mark, in hex.
fn string(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return format!("({})", s.replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)"));
    }
    let hex: String = s.encode_utf16().map(|u| format!("{u:04X}")).collect();
    format!("<FEFF{hex}>")
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// What follows `key` in the trailer, up to the next key or the dictionary's end.
fn value<'a>(trailer: &'a str, key: &str) -> Option<&'a str> {
    let rest = trailer.split_once(key)?.1;
    Some(rest.split(['/', '>']).next()?.trim())
}

/// `pdf` with the report's properties; as it was when its cross-reference table isn't the
/// plain kind Chromium writes (the report matters more than its properties).
pub fn with_properties(pdf: Vec<u8>, r: &Report) -> Vec<u8> {
    match update(&pdf, r) {
        Some(tail) => [pdf, tail].concat(),
        None => pdf,
    }
}

fn update(pdf: &[u8], r: &Report) -> Option<Vec<u8>> {
    let end = std::str::from_utf8(pdf.get(rfind(pdf, b"startxref")? + 9..)?).ok()?;
    let previous: usize = end.split_whitespace().next()?.parse().ok()?;
    if !pdf.get(previous..)?.starts_with(b"xref") {
        return None;
    }
    let trailer = String::from_utf8_lossy(pdf.get(rfind(pdf, b"trailer")?..)?).into_owned();
    let size: usize = value(&trailer, "/Size")?.parse().ok()?;
    let root = value(&trailer, "/Root").filter(|v| v.ends_with('R'))?;

    let digits: String = r.generated.chars().filter(char::is_ascii_digit).take(14).collect();
    let mut info =
        format!("/Title {}\n/Creator {}\n/Producer (Chromium)\n", string(&r.title), string(&about::generator()));
    if digits.len() == 14 {
        info += &format!("/CreationDate (D:{digits}Z)\n");
    }
    if let Some(company) = &r.layout.company {
        info += &format!("/Author {}\n", string(company));
    }
    let object = pdf.len() + 1;
    let mut tail = format!("\n{size} 0 obj\n<<{info}>>\nendobj\n");
    let xref = pdf.len() + tail.len();
    tail += &format!(
        "xref\n{size} 1\n{object:010} 00000 n \ntrailer\n<</Size {}\n/Root {root}\n/Info {size} 0 R\n/Prev {previous}>>\n\
         startxref\n{xref}\n%%EOF\n",
        size + 1
    );
    Some(tail.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::report::{build, ReportOptions};
    use crate::store::Store;

    #[test]
    fn properties_are_added_after_the_file() {
        let store = Store::open_in_memory().unwrap();
        let mut r = build(&store, &ReportOptions::default()).unwrap();
        r.title = "Q4 (final)".into();
        r.layout.company = Some("Ácme".into());
        let body = "%PDF-1.4\n1 0 obj\n<</Type /Catalog>>\nendobj\n";
        let pdf = format!(
            "{body}xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<</Size 2\n/Root 1 0 R>>\nstartxref\n{}\n%%EOF\n",
            body.len()
        );
        let out = with_properties(pdf.clone().into_bytes(), &r);
        assert!(out.starts_with(pdf.as_bytes()));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("/Title (Q4 \\(final\\))") && text.contains("/Author <FEFF00C1"), "{text}");
        assert!(text.contains("Assertive Infosec") && text.contains("/Root 1 0 R\n/Info 2 0 R"), "{text}");
        // The offsets point at the new object and table.
        let at: usize = text.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        assert!(text[at..].starts_with("xref\n2 1\n"));
        let object: usize = text[at..].lines().nth(2).unwrap()[..10].parse().unwrap();
        assert!(text[object..].starts_with("2 0 obj"));
        // Anything else is left alone.
        assert_eq!(with_properties(b"%PDF-1.7 no table".to_vec(), &r), b"%PDF-1.7 no table");
    }
}
