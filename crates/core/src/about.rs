//! Who makes brainproxy, as `--version`, reports and their file properties say it.

/// The program's name, as reports and exports give it.
pub const NAME: &str = "brainproxy";
/// Who makes it.
pub const MAKER: &str = "Assertive Infosec";
/// Where it comes from.
pub const URL: &str = "https://github.com/r4nd0mth1ngs/brainproxy";
/// Who holds the copyright.
pub const COPYRIGHT: &str = "Copyright 2026 r4nd0mth1ngs, Assertive Infosec Solutions Limited and contributors";
/// What `--version` prints after the name.
pub const LONG_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "\nMade by Assertive Infosec: https://github.com/r4nd0mth1ngs/brainproxy\n",
    "Copyright 2026 r4nd0mth1ngs, Assertive Infosec Solutions Limited and contributors\n",
    "Licensed under the Apache License, Version 2.0"
);

/// The program that made a file, for its properties: name, version, maker and address.
pub fn generator() -> String {
    format!("{NAME} {} by {MAKER} ({URL})", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_long_version_agrees_with_the_rest() {
        assert!(LONG_VERSION.contains(MAKER) && LONG_VERSION.contains(URL) && LONG_VERSION.contains(COPYRIGHT));
    }
}
