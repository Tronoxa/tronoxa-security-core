use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

use crate::VaultError;

pub(super) const MAX_INPUT_BYTES: usize = 4096;
const MAX_WORDS: usize = MAX_INPUT_BYTES.div_ceil(2);

// Match ECMAScript trim and /\s+/ in the shipped import form, including BOM
// and excluding NEL. English BIP39 words themselves are always ASCII.
fn separator(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{0085}')
}

pub(super) fn normalize_mnemonic(input: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(input.len()));
    for word in input.split(separator).filter(|word| !word.is_empty()) {
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        normalized.extend(word.chars().flat_map(char::to_lowercase));
    }
    normalized
}

pub(super) fn parse_mnemonic(normalized: &str) -> Result<Mnemonic, VaultError> {
    if !normalized.is_ascii() {
        return Err(VaultError::InvalidInput);
    }
    let phrase = Mnemonic::parse_in_normalized(Language::English, normalized)
        .map_err(|_| VaultError::InvalidInput)?;
    if !matches!(phrase.word_count(), 12 | 24) {
        return Err(VaultError::InvalidInput);
    }
    Ok(phrase)
}

// Only native controls consume these dictionary entries. Never return input text.
pub(super) fn suggestions(input: &str) -> &'static [&'static str] {
    let last = input.rsplit(separator).next().unwrap_or_default();
    let prefix = Zeroizing::new(last.to_lowercase());
    let dictionary = Language::English.word_list();
    if prefix.is_empty() || dictionary.binary_search(&prefix.as_str()).is_ok() {
        return &[];
    }
    let first = dictionary.partition_point(|word| *word < prefix.as_str());
    let candidates = &dictionary[first..];
    let count = candidates
        .iter()
        .take(8)
        .take_while(|word| word.starts_with(prefix.as_str()))
        .count();
    &candidates[..count]
}

#[repr(C)]
pub(super) struct TvImportFeedback {
    pub revision: u64,
    pub word_count: u32,
    pub invalid_count: u32,
    pub valid_length: u32,
    pub valid: u32,
    pub suggestion_count: u32,
    pub invalid_positions: [u16; MAX_WORDS],
}

impl TvImportFeedback {
    pub(super) fn empty() -> Self {
        Self {
            revision: 0,
            word_count: 0,
            invalid_count: 0,
            valid_length: 0,
            valid: 0,
            suggestion_count: 0,
            invalid_positions: [0; MAX_WORDS],
        }
    }

    pub(super) fn inspect(input: &str, revision: u64) -> Self {
        // ImportDraft rejects inputs longer than MAX_INPUT_BYTES. Each token
        // needs one byte and each pair needs a separator, so all positions fit.
        let mut result = Self::empty();
        result.revision = revision;
        let normalized = normalize_mnemonic(input);
        for word in normalized.split(' ').filter(|word| !word.is_empty()) {
            result.word_count += 1;
            if Language::English.find_word(word).is_none() {
                result.invalid_positions[result.invalid_count as usize] = result.word_count as u16;
                result.invalid_count += 1;
            }
        }
        result.valid_length = matches!(result.word_count, 12 | 24).into();
        result.valid = (result.valid_length == 1
            && result.invalid_count == 0
            && parse_mnemonic(&normalized).is_ok())
        .into();
        result.suggestion_count = suggestions(input).len() as u32;
        result
    }
}
