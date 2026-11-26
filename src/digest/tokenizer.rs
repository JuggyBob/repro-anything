#![forbid(unsafe_code)]

//! Offline `o200k_base` token accounting.
//!
//! The official vocabulary is embedded and integrity-checked before use. The
//! Hugging Face `tokenizers` pipeline performs the frozen Unicode pre-tokenizer
//! and byte-level transform; the model applies tiktoken's rank-based byte-pair
//! merge directly. This avoids inventing a merge list that the official rank
//! file does not contain.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::path::Path;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use tokenizers::models::bpe::BpeTrainer;
use tokenizers::pre_tokenizers::PreTokenizerWrapper;
use tokenizers::pre_tokenizers::byte_level::ByteLevel;
use tokenizers::pre_tokenizers::sequence::Sequence;
use tokenizers::pre_tokenizers::split::{Split, SplitPattern};
use tokenizers::tokenizer::{Decoder, NormalizedString, Normalizer, PostProcessor};
use tokenizers::{Encoding, Model, Result as TokenizerResult, Token, TokenizerImpl};

use crate::digest::error::DigestError;

const OFFICIAL_SOURCE_URL: &str =
    "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken";
const OFFICIAL_SHA256: &str = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d";
const OFFICIAL_BYTES: usize = 3_613_922;
const MERGEABLE_VOCAB_SIZE: usize = 199_998;

const O200K_PATTERN: &str = r#"[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]*[\p{Ll}\p{Lm}\p{Lo}\p{M}]+(?i:'s|'t|'re|'ve|'m|'ll|'d)?|[^\r\n\p{L}\p{N}]?[\p{Lu}\p{Lt}\p{Lm}\p{Lo}\p{M}]+[\p{Ll}\p{Lm}\p{Lo}\p{M}]*(?i:'s|'t|'re|'ve|'m|'ll|'d)?|\p{N}{1,3}| ?[^\s\p{L}\p{N}]+[\r\n/]*|\s*[\r\n]+|\s+(?!\S)|\s+"#;

type O200kTokenizer = TokenizerImpl<
    O200kModel,
    IdentityNormalizer,
    PreTokenizerWrapper,
    NoopPostProcessor,
    NoopDecoder,
>;

static TOKENIZER: OnceLock<std::result::Result<O200kTokenizer, DigestError>> = OnceLock::new();

/// Returns the official vocabulary source URL.
#[must_use]
pub const fn source_url() -> &'static str {
    OFFICIAL_SOURCE_URL
}

/// Returns the official vocabulary SHA-256.
#[must_use]
pub const fn source_sha256() -> &'static str {
    OFFICIAL_SHA256
}

/// Returns the exact official vocabulary byte length.
#[must_use]
pub const fn source_bytes() -> usize {
    OFFICIAL_BYTES
}

/// Verifies the embedded vocabulary without constructing a tokenizer.
pub fn verify_embedded_asset() -> std::result::Result<(), DigestError> {
    verify_asset(include_bytes!("assets/o200k_base.tiktoken"))
}

/// Counts tokens with the bundled `o200k_base` encoding.
pub fn count_tokens(text: &str) -> std::result::Result<usize, DigestError> {
    let encoding = tokenizer()?
        .encode_fast(text, false)
        .map_err(|error| DigestError::Tokenization(error.to_string()))?;
    Ok(encoding.get_ids().len())
}

/// Returns a token-bounded UTF-8 prefix followed by an ellipsis when truncated.
pub(crate) fn truncate_to_tokens(
    text: &str,
    maximum_tokens: usize,
) -> std::result::Result<(String, bool), DigestError> {
    if count_tokens(text)? <= maximum_tokens {
        return Ok((text.to_owned(), false));
    }
    if maximum_tokens == 0 {
        return Ok((String::new(), true));
    }

    let encoding = tokenizer()?
        .encode(text, false)
        .map_err(|error| DigestError::Tokenization(error.to_string()))?;
    let offsets = encoding.get_offsets();
    let mut take = maximum_tokens.min(offsets.len());
    let mut end = offsets
        .get(take.saturating_sub(1))
        .map_or(text.len(), |offset| offset.1)
        .min(text.len());
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }

    loop {
        let candidate = format!("{}…", &text[..end]);
        if count_tokens(&candidate)? <= maximum_tokens {
            return Ok((candidate, true));
        }
        if take == 0 || end == 0 {
            return Ok((String::new(), true));
        }
        take -= 1;
        end = offsets
            .get(take.saturating_sub(1))
            .map_or(0, |offset| offset.1)
            .min(end);
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
    }
}

fn tokenizer() -> std::result::Result<&'static O200kTokenizer, DigestError> {
    match TOKENIZER.get_or_init(initialize) {
        Ok(tokenizer) => Ok(tokenizer),
        Err(error) => Err(error.clone()),
    }
}

fn initialize() -> std::result::Result<O200kTokenizer, DigestError> {
    let bytes = include_bytes!("assets/o200k_base.tiktoken");
    verify_asset(bytes)?;
    let model = O200kModel::from_vocabulary(bytes).map_err(DigestError::TokenizerInit)?;
    let split = Split::new(
        SplitPattern::Regex(O200K_PATTERN.to_owned()),
        tokenizers::SplitDelimiterBehavior::Isolated,
        true,
    )
    .map_err(|error| DigestError::TokenizerInit(error.to_string()))?;
    let byte_level = ByteLevel::new(false, false, false);
    let pre_tokenizer = Sequence::new(vec![
        PreTokenizerWrapper::Split(split),
        PreTokenizerWrapper::ByteLevel(byte_level),
    ]);

    let mut tokenizer = TokenizerImpl::new(model);
    tokenizer
        .with_normalizer(Some(IdentityNormalizer))
        .map_err(|error| DigestError::TokenizerInit(error.to_string()))?;
    tokenizer.with_pre_tokenizer(Some(PreTokenizerWrapper::Sequence(pre_tokenizer)));
    tokenizer.with_post_processor(Some(NoopPostProcessor));
    tokenizer.with_decoder(Some(NoopDecoder));
    Ok(tokenizer)
}

fn verify_asset(bytes: &[u8]) -> std::result::Result<(), DigestError> {
    if bytes.len() != OFFICIAL_BYTES {
        return Err(DigestError::TokenizerAsset(format!(
            "expected {OFFICIAL_BYTES} bytes, found {}",
            bytes.len()
        )));
    }
    let digest = Sha256::digest(bytes);
    let actual: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    if actual != OFFICIAL_SHA256 {
        return Err(DigestError::TokenizerAsset(format!(
            "expected {OFFICIAL_SHA256}, found {actual}"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
struct IdentityNormalizer;

impl Normalizer for IdentityNormalizer {
    fn normalize(&self, _normalized: &mut NormalizedString) -> TokenizerResult<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct NoopPostProcessor;

impl PostProcessor for NoopPostProcessor {
    fn added_tokens(&self, _is_pair: bool) -> usize {
        0
    }

    fn process_encodings(
        &self,
        encodings: Vec<Encoding>,
        _add_special_tokens: bool,
    ) -> TokenizerResult<Vec<Encoding>> {
        Ok(encodings)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct NoopDecoder;

impl Decoder for NoopDecoder {
    fn decode_chain(&self, tokens: Vec<String>) -> TokenizerResult<Vec<String>> {
        Ok(tokens)
    }
}

struct O200kModel {
    ranks: HashMap<Vec<u8>, u32>,
    id_to_bytes: BTreeMap<u32, Vec<u8>>,
}

impl O200kModel {
    fn from_vocabulary(bytes: &[u8]) -> std::result::Result<Self, String> {
        let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
        let mut ranks = HashMap::with_capacity(MERGEABLE_VOCAB_SIZE);
        let mut id_to_bytes = BTreeMap::new();

        for (line_index, line) in text.lines().enumerate() {
            let mut fields = line.split_whitespace();
            let encoded = fields
                .next()
                .ok_or_else(|| format!("missing token at line {}", line_index + 1))?;
            let rank_text = fields
                .next()
                .ok_or_else(|| format!("missing rank at line {}", line_index + 1))?;
            if fields.next().is_some() {
                return Err(format!("extra field at line {}", line_index + 1));
            }
            let rank: u32 = rank_text
                .parse()
                .map_err(|error| format!("invalid rank at line {}: {error}", line_index + 1))?;
            let token = decode_base64(encoded)
                .map_err(|error| format!("invalid base64 at line {}: {error}", line_index + 1))?;
            if token.is_empty() {
                return Err(format!("empty token at line {}", line_index + 1));
            }
            if ranks.insert(token.clone(), rank).is_some() {
                return Err(format!("duplicate token at line {}", line_index + 1));
            }
            if id_to_bytes.insert(rank, token).is_some() {
                return Err(format!("duplicate rank at line {}", line_index + 1));
            }
        }

        if ranks.len() != MERGEABLE_VOCAB_SIZE {
            return Err(format!(
                "expected {MERGEABLE_VOCAB_SIZE} mergeable tokens, found {}",
                ranks.len()
            ));
        }
        for expected in 0..MERGEABLE_VOCAB_SIZE as u32 {
            if !id_to_bytes.contains_key(&expected) {
                return Err(format!("missing contiguous rank {expected}"));
            }
        }
        for byte in 0..=u8::MAX {
            if !ranks.contains_key(&[byte][..]) {
                return Err(format!("missing single-byte token {byte}"));
            }
        }
        Ok(Self { ranks, id_to_bytes })
    }
}

impl Model for O200kModel {
    type Trainer = BpeTrainer;

    fn get_vocab(&self) -> HashMap<String, u32> {
        self.id_to_bytes
            .iter()
            .map(|(rank, bytes)| (byte_level_string(bytes), *rank))
            .collect()
    }

    fn get_vocab_size(&self) -> usize {
        self.ranks.len()
    }

    fn tokenize(&self, sequence: &str) -> TokenizerResult<Vec<Token>> {
        if sequence.is_empty() {
            return Ok(Vec::new());
        }

        let mut bytes = Vec::with_capacity(sequence.len());
        let mut normalized_offsets = Vec::with_capacity(sequence.len() + 1);
        normalized_offsets.push(0usize);
        for character in sequence.chars() {
            let byte = byte_level_char_to_byte(character)
                .ok_or_else(|| format!("invalid byte-level character {character:?}"))?;
            bytes.push(byte);
            normalized_offsets
                .push(normalized_offsets.last().copied().unwrap_or(0) + character.len_utf8());
        }

        let mut nodes: Vec<MergeNode> = bytes
            .iter()
            .enumerate()
            .map(|(index, byte)| MergeNode {
                bytes: vec![*byte],
                start: index,
                normalized_len: 1,
                previous: index.checked_sub(1),
                next: (index + 1 < bytes.len()).then_some(index + 1),
                alive: true,
                version: 0,
            })
            .collect();
        let mut candidates = BinaryHeap::new();
        for index in 0..nodes.len().saturating_sub(1) {
            push_candidate(index, &nodes, &self.ranks, &mut candidates);
        }

        while let Some(Reverse((_rank, index, left_version, right_version))) = candidates.pop() {
            let Some(right) = nodes[index].next else {
                continue;
            };
            if !nodes[index].alive
                || !nodes[right].alive
                || nodes[index].version != left_version
                || nodes[right].version != right_version
            {
                continue;
            }

            let merged_bytes = std::mem::take(&mut nodes[right].bytes);
            nodes[index].bytes.extend_from_slice(&merged_bytes);
            nodes[index].normalized_len += nodes[right].normalized_len;
            nodes[index].version += 1;
            nodes[index].next = nodes[right].next;
            nodes[right].alive = false;
            if let Some(next) = nodes[index].next {
                nodes[next].previous = Some(index);
            }
            if let Some(previous) = nodes[index].previous {
                nodes[previous].version += 1;
                push_candidate(previous, &nodes, &self.ranks, &mut candidates);
            }
            push_candidate(index, &nodes, &self.ranks, &mut candidates);
        }

        let mut tokens = Vec::new();
        let mut index = Some(0);
        while let Some(current) = index {
            let node = &nodes[current];
            let rank = self
                .ranks
                .get(&node.bytes)
                .copied()
                .ok_or_else(|| "merged bytes are absent from o200k_base".to_owned())?;
            let start_offset = normalized_offsets[node.start];
            let end_offset = normalized_offsets[node.start + node.normalized_len];
            tokens.push(Token::new(
                rank,
                byte_level_string(&node.bytes),
                (start_offset, end_offset),
            ));
            index = node.next;
        }
        Ok(tokens)
    }

    fn token_to_id(&self, token: &str) -> Option<u32> {
        let bytes: Option<Vec<u8>> = token.chars().map(byte_level_char_to_byte).collect();
        bytes.and_then(|bytes| self.ranks.get(&bytes).copied())
    }

    fn id_to_token(&self, id: u32) -> Option<String> {
        self.id_to_bytes
            .get(&id)
            .map(|bytes| byte_level_string(bytes))
    }

    fn save(
        &self,
        _folder: &Path,
        _name: Option<&str>,
    ) -> TokenizerResult<Vec<std::path::PathBuf>> {
        Err("the bundled o200k_base model is read-only".into())
    }

    fn get_trainer(&self) -> Self::Trainer {
        BpeTrainer::default()
    }
}

struct MergeNode {
    bytes: Vec<u8>,
    start: usize,
    normalized_len: usize,
    previous: Option<usize>,
    next: Option<usize>,
    alive: bool,
    version: u64,
}

fn push_candidate(
    index: usize,
    nodes: &[MergeNode],
    ranks: &HashMap<Vec<u8>, u32>,
    candidates: &mut BinaryHeap<Reverse<(u32, usize, u64, u64)>>,
) {
    let Some(right) = nodes[index].next else {
        return;
    };
    if !nodes[index].alive || !nodes[right].alive {
        return;
    }
    let mut combined = Vec::with_capacity(nodes[index].bytes.len() + nodes[right].bytes.len());
    combined.extend_from_slice(&nodes[index].bytes);
    combined.extend_from_slice(&nodes[right].bytes);
    if let Some(rank) = ranks.get(&combined) {
        candidates.push(Reverse((
            *rank,
            index,
            nodes[index].version,
            nodes[right].version,
        )));
    }
}

fn decode_base64(encoded: &str) -> std::result::Result<Vec<u8>, String> {
    if encoded.is_empty() || encoded.len() % 4 != 0 {
        return Err("invalid base64 length".to_owned());
    }
    let mut output = Vec::with_capacity(encoded.len() / 4 * 3);
    let mut accumulator = 0u32;
    let mut bits = 0usize;
    let mut padding = 0usize;
    let mut saw_padding = false;

    for byte in encoded.bytes() {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                saw_padding = true;
                padding += 1;
                if padding > 2 {
                    return Err("too much base64 padding".to_owned());
                }
                continue;
            }
            _ => return Err("invalid base64 character".to_owned()),
        };
        if saw_padding {
            return Err("base64 data follows padding".to_owned());
        }
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    if bits != 0 && (accumulator & ((1u32 << bits) - 1)) != 0 {
        return Err("non-zero base64 padding bits".to_owned());
    }
    Ok(output)
}

fn byte_level_char_to_byte(character: char) -> Option<u8> {
    let scalar = character as u32;
    if (33..=126).contains(&scalar)
        || (161..=172).contains(&scalar)
        || (174..=255).contains(&scalar)
    {
        return u8::try_from(scalar).ok();
    }
    let offset = scalar.checked_sub(256)?;
    if offset <= 32 {
        u8::try_from(offset).ok()
    } else if offset <= 66 {
        u8::try_from(offset + 94).ok()
    } else if offset == 67 {
        Some(173)
    } else {
        None
    }
}

fn byte_level_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| byte_to_level_character(*byte))
        .collect()
}

fn byte_to_level_character(byte: u8) -> char {
    if (33..=126).contains(&byte) || (161..=172).contains(&byte) || (174..=255).contains(&byte) {
        return char::from(byte);
    }
    let offset = if byte <= 32 {
        u32::from(byte)
    } else if (127..=160).contains(&byte) {
        u32::from(byte) - 94
    } else {
        67
    };
    char::from_u32(256 + offset).unwrap_or(char::REPLACEMENT_CHARACTER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_vocabulary_matches_official_source() {
        verify_embedded_asset().expect("embedded vocabulary integrity");
        assert_eq!(source_bytes(), 3_613_922);
        assert_eq!(
            source_sha256(),
            "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
        );
    }

    #[test]
    fn official_vocabulary_is_contiguous() {
        let bytes = include_bytes!("assets/o200k_base.tiktoken");
        let model = O200kModel::from_vocabulary(bytes).expect("official vocabulary parsing");
        assert_eq!(model.get_vocab_size(), MERGEABLE_VOCAB_SIZE);
    }

    #[test]
    fn known_o200k_token_counts_are_exact() {
        assert_eq!(count_tokens("").expect("empty token count"), 0);
        assert_eq!(count_tokens("hello world").expect("ascii token count"), 2);
        assert_eq!(
            count_tokens("Hello, world!").expect("punctuation token count"),
            4
        );
    }

    #[test]
    fn byte_level_mapping_is_bijective() {
        for byte in 0..=u8::MAX {
            let character = byte_to_level_character(byte);
            assert_eq!(byte_level_char_to_byte(character), Some(byte));
        }
    }

    #[test]
    fn base64_decoder_rejects_malformed_input() {
        assert!(decode_base64("A===").is_err());
        assert!(decode_base64("AA=A").is_err());
        assert!(decode_base64("!!!!").is_err());
        assert_eq!(decode_base64("aGVsbG8=").expect("hello base64"), b"hello");
    }
}
