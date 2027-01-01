// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! wallet2 `unsigned_tx_set` decode + signed/key-image encode.
//!
//! Decode (decryption) is VERIFIED against a real stagenet fixture in the host
//! crate `monero-cold-core` (`txset::tests`). The same logic is inlined here:
//!
//!   "Monero unsigned tx set" || ver || iv(8) || chacha20_ct || authsig(64)
//!   chacha key = cryptonight_hash_v0(view_secret) (cn_slow_hash v0, kdf_rounds 1)
//!   amounts are LEB128 varints; addresses are spend_pub(32)||view_pub(32).
//!
//! cn_slow_hash needs CryptoNight, taken straight from upstream Cuprate
//! (`cuprate-cryptonight`). KeyOS is a std target, so the crate builds for the
//! device unmodified and there is nothing to vendor or keep in parity.

use std::{collections::HashMap, sync::Mutex};

use super::{keys::MoneroKeys, signer, Error, Network, Recipient, Result, TxSummary};

const MAX_VECTOR_ITEMS: usize = 256;
const MAX_SELECTED_TRANSFERS: usize = 4_096;
const MAX_ORIGINAL_ADDRESS_BYTES: usize = 512;

pub const MAGIC_UNSIGNED: &[u8] = b"Monero unsigned tx set";
pub const MAGIC_SIGNED: &[u8] = b"Monero signed tx set";
pub const MAGIC_OUTPUTS: &[u8] = b"Monero output export";
pub const MAGIC_KEY_IMAGES: &[u8] = b"Monero key image export";

/// wallet2 derives the chacha file key as `cn_slow_hash_v0(view_secret)` with
/// kdf_rounds = 1. CryptoNight is memory-hard and there is no AES hardware on the
/// Cortex-A5, so this costs several seconds in software — and the input (the wallet
/// view secret) never changes. Memoize it so only the FIRST decrypt/encrypt in a
/// session pays the cost; the key-image sync, unsigned-tx review, and signing after
/// it are instant. Call `warm_chacha_key` once at startup to absorb even that first
/// hit while the user is still navigating.
static CHACHA_KEY_CACHE: Mutex<Option<HashMap<[u8; 32], [u8; 32]>>> = Mutex::new(None);

/// Memoized `cn_slow_hash_v0(view_secret)` → 32-byte chacha key.
pub fn chacha_key(view_secret: &[u8; 32]) -> [u8; 32] {
    {
        let guard = CHACHA_KEY_CACHE.lock().unwrap();
        if let Some(cache) = guard.as_ref().and_then(|cache| cache.get(view_secret)) {
            return *cache;
        }
    }
    let k = cuprate_cryptonight::cryptonight_hash_v0(view_secret);
    let mut guard = CHACHA_KEY_CACHE.lock().unwrap();
    guard
        .get_or_insert_with(HashMap::new)
        .insert(*view_secret, k);
    k
}

/// Precompute and cache the chacha key (call from a background thread at launch).
pub fn warm_chacha_key(view_secret: &[u8; 32]) {
    let _ = chacha_key(view_secret);
}

/// A parsed unsigned tx set, holding the review summary.
pub struct UnsignedTxSet {
    pub network: Network,
    summary: TxSummary,
}

impl UnsignedTxSet {
    /// Decrypt a wallet2 `unsigned_tx_set` and summarize the transaction the
    /// signer builds from it (simulator/host path).
    pub fn parse(file: &[u8], keys: &MoneroKeys, network: Network) -> Result<Self> {
        let pt = decrypt(file, &keys.view_secret_bytes())?;
        let spans =
            parse_construction_data(&pt).ok_or_else(|| Error::Parse("construction_data".into()))?;
        let tx = signer::build_tx(&pt, &spans, keys, network)?;
        let summary = TxSummary {
            network,
            amount_atomic: tx.recipients.iter().map(|r| r.amount_atomic).sum(),
            change_atomic: tx.change,
            fee_atomic: tx.fee,
            // The signer always adds a change output, even for no change.
            output_count: tx.recipients.len() + 1,
            recipients: tx.recipients,
            subaddr_account: spans.subaddr_account,
            subaddr_indices: spans.subaddr_indices,
        };
        Ok(Self { network, summary })
    }

    pub fn summary(&self) -> &TxSummary {
        &self.summary
    }
}

// ---------------------------------------------------------------------------
// Host/sim decode internals
// ---------------------------------------------------------------------------

/// Decrypt a wallet2 `unsigned_tx_set` (default magic).
pub fn decrypt(file: &[u8], view_secret: &[u8; 32]) -> Result<Vec<u8>> {
    decrypt_with_magic(file, view_secret, MAGIC_UNSIGNED)
}

/// Decrypt any wallet2 chacha-framed export (unsigned tx, outputs, key images)
/// for the given magic. Bounds-checked + auth-signature-verified.
pub fn decrypt_with_magic(file: &[u8], view_secret: &[u8; 32], magic: &[u8]) -> Result<Vec<u8>> {
    use chacha20::cipher::generic_array::GenericArray;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20Legacy;
    use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};

    const AUTH_SIG_LEN: usize = 64;
    if !file.starts_with(magic) {
        return Err(Error::Parse(
            "not a Monero unsigned tx set (bad magic)".into(),
        ));
    }
    // Bounds: need magic + version byte + iv(8) + sig(64). Guards a magic-only file.
    if file.len() <= magic.len() {
        return Err(Error::Parse("unsigned tx set too short".into()));
    }
    let body = &file[magic.len() + 1..]; // skip magic + version byte
    if body.len() < 8 + AUTH_SIG_LEN {
        return Err(Error::Parse("unsigned tx set too short".into()));
    }

    // The 64-byte signature is appended in the clear after `iv ‖ ciphertext`.
    // Verify it (the file must come from the paired view key) before decrypting.
    let sig_start = body.len() - AUTH_SIG_LEN;
    let blob = &body[..sig_start]; // iv ‖ ciphertext
    let mut sig = [0u8; AUTH_SIG_LEN];
    sig.copy_from_slice(&body[sig_start..]);
    let view_pub = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(*view_secret))
        .compress()
        .to_bytes();
    let hash = super::keccak256(blob);
    if !verify_signature(&hash, &view_pub, &sig) {
        return Err(Error::Parse(
            "tx set authentication signature invalid".into(),
        ));
    }

    let iv = &blob[..8];
    let key = chacha_key(view_secret);
    let mut buf = blob[8..].to_vec(); // ciphertext only (sig already separated)
    ChaCha20Legacy::new(GenericArray::from_slice(&key), GenericArray::from_slice(iv))
        .apply_keystream(&mut buf);
    Ok(buf)
}

/// Verify Monero `generate_signature`: comm = r·G + c·pubk; accept iff
/// Hs(prefix ‖ pubk ‖ comm) == c.
fn verify_signature(prefix_hash: &[u8; 32], pubk: &[u8; 32], sig: &[u8; 64]) -> bool {
    use curve25519_dalek::{edwards::CompressedEdwardsY, edwards::EdwardsPoint, scalar::Scalar};
    let Some(pub_point) = CompressedEdwardsY(*pubk).decompress() else {
        return false;
    };
    let mut cb = [0u8; 32];
    let mut rb = [0u8; 32];
    cb.copy_from_slice(&sig[..32]);
    rb.copy_from_slice(&sig[32..]);
    let c = Scalar::from_bytes_mod_order(cb);
    let r = Scalar::from_bytes_mod_order(rb);
    let comm = (EdwardsPoint::mul_base(&r) + c * pub_point)
        .compress()
        .to_bytes();
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(prefix_hash);
    buf.extend_from_slice(pubk);
    buf.extend_from_slice(&comm);
    let c_prime = Scalar::from_bytes_mod_order(super::keccak256(&buf));
    c_prime == c
}

pub fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        let part = (b & 0x7f) as u64;
        if shift == 63 && part > 1 {
            return None;
        }
        value |= part << shift;
        if b & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

// --- tx_source_entry parsing (inputs) — mirrors monero-cold-core::txset ------
// One spent input, carrying the ring + the data the signer needs. Kept in sync
// with the host-tested ../../../monero-cold-core/src/txset.rs.

/// One ring member: absolute global output index + ctkey (output key + commitment).
#[derive(Clone)]
pub struct RingMember {
    pub global_index: u64,
    pub dest: [u8; 32],
    pub commitment: [u8; 32],
}

/// A parsed input (`tx_source_entry`): ring, real-output position, and the data
/// to derive the one-time key + recover the amount/mask for signing.
#[derive(Clone)]
pub struct ParsedSource {
    pub ring: Vec<RingMember>,
    pub real_output: u64,
    pub real_out_tx_key: [u8; 32],
    pub real_out_additional_tx_keys: Vec<[u8; 32]>,
    pub real_output_in_tx_index: u64,
    pub amount: u64,
    pub mask: [u8; 32],
}

// Bytes consumed by a `rct::multisig_kLRki` in a non-multisig source (4 keys).
// VERIFIED in monero-cold-core: the 129th byte belongs to the following
// `change_dts.original` string, so the source ends after exactly 128.
const MULTISIG_KLRKI_LEN: usize = 128;

fn read_u64_le(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(buf.get(*pos..end)?);
    *pos = end;
    Some(u64::from_le_bytes(a))
}

fn read_32(buf: &[u8], pos: &mut usize) -> Option<[u8; 32]> {
    let end = pos.checked_add(32)?;
    let mut a = [0u8; 32];
    a.copy_from_slice(buf.get(*pos..end)?);
    *pos = end;
    Some(a)
}

fn parse_source(buf: &[u8], pos: &mut usize) -> Option<ParsedSource> {
    let count = read_varint(buf, pos)? as usize;
    if count == 0 || count > MAX_VECTOR_ITEMS {
        return None;
    }
    let mut ring = Vec::with_capacity(count);
    for _ in 0..count {
        let _lead = *buf.get(*pos)?; // constant 0x02 element tag
        *pos += 1;
        let global_index = read_varint(buf, pos)?;
        let dest = read_32(buf, pos)?;
        let commitment = read_32(buf, pos)?;
        ring.push(RingMember {
            global_index,
            dest,
            commitment,
        });
    }
    let real_output = read_u64_le(buf, pos)?;
    let real_out_tx_key = read_32(buf, pos)?;
    let add = read_varint(buf, pos)? as usize;
    if add > MAX_VECTOR_ITEMS {
        return None;
    }
    let mut real_out_additional_tx_keys = Vec::with_capacity(add);
    for _ in 0..add {
        real_out_additional_tx_keys.push(read_32(buf, pos)?);
    }
    let real_output_in_tx_index = read_u64_le(buf, pos)?;
    let amount = read_u64_le(buf, pos)?;
    *pos += 1; // rct bool
    let mask = read_32(buf, pos)?;
    // wallet2 leaves this all zero unless the wallet is multisig, which this
    // signer doesn't support.
    let klrki_end = pos.checked_add(MULTISIG_KLRKI_LEN)?;
    if buf.get(*pos..klrki_end)?.iter().any(|b| *b != 0) {
        return None;
    }
    *pos = klrki_end;
    Some(ParsedSource {
        ring,
        real_output,
        real_out_tx_key,
        real_out_additional_tx_keys,
        real_output_in_tx_index,
        amount,
        mask,
    })
}

/// Parse the `sources` vector of the first `tx_construction_data`.
pub fn parse_sources(plaintext: &[u8]) -> Option<Vec<ParsedSource>> {
    let mut p = 0usize;
    read_varint(plaintext, &mut p)?; // version
    if read_varint(plaintext, &mut p)? == 0 {
        return None; // txes count
    }
    let n = read_varint(plaintext, &mut p)? as usize;
    if n == 0 || n > MAX_VECTOR_ITEMS {
        return None;
    }
    let mut sources = Vec::with_capacity(n);
    for _ in 0..n {
        sources.push(parse_source(plaintext, &mut p)?);
    }
    Some(sources)
}

// ---------------------------------------------------------------------------
// Encode side — wallet2 signed_tx_set packaging.
// VERIFIED in monero-cold-core (tests/from_scratch.rs): the assembled
// signed_tx_set loads into a real wallet2 watch-only wallet and the tx relays on
// stagenet. Inlined here for the simulator/host path; xous-gated like decode.
// ---------------------------------------------------------------------------

/// Monero `generate_signature(prefix_hash, pub, sec)` — the Schnorr signature
/// wallet2 appends to authenticated chacha blobs (and verifies on load).
///   k (nonce), comm = k·G, c = Hs(prefix_hash ‖ pub ‖ comm), r = k − c·sec
/// Returns c‖r (64 bytes). Nonce is derived deterministically (no random source
/// needed); the signature is valid regardless of nonce choice.
fn generate_signature(
    prefix_hash: &[u8; 32],
    pubk: &[u8; 32],
    sec: &curve25519_dalek::scalar::Scalar,
) -> [u8; 64] {
    use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
    let hs = |d: &[u8]| Scalar::from_bytes_mod_order(super::keccak256(d));
    let mut nbuf = sec.as_bytes().to_vec();
    nbuf.extend_from_slice(prefix_hash);
    let k = hs(&nbuf);
    let comm = EdwardsPoint::mul_base(&k).compress().to_bytes();
    let mut cbuf = Vec::with_capacity(96);
    cbuf.extend_from_slice(prefix_hash);
    cbuf.extend_from_slice(pubk);
    cbuf.extend_from_slice(&comm);
    let c = hs(&cbuf);
    let r = k - c * sec;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(c.as_bytes());
    sig[32..].copy_from_slice(r.as_bytes());
    sig
}

/// Encrypt + frame a tx set the way wallet2 does (inverse of [`decrypt`]):
///   `magic ‖ version ‖ iv(8) ‖ chacha20(pt) ‖ sig(64)`.
/// `view_secret` is the wallet view key; `view_pub` its public point.
pub fn encrypt_tx_set(
    plaintext: &[u8],
    view_secret: &[u8; 32],
    view_pub: &[u8; 32],
    magic: &[u8],
    version: u8,
    iv: [u8; 8],
) -> Vec<u8> {
    use chacha20::cipher::generic_array::GenericArray;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20Legacy;
    use curve25519_dalek::scalar::Scalar;

    let key = chacha_key(view_secret);
    let mut body = plaintext.to_vec();
    ChaCha20Legacy::new(
        GenericArray::from_slice(&key),
        GenericArray::from_slice(&iv),
    )
    .apply_keystream(&mut body);

    // blob (for the auth hash) = iv ‖ ciphertext-body
    let mut blob = Vec::with_capacity(8 + body.len() + 64);
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&body);
    let hash = super::keccak256(&blob); // cn_fast_hash = keccak256
    let sec = Scalar::from_bytes_mod_order(*view_secret);
    let sig = generate_signature(&hash, view_pub, &sec);

    let mut out = Vec::with_capacity(magic.len() + 1 + blob.len() + 64);
    out.extend_from_slice(magic);
    out.push(version);
    out.extend_from_slice(&blob);
    out.extend_from_slice(&sig);
    out
}

/// Byte spans (start,end) of the fields a signed `pending_tx` copies verbatim from
/// the first `tx_construction_data`, plus the full construction-data span.
#[derive(Debug, Clone)]
pub struct CdataSpans {
    pub cdata: (usize, usize),
    pub change_dts: (usize, usize),
    pub selected_transfers: (usize, usize),
    pub dests: (usize, usize),
    pub subaddr_account: u32,
    pub subaddr_indices: Vec<u32>,
}

fn skip_dest(b: &[u8], p: &mut usize) -> Option<()> {
    // tx_destination_entry: original(varint len+str) amount(varint) addr(64)
    //                        is_subaddress(1) is_integrated(1)
    let ol = read_varint(b, p)? as usize;
    if ol > MAX_ORIGINAL_ADDRESS_BYTES {
        return None;
    }
    *p = p.checked_add(ol)?;
    read_varint(b, p)?; // amount
    *p = p.checked_add(64 + 2)?;
    if *p > b.len() {
        return None;
    }
    Some(())
}

/// Parse the first `tx_construction_data` and return the spans of the fields the
/// `signed_tx_set` reuses. Layout (wallet2.h): sources, change_dts, splitted_dsts,
/// selected_transfers, extra, unlock_time(u64-LE), construction_flags(1),
/// rct_config(version+2 varints), dests, subaddr_account, subaddr_indices.
pub fn parse_construction_data(pt: &[u8]) -> Option<CdataSpans> {
    let mut p = 0usize;
    read_varint(pt, &mut p)?; // set version
    read_varint(pt, &mut p)?; // txes count
    let cdata_start = p;
    // sources
    let nsrc = read_varint(pt, &mut p)? as usize;
    if nsrc == 0 || nsrc > MAX_VECTOR_ITEMS {
        return None;
    }
    for _ in 0..nsrc {
        parse_source(pt, &mut p)?;
    }
    // change_dts
    let cd_s = p;
    skip_dest(pt, &mut p)?;
    let change_dts = (cd_s, p);
    // splitted_dsts
    let nsd = read_varint(pt, &mut p)? as usize;
    if nsd > MAX_VECTOR_ITEMS {
        return None;
    }
    for _ in 0..nsd {
        skip_dest(pt, &mut p)?;
    }
    // selected_transfers (vec<size_t> as varints)
    let st_s = p;
    let nst = read_varint(pt, &mut p)? as usize;
    if nst > MAX_SELECTED_TRANSFERS {
        return None;
    }
    for _ in 0..nst {
        read_varint(pt, &mut p)?;
    }
    let selected_transfers = (st_s, p);
    // extra
    let ex = read_varint(pt, &mut p)? as usize;
    p = p.checked_add(ex)?;
    // unlock_time (8-byte LE)
    p = p.checked_add(8)?;
    // construction_flags (1)
    p = p.checked_add(1)?;
    // rct_config: version + range_proof_type + bp_version
    read_varint(pt, &mut p)?;
    read_varint(pt, &mut p)?;
    read_varint(pt, &mut p)?;
    // dests
    let de_s = p;
    let nd = read_varint(pt, &mut p)? as usize;
    if nd > MAX_VECTOR_ITEMS {
        return None;
    }
    for _ in 0..nd {
        skip_dest(pt, &mut p)?;
    }
    let dests = (de_s, p);
    // subaddr_account: wallet2 declares FIELD(subaddr_account) on a uint32_t, which in
    // binary_archive is a FIXED 4-byte little-endian int (NOT a varint). Reading it as a
    // varint drops 3 bytes whenever the account byte is < 0x80, truncating the cdata span
    // and making wallet2 reject the whole signed_tx_set ("Failed to deserialize").
    let account_end = p.checked_add(4)?;
    let mut account = [0u8; 4];
    account.copy_from_slice(pt.get(p..account_end)?);
    let subaddr_account = u32::from_le_bytes(account);
    p = account_end;
    // subaddr_indices (set<uint32_t>: count varint + each element varint)
    let nsi = read_varint(pt, &mut p)? as usize;
    if nsi > 4096 {
        return None;
    }
    let mut subaddr_indices = Vec::with_capacity(nsi);
    for _ in 0..nsi {
        subaddr_indices.push(read_varint(pt, &mut p)? as u32);
    }
    if p > pt.len() {
        return None;
    }
    Some(CdataSpans {
        cdata: (cdata_start, p),
        change_dts,
        selected_transfers,
        dests,
        subaddr_account,
        subaddr_indices,
    })
}

/// A structurally-parsed `tx_destination_entry` (a real recipient).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestEntry {
    pub amount: u64,
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
    pub is_subaddress: bool,
    pub is_integrated: bool,
    pub original: String,
}

/// Structurally parse a `dests` span (count varint + entries). `dests` holds the
/// user's recipients only (change is separate), so every entry is a real payment.
pub fn parse_dest_entries(pt: &[u8], span: (usize, usize)) -> Option<Vec<DestEntry>> {
    let mut p = span.0;
    let n = read_varint(pt, &mut p)? as usize;
    if n > MAX_VECTOR_ITEMS {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        // original(varint len+str) amount(varint) addr(spend32+view32)
        //   is_subaddress(1) is_integrated(1)
        let ol = read_varint(pt, &mut p)? as usize;
        if ol > MAX_ORIGINAL_ADDRESS_BYTES {
            return None;
        }
        let original_end = p.checked_add(ol)?;
        let original = String::from_utf8_lossy(pt.get(p..original_end)?).into_owned();
        p = original_end;
        let amount = read_varint(pt, &mut p)?;
        let spend_pub = read_32(pt, &mut p)?;
        let view_pub = read_32(pt, &mut p)?;
        let is_subaddress = *pt.get(p)? != 0;
        p += 1;
        let is_integrated = *pt.get(p)? != 0;
        p += 1;
        if p > span.1 {
            return None;
        }
        out.push(DestEntry {
            amount,
            spend_pub,
            view_pub,
            is_subaddress,
            is_integrated,
            original,
        });
    }
    Some(out)
}

/// Turn parsed `dests` into the recipients the user reviews (SFT-8768).
///
/// The signer pays `spend_pub`/`view_pub`, so the address shown must be built
/// from those keys on the device. wallet2's `original` string is free text
/// written by the phone: a compromised Cake could put the user's intended
/// address there while the keys pay someone else. It is therefore never
/// displayed; when it is present it must equal the derived address, or the
/// whole tx set is rejected. Integrated addresses (which the signer cannot pay
/// with their payment ID) and keys that are not valid points are rejected too.
pub fn verified_recipients(dests: &[DestEntry], network: Network) -> Result<Vec<Recipient>> {
    use curve25519_dalek::edwards::CompressedEdwardsY;

    let mut out = Vec::with_capacity(dests.len());
    for (i, d) in dests.iter().enumerate() {
        let n = i + 1;
        if d.is_integrated {
            return Err(Error::Unsupported(format!(
                "recipient {n} is an integrated address, which this signer cannot pay"
            )));
        }
        if CompressedEdwardsY(d.spend_pub).decompress().is_none()
            || CompressedEdwardsY(d.view_pub).decompress().is_none()
        {
            return Err(Error::Parse(format!(
                "recipient {n} keys are not valid Monero public keys"
            )));
        }
        let address = if d.is_subaddress {
            super::address::subaddress_address(network, &d.spend_pub, &d.view_pub)
        } else {
            super::address::primary_address(network, &d.spend_pub, &d.view_pub)
        };
        if !d.original.is_empty() && d.original != address {
            return Err(Error::Parse(format!(
                "recipient {n} address shown by the wallet does not match the keys being paid"
            )));
        }
        out.push(Recipient {
            address,
            amount_atomic: d.amount,
            spend_pub: d.spend_pub,
            view_pub: d.view_pub,
            is_subaddress: d.is_subaddress,
        });
    }
    Ok(out)
}

/// Encode a wallet2 key-image export blob for the watch-only wallet. Not yet
/// wired (the signed_tx_set already marks inputs spent via `selected_transfers`,
/// so key-image export is only needed for incremental refresh). TODO.
pub fn encode_key_images(_images: &[([u8; 32], [u8; 64])], _view_key_hex: &str) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "key image export encode not implemented yet".into(),
    ))
}

#[cfg(test)]
mod cryptonight_tests {
    /// Official Monero `tests-slow.txt` vector for CryptoNight v0.
    ///
    /// This is the KDF behind every wallet2 txset chacha key, so a wrong answer
    /// here means nothing from Cake decrypts. Pinning the vector keeps that
    /// guarantee attached to *this* app rather than to whichever crate supplies
    /// the hash — it survived the switch from the hand-patched no_std vendor
    /// copy to upstream `cuprate-cryptonight`, and would catch a bad bump.
    ///
    /// Source: monero-project/monero `tests/hash/tests-slow.txt`.
    #[test]
    fn cryptonight_v0_matches_the_monero_vector() {
        let cases = [
            (
                "6465206f6d6e69627573206475626974616e64756d",
                "2f8e3df40bd11f9ac90c743ca8e32bb391da4fb98612aa3b6cdc639ee00b31f5",
            ),
            (
                "6162756e64616e732063617574656c61206e6f6e206e6f636574",
                "722fa8ccd594d40e4a41f3822734304c8d5eff7e1b528408e2229da38ba553c4",
            ),
        ];
        for (input, expected) in cases {
            let got = cuprate_cryptonight::cryptonight_hash_v0(&hex::decode(input).unwrap());
            assert_eq!(hex::encode(got), expected, "input {input}");
        }
    }
}

/// The review screen must show the address the signer actually pays (SFT-8768)
/// and the change and fee of the transaction it signs (SFT-9193).
#[cfg(test)]
mod review_integrity_tests {
    use super::*;
    use crate::monero::keys::{subaddress_secret, MoneroKeys};
    use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};

    const DEMO_UNSIGNED: &[u8] = include_bytes!("../../resources/demo_unsigned_monero_tx");

    /// Keys matching the stagenet fixture (see `signer::port_tests`).
    fn fixture_keys() -> MoneroKeys {
        let spend_secret = Scalar::from_bytes_mod_order([0x11u8; 32]);
        let view_secret =
            Scalar::from_bytes_mod_order(crate::monero::keccak256(spend_secret.as_bytes()));
        MoneroKeys {
            spend_secret,
            view_secret,
        }
    }

    fn point(n: u64) -> [u8; 32] {
        EdwardsPoint::mul_base(&Scalar::from(n))
            .compress()
            .to_bytes()
    }

    fn dest(original: String, spend: [u8; 32], view: [u8; 32]) -> DestEntry {
        DestEntry {
            amount: 1_000,
            spend_pub: spend,
            view_pub: view,
            is_subaddress: false,
            is_integrated: false,
            original,
        }
    }

    /// Re-encrypt a plaintext tx set exactly as the phone would.
    fn reframe(pt: &[u8], keys: &MoneroKeys) -> Vec<u8> {
        let version = DEMO_UNSIGNED[MAGIC_UNSIGNED.len()];
        encrypt_tx_set(
            pt,
            &keys.view_secret_bytes(),
            &keys.public_view(),
            MAGIC_UNSIGNED,
            version,
            [7u8; 8],
        )
    }

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while v >= 0x80 {
            out.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
        out
    }

    /// The fixture's plaintext, and where its first source ends.
    fn fixture_plaintext(keys: &MoneroKeys) -> (Vec<u8>, usize) {
        let pt = decrypt(DEMO_UNSIGNED, &keys.view_secret_bytes()).unwrap();
        let mut p = 0;
        for _ in 0..3 {
            read_varint(&pt, &mut p).unwrap(); // version, txes count, sources count
        }
        parse_source(&pt, &mut p).unwrap();
        (pt, p)
    }

    fn is_refused(pt: &[u8], keys: &MoneroKeys) -> bool {
        let file = reframe(pt, keys);
        let review = UnsignedTxSet::parse(&file, keys, Network::Stagenet);
        let signed = signer::build_signed_tx_set(&file, keys, Network::Stagenet);
        assert_eq!(review.is_err(), signed.is_err());
        review.is_err()
    }

    /// Review and sign `pt`, and check the review against what the signed
    /// transaction does, read from its bytes with the view key the way Cake
    /// would. Returns the summary.
    fn review_checked_against_the_signed_tx(pt: &[u8], keys: &MoneroKeys) -> TxSummary {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        use monero_wallet::{
            extra::Extra,
            ringct::EncryptedAmount,
            transaction::{NotPruned, Transaction},
        };

        let file = reframe(pt, keys);
        let set = UnsignedTxSet::parse(&file, keys, Network::Stagenet).unwrap();
        let shown = set.summary().clone();

        let signed = signer::build_signed_tx_set(&file, keys, Network::Stagenet).unwrap();
        let plain = decrypt_with_magic(&signed, &keys.view_secret_bytes(), MAGIC_SIGNED).unwrap();
        let mut rest = &plain[3..]; // set version, ptx count, pending_tx version
        let tx = Transaction::<NotPruned>::read(&mut rest).unwrap();
        let Transaction::V2 {
            prefix,
            proofs: Some(proofs),
        } = tx
        else {
            panic!("not a RingCT transaction");
        };

        // The fee on chain, and the one Cake is told (after the 8-byte dust).
        assert_eq!(shown.fee_atomic, proofs.base.fee);
        assert_eq!(rest[8..16], proofs.base.fee.to_le_bytes());
        assert_eq!(shown.output_count, prefix.outputs.len());

        let (tx_keys, _) = Extra::read(&mut &prefix.extra[..]).unwrap().keys().unwrap();
        let shared = (keys.view_secret * tx_keys[0].into()).mul_by_cofactor();
        let main = EdwardsPoint::mul_base(&keys.spend_secret);
        // The first address of the account the spend comes from.
        let spent_from = match shown.subaddr_account {
            0 => main,
            n => main + EdwardsPoint::mul_base(&subaddress_secret(&keys.view_secret_bytes(), n, 0)),
        };
        let mut received = Vec::new();
        for (i, output) in prefix.outputs.iter().enumerate() {
            let mut data = shared.compress().to_bytes().to_vec();
            data.extend_from_slice(&varint(i as u64));
            let secret = crate::monero::keccak256(&data);
            let secret = Scalar::from_bytes_mod_order(secret);
            let key = CompressedEdwardsY(output.key.to_bytes())
                .decompress()
                .unwrap();
            let paid_to = key - EdwardsPoint::mul_base(&secret);
            if paid_to != main && paid_to != spent_from {
                continue;
            }
            let EncryptedAmount::Compact { amount } = proofs.base.encrypted_amounts[i] else {
                panic!("not a compact amount");
            };
            let pad = crate::monero::keccak256(&[&b"amount"[..], secret.as_bytes()].concat());
            let pad = u64::from_le_bytes(pad[..8].try_into().unwrap());
            let amount = u64::from_le_bytes(amount) ^ pad;
            received.push((paid_to.compress().to_bytes(), amount));
        }

        // What comes back to this wallet: the change, to the account the spend
        // comes from, and any payment to the main address.
        let own = crate::monero::address::primary_address(
            Network::Stagenet,
            &keys.public_spend(),
            &keys.public_view(),
        );
        let mut expected = vec![(spent_from.compress().to_bytes(), shown.change_atomic)];
        expected.extend(
            shown
                .recipients
                .iter()
                .filter(|r| r.address == own)
                .map(|r| (r.spend_pub, r.amount_atomic)),
        );
        received.sort_unstable();
        expected.sort_unstable();
        assert_eq!(received, expected);

        let total_in: u64 = parse_sources(pt).unwrap().iter().map(|s| s.amount).sum();
        assert_eq!(
            total_in,
            shown.amount_atomic + shown.change_atomic + shown.fee_atomic
        );
        shown
    }

    #[test]
    fn change_and_fee_are_those_of_the_signed_transaction() {
        let keys = fixture_keys();
        let (pt, _) = fixture_plaintext(&keys);
        let shown = review_checked_against_the_signed_tx(&pt, &keys);
        assert!(shown.change_atomic > 0 && shown.fee_atomic > 0);

        // The phone's own change entry has no say in what is shown.
        let spans = parse_construction_data(&pt).unwrap();
        let (start, end) = spans.change_dts;
        let mut amount = start;
        let original = read_varint(&pt, &mut amount).unwrap() as usize;
        amount += original;
        let mut address = amount;
        let theirs = read_varint(&pt, &mut address).unwrap();
        assert_eq!(address + 64 + 2, end);
        let mut edited = pt[..amount].to_vec();
        edited.extend_from_slice(&varint(theirs + 1_000_000_000_000));
        edited.extend_from_slice(&pt[address..]);
        assert_eq!(review_checked_against_the_signed_tx(&edited, &keys), shown);
    }

    #[test]
    fn change_goes_back_to_the_account_the_spend_comes_from() {
        let keys = fixture_keys();
        let (mut pt, source_end) = fixture_plaintext(&keys);
        let shown = review_checked_against_the_signed_tx(&pt, &keys);

        // Move the spent output to subaddress (1, 0) of the same wallet.
        let offset = subaddress_secret(&keys.view_secret_bytes(), 1, 0);
        let source = parse_sources(&pt).unwrap().remove(0);
        let real = source.ring[source.real_output as usize].dest;
        let moved = curve25519_dalek::edwards::CompressedEdwardsY(real)
            .decompress()
            .unwrap()
            + EdwardsPoint::mul_base(&offset);
        let at = pt[..source_end]
            .windows(32)
            .position(|w| w == real.as_slice())
            .unwrap();
        pt[at..at + 32].copy_from_slice(moved.compress().as_bytes());
        let account = parse_construction_data(&pt).unwrap().dests.1;
        pt[account..account + 4].copy_from_slice(&1u32.to_le_bytes());

        let moved = review_checked_against_the_signed_tx(&pt, &keys);
        assert_eq!(moved.subaddr_account, 1);
        assert_eq!(moved.change_atomic, shown.change_atomic);
        assert_eq!(moved.fee_atomic, shown.fee_atomic);
    }

    #[test]
    fn false_input_amounts_and_multisig_data_are_refused() {
        let keys = fixture_keys();
        let (pt, source_end) = fixture_plaintext(&keys);
        assert!(!is_refused(&pt, &keys));

        // amount (8), rct flag (1), mask (32), multisig_kLRki
        let multisig = source_end - MULTISIG_KLRKI_LEN;
        let amount = multisig - 32 - 1 - 8;
        let stated = u64::from_le_bytes(pt[amount..amount + 8].try_into().unwrap());
        let mut edited = pt.clone();
        edited[amount..amount + 8].copy_from_slice(&(stated + 1).to_le_bytes());
        assert!(is_refused(&edited, &keys));

        for at in [multisig, source_end - 1] {
            let mut edited = pt.clone();
            edited[at] = 1;
            assert!(is_refused(&edited, &keys));
        }
    }

    #[test]
    fn recipient_address_is_derived_from_the_paid_keys() {
        let (spend, view) = (point(3), point(5));
        let derived = crate::monero::address::primary_address(Network::Stagenet, &spend, &view);

        // No display string: the derived address is shown.
        let r =
            verified_recipients(&[dest(String::new(), spend, view)], Network::Stagenet).unwrap();
        assert_eq!(r[0].address, derived);
        assert_eq!(r[0].amount_atomic, 1_000);

        // A matching display string is accepted.
        let r =
            verified_recipients(&[dest(derived.clone(), spend, view)], Network::Stagenet).unwrap();
        assert_eq!(r[0].address, derived);

        // Subaddress keys derive the subaddress form.
        let mut sub = dest(String::new(), spend, view);
        sub.is_subaddress = true;
        let r = verified_recipients(&[sub], Network::Stagenet).unwrap();
        assert_eq!(
            r[0].address,
            crate::monero::address::subaddress_address(Network::Stagenet, &spend, &view)
        );
    }

    #[test]
    fn display_string_that_differs_from_the_paid_keys_is_rejected() {
        // The user expects to pay `expected`; the keys pay someone else.
        let expected =
            crate::monero::address::primary_address(Network::Stagenet, &point(3), &point(5));
        let spoofed = dest(expected, point(7), point(9));
        assert!(verified_recipients(&[spoofed], Network::Stagenet).is_err());

        // Same keys, address for another network: also a mismatch.
        let mainnet =
            crate::monero::address::primary_address(Network::Mainnet, &point(3), &point(5));
        assert!(
            verified_recipients(&[dest(mainnet, point(3), point(5))], Network::Stagenet).is_err()
        );
    }

    #[test]
    fn integrated_and_invalid_point_recipients_are_rejected() {
        let mut integrated = dest(String::new(), point(3), point(5));
        integrated.is_integrated = true;
        assert!(verified_recipients(&[integrated], Network::Stagenet).is_err());

        // y = 2 is not on the curve.
        let mut bad = [0u8; 32];
        bad[0] = 2;
        assert!(curve25519_dalek::edwards::CompressedEdwardsY(bad)
            .decompress()
            .is_none());
        assert!(
            verified_recipients(&[dest(String::new(), bad, point(5))], Network::Stagenet).is_err()
        );
        assert!(
            verified_recipients(&[dest(String::new(), point(3), bad)], Network::Stagenet).is_err()
        );
    }

    /// End to end on the real stagenet fixture: swap the keys a recipient is
    /// paid to while leaving wallet2's display string alone. Neither the review
    /// parse nor the signer may accept it.
    #[test]
    fn spoofed_fixture_is_rejected_by_review_and_signer() {
        let keys = fixture_keys();
        let pt = decrypt(DEMO_UNSIGNED, &keys.view_secret_bytes()).unwrap();
        let spans = parse_construction_data(&pt).unwrap();
        let dests = parse_dest_entries(&pt, spans.dests).unwrap();
        assert!(!dests.is_empty());

        // Untampered: every shown address is the one derived from the paid keys.
        let set = UnsignedTxSet::parse(DEMO_UNSIGNED, &keys, Network::Stagenet).unwrap();
        for (shown, d) in set.summary().recipients.iter().zip(&dests) {
            let derived = if d.is_subaddress {
                crate::monero::address::subaddress_address(
                    Network::Stagenet,
                    &d.spend_pub,
                    &d.view_pub,
                )
            } else {
                crate::monero::address::primary_address(
                    Network::Stagenet,
                    &d.spend_pub,
                    &d.view_pub,
                )
            };
            assert_eq!(shown.address, derived);
            assert_eq!(shown.amount_atomic, d.amount);
        }

        // Give the first recipient a display string for the address the user
        // expects, and point its keys somewhere else.
        let expected = set.summary().recipients[0].address.clone();
        let mut tampered = Vec::new();
        let mut p = spans.dests.0;
        let n = read_varint(&pt, &mut p).unwrap();
        assert!(n >= 1);
        let entry_start = p;
        let ol = read_varint(&pt, &mut p).unwrap() as usize;
        let rest_start = p + ol; // amount varint + keys + flags + later entries
        tampered.extend_from_slice(&pt[..entry_start]);
        tampered.extend_from_slice(&varint(expected.len() as u64));
        tampered.extend_from_slice(expected.as_bytes());
        let mut q = rest_start;
        read_varint(&pt, &mut q).unwrap(); // amount
        tampered.extend_from_slice(&pt[rest_start..q]);
        tampered.extend_from_slice(&point(7)); // attacker spend key
        tampered.extend_from_slice(&point(9)); // attacker view key
        tampered.extend_from_slice(&pt[q + 64..]);

        // Sanity: the tampered set still parses structurally, with the swap in place.
        let t_spans = parse_construction_data(&tampered).expect("tampered set still parses");
        let t_dests = parse_dest_entries(&tampered, t_spans.dests).unwrap();
        assert_eq!(t_dests[0].original, expected);
        assert_eq!(t_dests[0].spend_pub, point(7));

        let file = reframe(&tampered, &keys);
        assert!(UnsignedTxSet::parse(&file, &keys, Network::Stagenet).is_err());
        assert!(signer::build_signed_tx_set(&file, &keys, Network::Stagenet).is_err());

        // Control: the untampered plaintext, reframed the same way, still signs.
        let control = reframe(&pt, &keys);
        assert!(UnsignedTxSet::parse(&control, &keys, Network::Stagenet).is_ok());
    }
}
