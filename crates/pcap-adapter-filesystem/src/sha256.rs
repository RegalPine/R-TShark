//! Minimal streaming SHA-256 (FIPS 180-4), pure standard library.
//!
//! The workspace takes no hashing dependency (PCAP-PLAN-001 C-02), and capture
//! content digests must be computed block by block because a capture file can
//! be far larger than what fits in memory (PCAP-SD-002 §3.2). The algorithm
//! mirrors the verified test-only implementation in `tests/fixtures/synth.rs`;
//! this variant feeds bytes incrementally instead of collecting the message.
const ROUND_CONSTANTS: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// One block compression, the shared core of the digest.
fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut word = [0u32; 64];
    for index in 0..16 {
        word[index] = u32::from_be_bytes([
            block[index * 4],
            block[index * 4 + 1],
            block[index * 4 + 2],
            block[index * 4 + 3],
        ]);
    }
    for index in 16..64 {
        let s0 = word[index - 15].rotate_right(7)
            ^ word[index - 15].rotate_right(18)
            ^ (word[index - 15] >> 3);
        let s1 = word[index - 2].rotate_right(17)
            ^ word[index - 2].rotate_right(19)
            ^ (word[index - 2] >> 10);
        word[index] = word[index - 16]
            .wrapping_add(s0)
            .wrapping_add(word[index - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    let (mut e, mut f, mut g, mut h) = (state[4], state[5], state[6], state[7]);
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choose = (e & f) ^ ((!e) & g);
        let first = h
            .wrapping_add(s1)
            .wrapping_add(choose)
            .wrapping_add(ROUND_CONSTANTS[index])
            .wrapping_add(word[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let second = s0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(first);
        d = c;
        c = b;
        b = a;
        a = first.wrapping_add(second);
    }
    for (slot, value) in [a, b, c, d, e, f, g, h].into_iter().zip(state.iter_mut()) {
        *value = value.wrapping_add(slot);
    }
}

/// Streaming SHA-256 digester: `update` any number of chunks, then `finalize`.
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    total_bytes: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffered: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        let mut rest = data;
        if self.buffered > 0 {
            let take = rest.len().min(64 - self.buffered);
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&rest[..take]);
            self.buffered += take;
            rest = &rest[take..];
            if self.buffered == 64 {
                compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }
        let whole_blocks = rest.len() / 64;
        for index in 0..whole_blocks {
            compress(&mut self.state, &rest[index * 64..(index + 1) * 64]);
        }
        rest = &rest[whole_blocks * 64..];
        if !rest.is_empty() {
            self.buffer[..rest.len()].copy_from_slice(rest);
            self.buffered = rest.len();
        }
    }

    /// Applies the FIPS 180-4 padding and renders the lowercase hex digest.
    pub fn finalize(mut self) -> String {
        let bits = self.total_bytes.wrapping_mul(8);
        let mut tail = self.buffer[..self.buffered].to_vec();
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(&bits.to_be_bytes());
        // The padding above leaves whole blocks only, and saying so keeps a
        // padding bug from turning into a silently skipped tail.
        debug_assert_eq!(tail.len() % 64, 0, "SHA-256 padding leaves a tail");
        for block in tail.as_chunks::<64>().0 {
            compress(&mut self.state, block);
        }
        self.state
            .iter()
            .map(|word| format!("{word:08x}"))
            .collect::<String>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(chunks: &[&[u8]]) -> String {
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hasher.finalize()
    }

    #[test]
    fn matches_the_published_vectors() {
        assert_eq!(
            digest(&[b""]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest(&[b"abc"]),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // A two-block message exercises the padding path as well.
        assert_eq!(
            digest(&[&[b'a'; 100][..]]),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e"
        );
    }

    #[test]
    fn chunk_boundaries_do_not_change_the_digest() {
        let message: Vec<u8> = (0..1_000u32).map(|index| (index % 251) as u8).collect();
        let whole = digest(&[&message]);
        for chunk_size in [1, 7, 63, 64, 65, 333] {
            let chunks: Vec<&[u8]> = message.chunks(chunk_size).collect();
            assert_eq!(digest(&chunks), whole, "chunk size {chunk_size}");
        }
    }
}
