//! Domain-separated BLAKE3 Merkle Mountain Range (MMR) accumulator.
//!
//! Ported from `evaporchain-crypto/src/accumulator.rs` including:
//! - H4: distinct domain-separation tags for leaves vs. internal nodes
//! - H3: strict `mmr_size` structural validation in `verify`

use serde::{Deserialize, Serialize};

/// Domain tag for leaf hashes (disposition / erasure events).
pub const LEAF_DST: &[u8] = b"erasure-proof:leaf:v1\0";

/// Domain tag for internal MMR node pairs.
pub const MMR_NODE_DST: &[u8] = b"erasure-proof:mmr:node:v1\0";

/// Compute a domain-separated leaf hash from arbitrary serialized payload bytes.
pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEAF_DST);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Position of a leaf in the MMR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MMRPosition {
    pub leaf_index: u64,
    pub mmr_size: u64,
}

/// Inclusion proof for a leaf in the MMR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MMRProof {
    pub leaf_index: u64,
    pub mmr_size: u64,
    pub siblings: Vec<[u8; 32]>,
    pub peak_hashes: Vec<[u8; 32]>,
    pub peak_index: usize,
}

/// Append-only Merkle Mountain Range accumulator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleMountainRange {
    nodes: Vec<[u8; 32]>,
    leaf_count: u64,
}

impl MerkleMountainRange {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a 32-byte leaf hash and return its position.
    pub fn append(&mut self, leaf_hash: [u8; 32]) -> MMRPosition {
        let leaf_index = self.leaf_count;
        self.nodes.push(leaf_hash);
        let mut pos = self.nodes.len() - 1;
        let mut height = 0u32;
        let mut current = leaf_hash;

        while (leaf_index >> height) & 1 == 1 {
            let left_size = (1u64 << (height + 1)) - 1;
            let left_pos = pos as u64 - left_size;
            let left_hash = self.nodes[left_pos as usize];

            current = hash_pair(&left_hash, &current);
            self.nodes.push(current);
            pos = self.nodes.len() - 1;
            height += 1;
        }

        self.leaf_count += 1;

        MMRPosition {
            leaf_index,
            mmr_size: self.nodes.len() as u64,
        }
    }

    /// Compute the MMR root by bagging peaks right-to-left.
    pub fn root(&self) -> [u8; 32] {
        self.bagged_root(self.leaf_count)
    }

    /// Root as it was when the MMR held `leaf_count` leaves (`None` if zero or too many).
    pub fn root_at(&self, leaf_count: u64) -> Option<[u8; 32]> {
        (1..=self.leaf_count)
            .contains(&leaf_count)
            .then(|| self.bagged_root(leaf_count))
    }

    fn bagged_root(&self, leaf_count: u64) -> [u8; 32] {
        let peaks: Vec<_> = peak_positions(leaf_count)
            .iter()
            .map(|&pos| self.nodes[pos as usize])
            .collect();
        bag_peaks(&peaks)
    }

    /// Total number of appended leaves.
    pub fn size(&self) -> u64 {
        self.leaf_count
    }

    /// Generate an O(log n) inclusion proof for `leaf_index`.
    pub fn prove(&self, leaf_index: u64) -> Option<MMRProof> {
        self.prove_at(leaf_index, self.leaf_count)
    }

    /// Prove inclusion against the root the MMR had at `leaf_count` leaves.
    pub fn prove_at(&self, leaf_index: u64, leaf_count: u64) -> Option<MMRProof> {
        if leaf_index >= leaf_count || leaf_count > self.leaf_count {
            return None;
        }

        let node_pos = leaf_index_to_node_pos(leaf_index);
        // Nodes are append-only, so the earlier MMR is a prefix of this one.
        let mmr_size = leaf_index_to_node_pos(leaf_count);

        let mut siblings = Vec::new();
        let mut pos = node_pos;
        let mut height = 0u32;

        loop {
            let subtree_size = (1u64 << (height + 1)) - 1;
            let (sibling_pos, parent_pos) = if (leaf_index >> height) & 1 == 0 {
                let sib = pos + subtree_size;
                (sib, sib + 1)
            } else {
                (pos - subtree_size, pos + 1)
            };

            if parent_pos >= mmr_size || sibling_pos >= mmr_size {
                break;
            }

            siblings.push(self.nodes[sibling_pos as usize]);
            pos = parent_pos;
            height += 1;
        }

        let all_peaks = peak_positions(leaf_count);
        let mut peak_hashes = Vec::new();
        let mut peak_index = 0;

        for (i, &peak_pos) in all_peaks.iter().enumerate() {
            if peak_pos == pos {
                peak_index = i;
            } else {
                peak_hashes.push(self.nodes[peak_pos as usize]);
            }
        }

        Some(MMRProof {
            leaf_index,
            mmr_size,
            siblings,
            peak_hashes,
            peak_index,
        })
    }

    /// Verify an inclusion proof for `leaf_hash` against `expected_root`.
    pub fn verify(proof: &MMRProof, leaf_hash: &[u8; 32], expected_root: &[u8; 32]) -> bool {
        let Some(leaf_count) = leaf_count_from_mmr_size(proof.mmr_size) else {
            return false;
        };
        if proof.leaf_index >= leaf_count {
            return false;
        }

        let expected_peak_count = leaf_count.count_ones() as usize;
        if proof.peak_hashes.len() + 1 != expected_peak_count {
            return false;
        }

        let heights = peak_heights_from_leaf_count(leaf_count);
        if proof.peak_index >= heights.len() {
            return false;
        }
        if proof.siblings.len() != heights[proof.peak_index] as usize {
            return false;
        }

        let mut current = *leaf_hash;
        for (height, sibling) in proof.siblings.iter().enumerate() {
            if (proof.leaf_index >> height) & 1 == 0 {
                current = hash_pair(&current, sibling);
            } else {
                current = hash_pair(sibling, &current);
            }
        }

        if proof.peak_index > proof.peak_hashes.len() {
            return false;
        }
        let mut all_peaks = Vec::with_capacity(proof.peak_hashes.len() + 1);
        let mut other_idx = 0;
        for i in 0..=proof.peak_hashes.len() {
            if i == proof.peak_index {
                all_peaks.push(current);
            } else if other_idx < proof.peak_hashes.len() {
                all_peaks.push(proof.peak_hashes[other_idx]);
                other_idx += 1;
            }
        }

        bag_peaks(&all_peaks) == *expected_root
    }
}

fn peak_positions(leaf_count: u64) -> Vec<u64> {
    let mut peaks = Vec::new();
    let mut remaining = leaf_count;
    let mut node_offset = 0u64;
    let mut height = 63 - leaf_count.max(1).leading_zeros();

    loop {
        let subtree_leaves = 1u64 << height;
        if remaining >= subtree_leaves {
            let subtree_nodes = (subtree_leaves << 1) - 1;
            peaks.push(node_offset + subtree_nodes - 1);
            node_offset += subtree_nodes;
            remaining -= subtree_leaves;
        }
        if height == 0 {
            break;
        }
        height -= 1;
    }

    peaks
}

fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_NODE_DST);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn bag_peaks(peaks: &[[u8; 32]]) -> [u8; 32] {
    if peaks.is_empty() {
        return [0u8; 32];
    }
    if peaks.len() == 1 {
        return peaks[0];
    }
    let mut root = peaks[peaks.len() - 1];
    for i in (0..peaks.len() - 1).rev() {
        root = hash_pair(&peaks[i], &root);
    }
    root
}

fn leaf_count_from_mmr_size(mmr_size: u64) -> Option<u64> {
    if mmr_size == 0 {
        return Some(0);
    }
    let mut lo = 1u64;
    let mut hi = mmr_size;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let sz = 2 * mid - mid.count_ones() as u64;
        match sz.cmp(&mmr_size) {
            std::cmp::Ordering::Equal => return Some(mid),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => {
                if mid == 0 {
                    break;
                }
                hi = mid - 1;
            }
        }
    }
    None
}

fn peak_heights_from_leaf_count(leaf_count: u64) -> Vec<u32> {
    let mut heights = Vec::new();
    for bit in (0u32..64).rev() {
        if (leaf_count >> bit) & 1 == 1 {
            heights.push(bit);
        }
    }
    heights
}

fn leaf_index_to_node_pos(leaf_index: u64) -> u64 {
    2 * leaf_index - leaf_index.count_ones() as u64
}
