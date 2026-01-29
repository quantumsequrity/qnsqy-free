//! Merkle tree for file integrity verification
//!
//! # Security
//!
//! - Built over ciphertext, not plaintext
//! - Uses domain separation: leaves are prefixed with 0x00, internal nodes with 0x01
//! - Each leaf is BLAKE3(0x00 || chunk_index || ciphertext || tag)
//! - Each node is BLAKE3(0x01 || left || right)
//! - Provides integrity verification beyond AEAD tags
//! - Allows detection of chunk reordering/truncation
//! - Domain separation prevents second-preimage attacks from structural ambiguity

/// Domain separation byte for leaf nodes
const LEAF_DOMAIN: u8 = 0x00;

/// Domain separation byte for internal nodes
const NODE_DOMAIN: u8 = 0x01;

/// Domain separation byte for empty trees
/// Using a distinct value prevents collision with leaf (0x00) or node (0x01) hashes
const EMPTY_DOMAIN: u8 = 0xFF;

#[allow(unused_imports)]
use crate::error::{Error, Result};
use crate::security::constant_time::constant_time_compare;
use blake3::Hasher;

/// Merkle tree for chunk verification
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// Leaf hashes (one per chunk)
    leaves: Vec<[u8; 32]>,
    /// Tree depth
    depth: u8,
    /// Intermediate node hashes (for compact storage)
    intermediate_nodes: Vec<[u8; 32]>,
    /// Cached root after finalization
    cached_root: Option<[u8; 32]>,
}

impl MerkleTree {
    /// Create a new empty Merkle tree
    #[must_use]
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            depth: 0,
            intermediate_nodes: Vec::new(),
            cached_root: None,
        }
    }

    /// Create with pre-allocated capacity
    ///
    /// # Security
    ///
    /// SECURITY FIX (BE-H-004): Added maximum leaf count to prevent memory exhaustion.
    /// This is defense-in-depth - header validation (BE-C-002) also limits chunk count.
    /// 1M leaves × 32 bytes = 32MB for leaf storage, which is reasonable.
    #[must_use]
    pub fn with_capacity(chunk_count: usize) -> Self {
        // Defense-in-depth: limit capacity even if header validation is bypassed
        const MAX_MERKLE_LEAVES: usize = 1_000_000;
        let safe_capacity = chunk_count.min(MAX_MERKLE_LEAVES);

        Self {
            leaves: Vec::with_capacity(safe_capacity),
            depth: 0,
            intermediate_nodes: Vec::new(),
            cached_root: None,
        }
    }

    /// Add a chunk's ciphertext and tag to the tree
    ///
    /// # Arguments
    ///
    /// * `index` - Chunk index (0-based)
    /// * `ciphertext` - Encrypted chunk data (without tag)
    /// * `tag` - AEAD authentication tag
    ///
    /// # Security
    ///
    /// The leaf hash includes:
    /// - Domain separation byte (0x00) to prevent structural ambiguity
    /// - Chunk index to prevent reordering attacks
    pub fn add_chunk(&mut self, index: u64, ciphertext: &[u8], tag: &[u8; 16]) {
        let mut hasher = Hasher::new();
        hasher.update(&[LEAF_DOMAIN]); // Domain separation
        hasher.update(&index.to_le_bytes());
        hasher.update(ciphertext);
        hasher.update(tag);

        self.leaves.push(*hasher.finalize().as_bytes());
    }

    /// Add a pre-computed leaf hash
    ///
    /// Used when reconstructing tree during verification
    pub fn add_leaf(&mut self, leaf: [u8; 32]) {
        self.leaves.push(leaf);
    }

    /// Compute and return the Merkle root
    ///
    /// This finalizes the tree and returns the root hash.
    /// After calling this, no more chunks can be added.
    #[must_use]
    pub fn finalize(&mut self) -> [u8; 32] {
        if self.leaves.is_empty() {
            // SECURITY: Empty tree uses domain-separated hash, not zeros
            // Using zeros would allow trivial forgery without the file's entropy
            let mut hasher = Hasher::new();
            hasher.update(&[EMPTY_DOMAIN]);
            hasher.update(b"qnsqy-empty-merkle-tree-v1");
            let root = *hasher.finalize().as_bytes();
            self.cached_root = Some(root);
            return root;
        }

        if self.leaves.len() == 1 {
            // Single leaf is the root
            self.depth = 0;
            let root = self.leaves[0];
            self.cached_root = Some(root);
            return root;
        }

        // Build tree from leaves (clone to preserve for verify_chunk)
        let mut current_level = self.leaves.clone();
        self.depth = 0;
        self.intermediate_nodes.clear();

        while current_level.len() > 1 {
            self.depth += 1;
            let mut next_level = Vec::with_capacity((current_level.len() + 1) / 2);

            let mut i = 0;
            while i < current_level.len() {
                let left = &current_level[i];
                let right = if i + 1 < current_level.len() {
                    &current_level[i + 1]
                } else {
                    // Odd number of nodes: duplicate the last one
                    left
                };

                let mut hasher = Hasher::new();
                hasher.update(&[NODE_DOMAIN]); // Domain separation for internal nodes
                hasher.update(left);
                hasher.update(right);
                let parent = *hasher.finalize().as_bytes();

                // Store intermediate nodes (excluding root)
                if current_level.len() > 2 {
                    self.intermediate_nodes.push(parent);
                }

                next_level.push(parent);
                i += 2;
            }

            current_level = next_level;
        }

        let root = current_level[0];
        self.cached_root = Some(root);
        root
    }

    /// Get the tree depth
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Get the intermediate nodes for storage
    #[must_use]
    pub fn intermediate_nodes(&self) -> &[[u8; 32]] {
        &self.intermediate_nodes
    }

    /// Get the number of leaves
    #[must_use]
    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    /// Verify the root matches an expected value (constant-time)
    ///
    /// # Arguments
    ///
    /// * `expected` - Expected Merkle root
    ///
    /// # Returns
    ///
    /// `true` if the computed root matches the expected value
    #[must_use]
    pub fn verify_root(&self, expected: &[u8; 32]) -> bool {
        let computed = self.compute_root();
        constant_time_compare(&computed, expected)
    }

    /// Compute the root without modifying the tree
    ///
    /// If the tree has been finalized, returns the cached root.
    /// Otherwise computes the root from the leaves.
    #[must_use]
    pub fn compute_root(&self) -> [u8; 32] {
        // Return cached root if available (after finalize was called)
        if let Some(root) = self.cached_root {
            return root;
        }

        if self.leaves.is_empty() {
            // SECURITY: Match finalize() - use domain-separated hash, not zeros
            let mut hasher = Hasher::new();
            hasher.update(&[EMPTY_DOMAIN]);
            hasher.update(b"qnsqy-empty-merkle-tree-v1");
            return *hasher.finalize().as_bytes();
        }

        if self.leaves.len() == 1 {
            return self.leaves[0];
        }

        // Build tree from leaves
        let mut current_level = self.leaves.clone();

        while current_level.len() > 1 {
            let mut next_level = Vec::with_capacity((current_level.len() + 1) / 2);

            let mut i = 0;
            while i < current_level.len() {
                let left = &current_level[i];
                let right = if i + 1 < current_level.len() {
                    &current_level[i + 1]
                } else {
                    left
                };

                let mut hasher = Hasher::new();
                hasher.update(&[NODE_DOMAIN]); // Domain separation for internal nodes
                hasher.update(left);
                hasher.update(right);
                next_level.push(*hasher.finalize().as_bytes());

                i += 2;
            }

            current_level = next_level;
        }

        current_level[0]
    }

    /// Verify a single chunk against the tree
    ///
    /// # Arguments
    ///
    /// * `index` - Chunk index
    /// * `ciphertext` - Chunk ciphertext
    /// * `tag` - Chunk authentication tag
    ///
    /// # Returns
    ///
    /// `true` if the chunk matches the leaf at the given index
    pub fn verify_chunk(&self, index: u64, ciphertext: &[u8], tag: &[u8; 16]) -> bool {
        // Prevent truncation on 32-bit platforms: verify index fits in usize
        // On 32-bit systems, usize is 32-bit, so indices > u32::MAX would truncate
        #[cfg(target_pointer_width = "32")]
        if index > u32::MAX as u64 {
            // Index is too large for 32-bit platform - cannot be valid
            return false;
        }

        let idx = index as usize;
        if idx >= self.leaves.len() {
            return false;
        }

        let mut hasher = Hasher::new();
        hasher.update(&[LEAF_DOMAIN]); // Domain separation
        hasher.update(&index.to_le_bytes());
        hasher.update(ciphertext);
        hasher.update(tag);

        let computed = hasher.finalize();
        constant_time_compare(computed.as_bytes(), &self.leaves[idx])
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute a single Merkle leaf hash
///
/// # Arguments
///
/// * `index` - Chunk index
/// * `ciphertext` - Chunk ciphertext
/// * `tag` - Chunk authentication tag
///
/// # Returns
///
/// 32-byte leaf hash with domain separation (0x00 prefix)
#[must_use]
pub fn compute_leaf_hash(index: u64, ciphertext: &[u8], tag: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(&[LEAF_DOMAIN]); // Domain separation
    hasher.update(&index.to_le_bytes());
    hasher.update(ciphertext);
    hasher.update(tag);
    *hasher.finalize().as_bytes()
}

/// Compute a Merkle leaf hash with file context (v2)
///
/// # Arguments
///
/// * `file_id` - 32-byte unique file identifier (typically the salt)
/// * `index` - Chunk index
/// * `ciphertext` - Chunk ciphertext
/// * `tag` - Chunk authentication tag
///
/// # Returns
///
/// 32-byte leaf hash with domain separation and file binding
///
/// # Security (L-010)
///
/// This version adds explicit file_id binding to the leaf hash.
/// This provides defense-in-depth against cross-file chunk substitution:
///
/// 1. **Explicit file binding**: If an attacker tries to substitute a chunk
///    from another file with the same index and ciphertext, the hash will
///    differ due to the file_id.
///
/// 2. **Works with nonce_v2**: When used with derive_chunk_nonce_v2, both
///    the nonce and Merkle leaf are bound to the file identity.
#[must_use]
pub fn compute_leaf_hash_v2(
    file_id: &[u8; 32],
    index: u64,
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(&[LEAF_DOMAIN]); // Domain separation
    hasher.update(file_id); // SECURITY FIX (L-010): File binding
    hasher.update(&index.to_le_bytes());
    hasher.update(ciphertext);
    hasher.update(tag);
    *hasher.finalize().as_bytes()
}

/// Compute the parent hash from two child hashes
///
/// Uses domain separation (0x01 prefix) to distinguish from leaf hashes
#[must_use]
pub fn compute_parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(&[NODE_DOMAIN]); // Domain separation
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree() {
        let mut tree = MerkleTree::new();
        let root = tree.finalize();
        // Empty tree should NOT be all zeros (security fix)
        // It should be a domain-separated hash
        assert!(
            root.iter().any(|&b| b != 0),
            "Empty tree root must not be all zeros"
        );

        // Verify determinism
        let mut tree2 = MerkleTree::new();
        let root2 = tree2.finalize();
        assert_eq!(root, root2);
    }

    #[test]
    fn test_single_chunk() {
        let mut tree = MerkleTree::new();
        tree.add_chunk(0, b"test data", &[0x42; 16]);

        let root = tree.finalize();
        assert!(!root.iter().all(|&b| b == 0));

        // Root should equal the single leaf
        assert!(tree.verify_root(&root));
    }

    #[test]
    fn test_two_chunks() {
        let mut tree = MerkleTree::new();
        tree.add_chunk(0, b"chunk 0", &[0x42; 16]);
        tree.add_chunk(1, b"chunk 1", &[0x43; 16]);

        let root = tree.finalize();
        assert_eq!(tree.depth(), 1);
        assert!(tree.verify_root(&root));
    }

    #[test]
    fn test_odd_number_of_chunks() {
        let mut tree = MerkleTree::new();
        tree.add_chunk(0, b"chunk 0", &[0x42; 16]);
        tree.add_chunk(1, b"chunk 1", &[0x43; 16]);
        tree.add_chunk(2, b"chunk 2", &[0x44; 16]);

        let root = tree.finalize();
        assert_eq!(tree.depth(), 2);
        assert!(tree.verify_root(&root));
    }

    #[test]
    fn test_power_of_two_chunks() {
        let mut tree = MerkleTree::new();
        for i in 0..8 {
            tree.add_chunk(i, format!("chunk {}", i).as_bytes(), &[0x42 + i as u8; 16]);
        }

        let root = tree.finalize();
        assert_eq!(tree.depth(), 3);
        assert!(tree.verify_root(&root));
    }

    #[test]
    fn test_deterministic() {
        let mut tree1 = MerkleTree::new();
        let mut tree2 = MerkleTree::new();

        for i in 0..5 {
            tree1.add_chunk(i, b"data", &[i as u8; 16]);
            tree2.add_chunk(i, b"data", &[i as u8; 16]);
        }

        let root1 = tree1.finalize();
        let root2 = tree2.finalize();

        assert_eq!(root1, root2);
    }

    #[test]
    fn test_different_order() {
        // Different chunk order should produce different root
        let mut tree1 = MerkleTree::new();
        tree1.add_chunk(0, b"first", &[0x42; 16]);
        tree1.add_chunk(1, b"second", &[0x43; 16]);
        let root1 = tree1.finalize();

        let mut tree2 = MerkleTree::new();
        tree2.add_chunk(1, b"second", &[0x43; 16]); // Different index
        tree2.add_chunk(0, b"first", &[0x42; 16]);
        let root2 = tree2.finalize();

        // Roots should be different because chunk index is included in hash
        assert_ne!(root1, root2);
    }

    #[test]
    fn test_verify_chunk() {
        let mut tree = MerkleTree::new();
        tree.add_chunk(0, b"chunk 0", &[0x42; 16]);
        tree.add_chunk(1, b"chunk 1", &[0x43; 16]);
        let _ = tree.finalize();

        // Should verify correct chunks
        assert!(tree.verify_chunk(0, b"chunk 0", &[0x42; 16]));
        assert!(tree.verify_chunk(1, b"chunk 1", &[0x43; 16]));

        // Should fail for wrong data
        assert!(!tree.verify_chunk(0, b"wrong data", &[0x42; 16]));

        // Should fail for wrong tag
        assert!(!tree.verify_chunk(0, b"chunk 0", &[0xFF; 16]));

        // Should fail for out of bounds
        assert!(!tree.verify_chunk(100, b"chunk 0", &[0x42; 16]));
    }

    #[test]
    fn test_compute_root_vs_finalize() {
        let mut tree = MerkleTree::new();
        for i in 0..10 {
            tree.add_chunk(i, b"data", &[i as u8; 16]);
        }

        // compute_root should match finalize
        let computed = tree.compute_root();
        let finalized = tree.finalize();

        assert_eq!(computed, finalized);
    }

    #[test]
    fn test_large_tree() {
        let mut tree = MerkleTree::new();
        for i in 0..1000 {
            tree.add_chunk(i, format!("chunk {}", i).as_bytes(), &[0x42; 16]);
        }

        let root = tree.finalize();
        assert!(tree.verify_root(&root));

        // Depth should be ceil(log2(1000)) = 10
        assert!(tree.depth() >= 9 && tree.depth() <= 10);
    }

    #[test]
    fn test_leaf_hash_deterministic() {
        let hash1 = compute_leaf_hash(42, b"test data", &[0x42; 16]);
        let hash2 = compute_leaf_hash(42, b"test data", &[0x42; 16]);

        assert_eq!(hash1, hash2);

        // Different index should produce different hash
        let hash3 = compute_leaf_hash(43, b"test data", &[0x42; 16]);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_parent_hash() {
        let left = [0x42; 32];
        let right = [0x43; 32];

        let parent = compute_parent_hash(&left, &right);

        // Should be deterministic
        let parent2 = compute_parent_hash(&left, &right);
        assert_eq!(parent, parent2);

        // Order matters
        let parent3 = compute_parent_hash(&right, &left);
        assert_ne!(parent, parent3);
    }

    #[test]
    fn test_leaf_hash_v2_file_binding() {
        let file_id1 = [0x01u8; 32];
        let file_id2 = [0x02u8; 32];

        // Same chunk but different files should produce different hashes
        let hash1 = compute_leaf_hash_v2(&file_id1, 0, b"data", &[0x42; 16]);
        let hash2 = compute_leaf_hash_v2(&file_id2, 0, b"data", &[0x42; 16]);
        assert_ne!(hash1, hash2);

        // Same file, same chunk should be deterministic
        let hash1_again = compute_leaf_hash_v2(&file_id1, 0, b"data", &[0x42; 16]);
        assert_eq!(hash1, hash1_again);

        // v2 should differ from v1 (different context)
        let hash_v1 = compute_leaf_hash(0, b"data", &[0x42; 16]);
        assert_ne!(hash1, hash_v1);
    }
}

// Note: Kani formal verification proofs for this module are not included because
// the BLAKE3 crate uses inline assembly (CPUID instructions) for CPU feature
// detection, which Kani does not currently support. The Merkle tree logic is
// covered by comprehensive unit tests above. See:
// https://github.com/model-checking/kani/issues/2
