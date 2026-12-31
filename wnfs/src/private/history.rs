//! What a node was between two of its versions, and which blocks each version is
//! made of: to delete what no client needs any more.

use super::{
    PrivateDirectory, PrivateNode,
    forest::{hamt::HamtForest, traits::PrivateForest},
};
use crate::error::FsError;
use anyhow::{Result, bail};
use std::collections::{BTreeSet, HashSet};
use wnfs_common::{BlockStore, Cid};

/// How far back the history of a node may be looked through.
const MAX_REVISIONS: usize = 10_000_000;

/// The blocks found so far, by any number of walks. A version that several of
/// them come across is only gone through once.
#[derive(Debug, Default)]
pub struct UsedBlocks {
    blocks: HashSet<Cid>,
    /// The versions of nodes gone through, with all they link to.
    versions: HashSet<Cid>,
    /// The contents of files gone through: versions of a file, and its copies,
    /// often share one.
    contents: HashSet<[u8; 32]>,
}

impl UsedBlocks {
    /// The blocks found.
    pub fn blocks(&self) -> &HashSet<Cid> {
        &self.blocks
    }

    /// Adds the blocks `forest` itself is made of, not those its entries lead
    /// to. `forest` must have been loaded from `cid`.
    pub async fn add_forest(
        &mut self,
        cid: Cid,
        forest: &HamtForest,
        store: &impl BlockStore,
    ) -> Result<()> {
        self.blocks.insert(cid);
        forest.add_node_blocks(&mut self.blocks, store).await
    }

    /// Adds what `forest` has at the revision of `node`, without reading it.
    pub async fn add_revision(
        &mut self,
        node: &PrivateNode,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<()> {
        let label = node.get_header().derive_revision_ref(forest).label;
        if let Some(cids) = forest.get_encrypted_by_hash(&label, store).await? {
            self.blocks.extend(cids);
        }
        Ok(())
    }

    /// Adds the versions of `from` that `forest` has, from `from` itself on, in
    /// all the branches, each with the very versions it links to.
    ///
    /// Fails if `latest` is not one of them: some would then be missing.
    pub async fn add_versions(
        &mut self,
        from: &PrivateNode,
        latest: &PrivateNode,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<usize> {
        let latest = latest.stored_cid()?;
        let mut found = false;
        let mut count = 0;
        let mut header = from.get_header().clone();
        loop {
            let nodes = header.get_multivalue(forest, store).await?;
            if nodes.is_empty() {
                break;
            }
            for (cid, node) in nodes {
                found |= cid == latest;
                count += 1;
                self.add_exact(node, forest, store).await?;
            }
            header.advance_ratchet();
        }
        if !found {
            bail!("the latest version does not follow from the one the walk started at");
        }
        Ok(count)
    }

    /// Adds `node` and all below, as they are read: whatever the latest
    /// versions in `forest` are, rather than those linked to.
    pub async fn add_latest(
        &mut self,
        node: &PrivateNode,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<()> {
        // Not `self.versions`: what is below was only looked at as linked to.
        let mut seen = HashSet::new();
        let mut nodes = vec![node.clone()];
        while let Some(node) = nodes.pop() {
            if seen.contains(&node.stored_cid()?) {
                continue;
            }
            let mut header = node.get_header().clone();
            loop {
                let versions = header.get_multivalue(forest, store).await?;
                if versions.is_empty() {
                    break;
                }
                for (cid, version) in versions {
                    if seen.insert(cid) {
                        self.add_own_blocks(&version, forest, store).await?;
                        if let PrivateNode::Dir(dir) = &version {
                            nodes.extend(children(dir, &seen, forest, store).await?);
                        }
                    }
                }
                header.advance_ratchet();
            }
        }
        Ok(())
    }

    async fn add_exact(
        &mut self,
        node: PrivateNode,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<()> {
        let mut nodes = vec![node];
        while let Some(node) = nodes.pop() {
            if !self.versions.insert(node.stored_cid()?) {
                continue;
            }
            self.add_own_blocks(&node, forest, store).await?;
            if let PrivateNode::Dir(dir) = &node {
                nodes.extend(children(dir, &self.versions, forest, store).await?);
            }
        }
        Ok(())
    }

    /// The blocks of the node and of its header, and those of its contents.
    async fn add_own_blocks(
        &mut self,
        node: &PrivateNode,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<()> {
        self.blocks.insert(node.stored_cid()?);
        self.add_revision(node, forest, store).await?;
        if let PrivateNode::File(file) = node {
            if self.contents.insert(file.content_id()?) {
                self.blocks
                    .extend(file.content_blocks(forest, store).await?);
            }
        }
        Ok(())
    }
}

/// What `dir` links to, but for the versions already `seen`, which are not read.
async fn children(
    dir: &PrivateDirectory,
    seen: &HashSet<Cid>,
    forest: &impl PrivateForest,
    store: &impl BlockStore,
) -> Result<Vec<PrivateNode>> {
    let mut children = Vec::new();
    for link in dir.content.entries.values() {
        if link.get_content_cid().is_some_and(|cid| seen.contains(cid)) {
            continue;
        }
        let parent_name = Some(dir.header.name.clone());
        children.push(link.resolve_node(forest, store, parent_name).await?.clone());
    }
    Ok(children)
}

impl PrivateNode {
    /// The latest version of this node that all of `forests` have, where the
    /// history is not split: the only one of its revision, in each of them.
    /// `None` if that is not before `first`, the first version of the node: a
    /// ratchet only goes forward, so the history is found from there.
    pub async fn latest_common_version<F: PrivateForest>(
        &self,
        first: &PrivateNode,
        forests: &[&F],
        store: &impl BlockStore,
    ) -> Result<Option<PrivateNode>> {
        let Some(forest) = forests.first() else {
            return Ok(None);
        };
        let mut header = self.get_header().clone();
        let first = &first.get_header().ratchet;
        if header.ratchet.compare(first, MAX_REVISIONS)? <= 0 {
            return Ok(None);
        }
        let history = header
            .ratchet
            .previous(first, MAX_REVISIONS)
            .map_err(FsError::NoIntermediateRatchet)?;
        for ratchet in std::iter::once(header.ratchet.clone()).chain(history) {
            if ratchet == *first {
                break;
            }
            header.update_ratchet(ratchet);
            let label = header.derive_revision_ref(*forest).label;
            let Some(cids) = forest.get_encrypted_by_hash(&label, store).await? else {
                continue;
            };
            // A version and its header.
            if cids.len() > 2 || !all_have(&forests[1..], &label, cids, store).await? {
                continue;
            }
            let mut versions = header.get_multivalue(*forest, store).await?;
            if versions.len() == 1 {
                return Ok(versions.pop().map(|(_, node)| node));
            }
        }
        Ok(None)
    }

    /// Whether this version is of a later revision than `other`, a version of
    /// the same node.
    pub fn is_after(&self, other: &PrivateNode) -> Result<bool> {
        let (ours, others) = (self.get_header(), other.get_header());
        if ours.inumber != others.inumber {
            bail!("Cannot compare two different nodes as versions of one");
        }
        Ok(ours.ratchet.compare(&others.ratchet, MAX_REVISIONS)? > 0)
    }

    /// Whether `forest` has this very version of the node.
    pub async fn is_in(
        &self,
        forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<bool> {
        let label = self.get_header().derive_revision_ref(forest).label;
        let cid = self.stored_cid()?;
        Ok(forest
            .get_encrypted_by_hash(&label, store)
            .await?
            .is_some_and(|cids| cids.contains(&cid)))
    }
}

async fn all_have<F: PrivateForest>(
    forests: &[&F],
    label: &wnfs_common::HashOutput,
    cids: &BTreeSet<Cid>,
    store: &impl BlockStore,
) -> Result<bool> {
    for forest in forests {
        if forest.get_encrypted_by_hash(label, store).await? != Some(cids) {
            return Ok(false);
        }
    }
    Ok(true)
}
