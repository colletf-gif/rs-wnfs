use super::{
    PrivateDirectory, PrivateFile, PrivateNode, TemporalKey, forest::traits::PrivateForest,
    link::PrivateLink,
};
use crate::error::FsError;
use anyhow::Result;
use async_once_cell::OnceCell;
use async_recursion::async_recursion;
use wnfs_common::{BlockStore, Cid, utils::Arc};

/// How far back the history of a node may be looked through.
const MAX_REVISIONS: usize = 10_000_000;

/// Names what a merge keeps beside something else of the same name, given the
/// path of that (from the node merged) and a number, from 1 on: the next is
/// tried if the name is taken. `None` if nothing is to be kept there.
///
/// It must always give the same: clients that merge the same versions, each on
/// its own, are to come to the same result.
pub type ConflictName = dyn Fn(&[String], u32) -> Option<String> + Send + Sync;

/// The latest versions of a directory that two clients both know, read only
/// once they are needed.
///
/// They tell what a merge cannot see in the latest versions alone: whether an
/// entry only one of them has was added there, or removed from the other.
pub(crate) struct CommonVersions<'a> {
    of: Of<'a>,
    found: OnceCell<Vec<Arc<PrivateDirectory>>>,
}

enum Of<'a> {
    /// Nothing tells: every entry is taken as added.
    Unknown,
    /// The directory the merge starts from. A ratchet only goes forward, so
    /// its history is found from its very first version.
    Top {
        first: &'a PrivateNode,
        ours: &'a PrivateNode,
        other: &'a PrivateNode,
    },
    /// A directory below: what the common versions of its parent link to.
    Below {
        parent: &'a CommonVersions<'a>,
        name: &'a str,
    },
}

impl<'a> CommonVersions<'a> {
    fn new(of: Of<'a>) -> Self {
        Self {
            of,
            found: OnceCell::new(),
        }
    }

    pub(crate) fn unknown() -> Self {
        Self::new(Of::Unknown)
    }

    pub(crate) fn top(
        first: &'a PrivateNode,
        ours: &'a PrivateNode,
        other: &'a PrivateNode,
    ) -> Self {
        Self::new(Of::Top { first, ours, other })
    }

    pub(crate) fn below(parent: &'a CommonVersions<'a>, name: &'a str) -> Self {
        Self::new(Of::Below { parent, name })
    }

    /// Whether both clients knew the entry `name` just as `link` has it. If
    /// one no longer has that, it was removed or replaced there.
    pub(crate) async fn have(
        &self,
        name: &str,
        link: &PrivateLink,
        our_forest: &impl PrivateForest,
        other_forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> bool {
        let Some(cid) = link.get_content_cid() else {
            return false;
        };
        self.get(our_forest, other_forest, store)
            .await
            .iter()
            .filter_map(|dir| dir.content.entries.get(name))
            .any(|known| known.get_content_cid() == Some(cid))
    }

    /// The versions of the file both knew, for the entry this was made for with
    /// [`Self::below`]. Those that cannot be read are left out.
    pub(crate) async fn files(
        &self,
        our_forest: &impl PrivateForest,
        other_forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Vec<Arc<PrivateFile>> {
        let Of::Below { parent, name } = &self.of else {
            return Vec::new();
        };
        let mut files = Vec::new();
        for dir in parent.get(our_forest, other_forest, store).await {
            let Some(link) = dir.content.entries.get(*name) else {
                continue;
            };
            let parent_name = Some(dir.header.name.clone());
            if let Ok(PrivateNode::File(file)) =
                link.resolve_node(our_forest, store, parent_name).await
            {
                files.push(Arc::clone(file));
            }
        }
        files
    }

    /// The versions that can be read. A version that cannot (its blocks are
    /// nowhere any more) is left out: at worst, something removed comes back.
    #[cfg_attr(not(target_arch = "wasm32"), async_recursion)]
    #[cfg_attr(target_arch = "wasm32", async_recursion(?Send))]
    async fn get<'s>(
        &'s self,
        our_forest: &impl PrivateForest,
        other_forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> &'s Vec<Arc<PrivateDirectory>> {
        if let Some(found) = self.found.get() {
            return found;
        }
        let found = match &self.of {
            Of::Unknown => Vec::new(),
            Of::Top { first, ours, other } => {
                Self::search(first, ours, other, our_forest, other_forest, store)
                    .await
                    .unwrap_or_default()
            }
            Of::Below { parent, name } => {
                let mut found = Vec::new();
                for dir in parent.get(our_forest, other_forest, store).await {
                    let Some(link) = dir.content.entries.get(*name) else {
                        continue;
                    };
                    let parent_name = Some(dir.header.name.clone());
                    if let Ok(PrivateNode::Dir(below)) =
                        link.resolve_node(our_forest, store, parent_name).await
                    {
                        found.push(Arc::clone(below));
                    }
                }
                found
            }
        };
        self.found.get_or_init(async { found }).await
    }

    /// Goes back from the older of the two latest versions, to the revisions
    /// both forests have. Only what is found there is read, not the versions
    /// in between.
    async fn search(
        first: &PrivateNode,
        ours: &PrivateNode,
        other: &PrivateNode,
        our_forest: &impl PrivateForest,
        other_forest: &impl PrivateForest,
        store: &impl BlockStore,
    ) -> Result<Vec<Arc<PrivateDirectory>>> {
        let (ours, other) = (ours.get_header(), other.get_header());
        let older = if other.ratchet_diff_for_merge(ours).is_ok() {
            ours
        } else {
            other
        };
        let first = &first.get_header().ratchet;
        if older.ratchet.compare(first, MAX_REVISIONS)? <= 0 {
            return Ok(Vec::new());
        }

        let history = older
            .ratchet
            .previous(first, MAX_REVISIONS)
            .map_err(FsError::NoIntermediateRatchet)?;
        let mut found = Vec::new();
        let mut header = older.clone();
        for ratchet in history {
            header.update_ratchet(ratchet);
            let label = header.derive_revision_ref(our_forest).label;
            let (Some(our_cids), Some(other_cids)) = (
                our_forest.get_encrypted_by_hash(&label, store).await?,
                other_forest.get_encrypted_by_hash(&label, store).await?,
            ) else {
                continue;
            };
            let both: Vec<Cid> = our_cids.intersection(other_cids).copied().collect();
            let temporal_key = TemporalKey::new(&header.ratchet);
            for cid in &both {
                // Not all are versions: the node's header is there too.
                if let Ok(PrivateNode::Dir(dir)) = PrivateNode::from_cid(
                    *cid,
                    &temporal_key,
                    our_forest,
                    store,
                    header.get_name().parent(),
                )
                .await
                {
                    found.push(dir);
                }
            }
            // A single version (and its header), the same for both: whatever
            // is older comes before it. With several, one of them may lack
            // what another one had, so older ones are looked at as well.
            let single = both.len() == our_cids.len() && both.len() == other_cids.len();
            if single && both.len() <= 2 {
                break;
            }
        }
        Ok(found)
    }
}
