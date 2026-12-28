//! Recovery queries use one canonical snapshot and never call the backend.
use std::sync::Arc;

use tonic::{Request, Response, Status};
use zakura_chain::block::Hash;
use ztreamer_chain::codec::RecordHeader;
use ztreamer_index::index::SEAL_DEPTH;
use ztreamer_protocol::{
    RpcStream,
    recovery::{
        Block, PoolState, SectionChunk, SectionRequest, TreeState, block::Selector,
        recovery_server::Recovery,
    },
};

use super::{BlockKey, CompactService, WorkClass, ensure_ready, ensure_tip_ready};

fn by_hash(hash: Vec<u8>) -> Result<BlockKey, Status> {
    Ok(BlockKey::Hash(Hash(
        hash.try_into().map_err(|_| Status::invalid_argument("expected a 32-byte block hash"))?,
    )))
}

fn behind() -> Status {
    Status::unavailable("recovery index is catching up")
}

#[tonic::async_trait]
impl Recovery for CompactService {
    type GetRecoverySectionRootsStream = RpcStream<SectionChunk>;

    async fn get_recovery_tree_state(
        &self,
        req: Request<Block>,
    ) -> Result<Response<TreeState>, Status> {
        let snapshot = self.snapshot();
        ensure_ready(&snapshot)?;
        let key = match req.into_inner().selector {
            Some(Selector::Height(h)) => BlockKey::Height(h),
            Some(Selector::Hash(hash)) => by_hash(hash)?,
            None => return Err(Status::invalid_argument("select a height or block hash")),
        };
        let permit = self.work_limit(WorkClass::TreeState).admit().await?;
        let target = self.indexed_record_as::<RecordHeader>(&snapshot, key, &permit).await?;
        let base = snapshot.durable_tip.ok_or_else(behind)?.height.min(target.height);
        let index = Arc::clone(&self.index);
        permit
            .into_spawn_blocking(move || {
                let network = index.identity()?.network;
                let reader = index.snapshot(snapshot.generation)?;
                let mut state = reader.recovery_state(base)?.ok_or_else(behind)?;
                for record in
                    snapshot.volatile_head.iter().take_while(|r| r.height <= target.height)
                {
                    state.extend(record)?;
                }
                if state.block.hash != target.hash || state.block.height != target.height {
                    return Err(Status::aborted("canonical recovery block changed"));
                }
                let [sapling, orchard, ironwood] = state.trees.map(|tree| {
                    Some(PoolState {
                        notes: tree.notes(),
                        root: tree.root().map(|h| h.to_vec()),
                        frontier: tree.to_bytes(),
                    })
                });
                Ok(Response::new(TreeState {
                    network,
                    height: target.height,
                    hash: target.hash.0.to_vec(),
                    sapling,
                    orchard,
                    ironwood,
                }))
            })
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
    }

    async fn get_recovery_section_roots(
        &self,
        req: Request<SectionRequest>,
    ) -> Result<Response<Self::GetRecoverySectionRootsStream>, Status> {
        let snapshot = self.snapshot();
        ensure_ready(&snapshot)?;
        ensure_tip_ready(&snapshot)?;
        let key = by_hash(req.into_inner().hash)?;
        let permit = self.work_limit(WorkClass::TreeState).admit().await?;
        let target = self.indexed_record_as::<RecordHeader>(&snapshot, key, &permit).await?;
        if snapshot
            .visible_tip
            .and_then(|tip| tip.height.checked_sub(SEAL_DEPTH))
            .is_none_or(|h| target.height > h)
        {
            return Err(Status::failed_precondition("recovery sections need a finalized block"));
        }
        let index = Arc::clone(&self.index);
        let bytes = permit
            .into_spawn_blocking(move || {
                let network = index.identity()?.network;
                let reader = index.snapshot(snapshot.generation)?;
                reader.recovery_sections(&network, target.height)?.ok_or_else(behind)
            })
            .await
            .map_err(|e| Status::unavailable(e.to_string()))??;
        // Release the read transaction before the client starts consuming the file.
        let chunks = (0..bytes.len()).step_by(65536).map(move |start| {
            Ok(SectionChunk { data: bytes[start..bytes.len().min(start + 65536)].to_vec() })
        });
        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::EphemeralService;
    use ztreamer_chain::test_utils::mixed_records;

    #[tokio::test]
    async fn sections_are_finalized_and_volatile_roots_follow_the_pinned_tip() {
        use tokio_stream::StreamExt;
        let blocks = mixed_records(140);
        let mut ctx = EphemeralService::with_records(&blocks[..130], None).await;
        while ctx.index.extend_recovery().unwrap() {}
        let mut snapshot = ctx.service.snapshot();
        snapshot.tip_fresh = true;
        snapshot.visible_tip = Some(ztreamer_index::index::BlockId::new(139, blocks[139].hash));
        snapshot.volatile_head = Arc::from(&blocks[130..]);
        ctx.service.snapshots = Arc::new(tokio::sync::watch::channel(snapshot).1);
        let sections = |h: usize| {
            ctx.service.get_recovery_section_roots(Request::new(SectionRequest {
                hash: blocks[h].hash.0.to_vec(),
            }))
        };
        assert_eq!(sections(40).await.err().unwrap().code(), tonic::Code::FailedPrecondition);
        let mut stream = sections(39).await.unwrap().into_inner();
        let file = stream.next().await.unwrap().unwrap().data;
        assert_eq!(
            file,
            ctx.index.latest().unwrap().recovery_sections("Mainnet", 39).unwrap().unwrap()
        );
        assert!(stream.next().await.is_none());
        let state = ctx
            .service
            .get_recovery_tree_state(Request::new(Block { selector: Some(Selector::Height(139)) }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(state.hash, blocks[139].hash.0);
        assert_eq!(state.ironwood.unwrap().notes, u64::from(blocks[139].end_tree_sizes.ironwood));
    }

    #[tokio::test]
    async fn queries_require_local_coverage_and_match_by_hash_and_height() {
        let blocks = mixed_records(140);
        let ctx = EphemeralService::with_records(&blocks, None).await;
        let read = |selector| {
            ctx.service.get_recovery_tree_state(Request::new(Block { selector: Some(selector) }))
        };
        assert_eq!(read(Selector::Height(25)).await.unwrap_err().code(), tonic::Code::Unavailable);
        while ctx.index.extend_recovery().unwrap() {}
        let hash = blocks[25].hash.0.to_vec();
        let state = read(Selector::Height(25)).await.unwrap().into_inner();
        assert_eq!(state, read(Selector::Hash(hash)).await.unwrap().into_inner());
        assert_eq!(state.sapling.unwrap().notes, u64::from(blocks[25].end_tree_sizes.sapling));
        assert_eq!(
            read(Selector::Hash(vec![0; 31])).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}
