//! Header pages and branch evidence tied to an indexed canonical block.
use super::{
    BlockKey, CompactService, RpcStream, ensure_tip_ready, reorganized, work_limit::WorkClass,
};
use tokio_stream::StreamExt;
use tonic::Status;
use zakura_chain::{block, serialization::ZcashSerialize, transaction::branch_proof::BranchProof};
use ztreamer_chain::codec::ProtobufBlockRecord;
use ztreamer_protocol::proto;

fn height(id: &proto::BlockId) -> Result<u32, Status> {
    if !matches!(id.hash.len(), 0 | 32) {
        return Err(Status::invalid_argument("expected a 32-byte hash"));
    }
    id.height.try_into().map_err(|_| Status::invalid_argument("height exceeds u32"))
}

fn encode(header: &block::Header) -> Result<Vec<u8>, Status> {
    header.zcash_serialize_to_vec().map_err(|e| Status::internal(e.to_string()))
}

impl CompactService {
    async fn canonical_header_hash(&self, h: u32) -> Result<block::Hash, Status> {
        let snapshot = self.snapshot();
        ensure_tip_ready(&snapshot)?;
        let record =
            self.indexed_record_as::<ProtobufBlockRecord>(&snapshot, BlockKey::Height(h)).await?;
        Ok(block::Hash(
            record.0.hash.try_into().map_err(|_| Status::internal("invalid indexed hash"))?,
        ))
    }

    /// Buffer one bounded page so a changed endpoint cannot produce a successful mixed range.
    pub(crate) async fn header_range(
        &self,
        range: proto::BlockRange,
    ) -> Result<RpcStream<proto::BlockHeader>, Status> {
        let (Some(start), Some(end)) = (range.start, range.end) else {
            return Err(Status::invalid_argument("both endpoints required"));
        };
        let (first, last) = (height(&start)?, height(&end)?);
        if !matches!(last.checked_sub(first), Some(0..=511)) || !range.pool_types.is_empty() {
            return Err(Status::invalid_argument(
                "expected 1 to 512 ascending headers without pool filters",
            ));
        }
        let permit = self.work_limit(WorkClass::Ranges).admit().await?;
        let expected = self.canonical_header_hash(last).await?;
        if !end.hash.is_empty() && end.hash != expected.0 {
            return Err(reorganized(last));
        }
        let mut page = Vec::new();
        let mut previous = None;
        for h in first..=last {
            let header = self
                .backend
                .header_at_height(block::Height(h))
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            let hash = header.hash();
            if previous.is_some_and(|p| header.previous_block_hash != p)
                || (h == first && !start.hash.is_empty() && start.hash != hash.0)
            {
                return Err(reorganized(h));
            }
            page.push(proto::BlockHeader { height: h.into(), header: encode(&header)? });
            previous = Some(hash);
        }
        if previous != Some(expected) {
            return Err(reorganized(last));
        }
        let service = self.clone();
        // Check again when the final message is polled. A client must receive
        // the complete requested page before checkpointing its contents.
        Ok(Box::pin(tokio_stream::iter(page).then(move |message| {
            let _permit = &permit;
            let service = service.clone();
            async move {
                if message.height == u64::from(last)
                    && service.canonical_header_hash(last).await? != expected
                {
                    return Err(reorganized(last));
                }
                Ok(message)
            }
        })))
    }

    /// Return evidence only for the exact requested canonical block.
    pub(crate) async fn branch_proof(
        &self,
        id: proto::BlockId,
    ) -> Result<proto::ConsensusBranchProof, Status> {
        let h = height(&id)?;
        let hash = block::Hash(
            id.hash.try_into().map_err(|_| Status::invalid_argument("block hash required"))?,
        );
        let permit = self.work_limit(WorkClass::Ranges).admit().await?;
        if self.canonical_header_hash(h).await? != hash {
            return Err(reorganized(h));
        }
        let block = self
            .backend
            .block(hash)
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?
            .ok_or_else(|| reorganized(h))?;
        let proof = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if block.hash() != hash || block.coinbase_height() != Some(block::Height(h)) {
                return Err(reorganized(h));
            }
            let proof = BranchProof::from_block(&block).ok_or_else(|| {
                Status::failed_precondition("unsupported coinbase or invalid root")
            })?;
            Ok(proto::ConsensusBranchProof {
                block_header: encode(block.header())?,
                coinbase_header: proof.coinbase_header,
                txid_component_digests: proof
                    .txid_component_digests
                    .into_iter()
                    .map(Vec::from)
                    .collect(),
                merkle_siblings: proof.merkle_siblings.into_iter().map(Vec::from).collect(),
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        if self.canonical_header_hash(h).await? != hash {
            return Err(reorganized(h));
        }
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::EphemeralService;
    #[tokio::test]
    async fn rejects_unbound_proofs_and_invalid_pages_before_backend_access() {
        let ctx = EphemeralService::empty().await;
        let status = ctx.service.branch_proof(proto::BlockId::default()).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        for (start, end) in [(1, 0), (0, 512), (0, u64::MAX)] {
            let range = proto::BlockRange {
                start: Some(proto::BlockId { height: start, hash: vec![] }),
                end: Some(proto::BlockId { height: end, hash: vec![] }),
                pool_types: vec![],
            };
            let Err(status) = ctx.service.header_range(range).await else {
                panic!("invalid range accepted")
            };
            assert_eq!(status.code(), tonic::Code::InvalidArgument);
        }
    }
}
