//! Loopback-only compact range for the NU9 scanner. Block identity and tree
//! sizes are synthetic. Transactions are Ztreamer's v7 parser vectors.
mod rpc {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}
use rpc::{
    compact_tx_streamer_server::{CompactTxStreamer, CompactTxStreamerServer},
    *,
};
use tonic::{Request, Response, Status, codegen::BoxStream};
use zcash_primitives::transaction::{Transaction, v7::Envelope};
use ztreamer_chain::parser::parse_transaction_with_payloads;
const HEIGHT: u64 = 4_795_153;
const VECTORS: [&[u8]; 3] = [
    include_bytes!("../../../crates/chain/src/parser/v7/fixtures/ironwood-key-switch.bin"),
    include_bytes!("../../../crates/chain/src/parser/v7/fixtures/orchard-key-switch.bin"),
    include_bytes!("../../../crates/chain/src/parser/v7/fixtures/mixed-payment.bin"),
];

fn transaction(raw: &[u8], index: u64) -> CompactTx {
    let tx = Transaction::from_v7_envelope_with_pq_shielded(Envelope::read(raw).unwrap()).unwrap();
    let hash = zakura_chain::transaction::Hash(*tx.txid().as_ref());
    let (parsed, payloads) = parse_transaction_with_payloads(raw, hash, index).unwrap();
    let payloads = payloads.unwrap();
    let mut bytes = payloads.raw_bytes.chunks_exact(usize::from(payloads.payload_len));
    let mut actions = parsed.ironwood_actions.into_iter();
    // Keep the original boundaries. A flat list of seven outputs cannot
    // distinguish 2+5 from 5+2.
    let records = tx
        .ironwood_joinsplits()
        .unwrap()
        .joinsplits()
        .iter()
        .map(|record| {
            let outputs = record
                .outputs
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    let a = actions.next().unwrap();
                    assert_eq!(a.nullifier, record.nullifiers[i].to_bytes());
                    CompactIronwoodOutput {
                        cmx: a.commitment.to_vec(),
                        ephemeral_key: a.ephemeral_key.to_vec(),
                        ciphertext: a.ciphertext.to_vec(),
                        opaque_payload: bytes.next().unwrap().to_vec(),
                    }
                })
                .collect();
            CompactIronwoodJoinSplit {
                nullifiers: record.nullifiers.iter().map(|n| n.to_bytes().to_vec()).collect(),
                outputs,
            }
        })
        .collect();
    assert!(actions.next().is_none() && bytes.next().is_none() && bytes.remainder().is_empty());
    CompactTx {
        index,
        txid: hash.0.to_vec(),
        fee: parsed.fee,
        orchard_spend_nullifiers: parsed
            .orchard_spend_nullifiers
            .iter()
            .map(|n| n.to_vec())
            .collect(),
        ironwood_bundle_variant: 1,
        ironwood_join_splits: records,
        ..Default::default()
    }
}
struct Server(CompactBlock);
impl Server {
    fn range(
        &self,
        req: BlockRange,
        nf: bool,
    ) -> Result<Response<BoxStream<CompactBlock>>, Status> {
        if req.start.map(|b| b.height) != Some(HEIGHT) || req.end.map(|b| b.height) != Some(HEIGHT)
        {
            return Err(Status::out_of_range("request only the fixture height"));
        }
        let pools = req.pool_types;
        let selected = |p: PoolType| pools.is_empty() || pools.contains(&(p as i32));
        let iw = selected(PoolType::Ironwood);
        let payload = !nf && pools.contains(&(PoolType::IronwoodOpaquePayloads as i32));
        let mut block = self.0.clone();
        block.ironwood_opaque_payloads_included = payload;
        block.vtx.retain_mut(|tx| {
            if !selected(PoolType::Orchard) {
                tx.orchard_spend_nullifiers.clear();
            }
            if !iw && !payload {
                tx.ironwood_join_splits.clear();
                tx.ironwood_bundle_variant = 0;
            }
            for record in &mut tx.ironwood_join_splits {
                if nf {
                    record.outputs.clear();
                }
                if !iw {
                    record.nullifiers.clear();
                }
                for o in &mut record.outputs {
                    if !payload {
                        o.opaque_payload.clear();
                    }
                    if !iw {
                        o.cmx.clear();
                        o.ephemeral_key.clear();
                        o.ciphertext.clear();
                    }
                }
            }
            !tx.ironwood_join_splits.is_empty() || !tx.orchard_spend_nullifiers.is_empty()
        });
        Ok(Response::new(Box::pin(tokio_stream::iter([Ok(block)]))))
    }
}
#[tonic::async_trait]
impl CompactTxStreamer for Server {
    async fn get_lightd_info(&self, _: Request<Empty>) -> Result<Response<LightdInfo>, Status> {
        Ok(Response::new(LightdInfo {
            pq_shielded_support: true,
            ironwood_join_split_payload_support: true,
            ..Default::default()
        }))
    }
    async fn get_block_range(
        &self,
        r: Request<BlockRange>,
    ) -> Result<Response<BoxStream<CompactBlock>>, Status> {
        self.range(r.into_inner(), false)
    }
    async fn get_block_range_nullifiers(
        &self,
        r: Request<BlockRange>,
    ) -> Result<Response<BoxStream<CompactBlock>>, Status> {
        self.range(r.into_inner(), true)
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let payment =
        std::fs::read(std::env::args_os().nth(1).ok_or("expected the local payment fixture")?)?;
    let mut vtx: Vec<_> =
        VECTORS.iter().enumerate().map(|(i, raw)| transaction(raw, i as u64 + 1)).collect();
    vtx.push(transaction(&payment, 4));
    let block = CompactBlock {
        height: HEIGHT,
        hash: vec![1; 32],
        prev_hash: vec![0; 32],
        chain_metadata: Some(ChainMetadata {
            ironwood_commitment_tree_size: 15,
            ..Default::default()
        }),
        vtx,
        ..Default::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    println!("http://{}", listener.local_addr()?);
    tonic::transport::Server::builder()
        .add_service(CompactTxStreamerServer::new(Server(block)))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_record_boundaries_survive_projection() {
        let shapes = VECTORS.map(|raw| {
            transaction(raw, 1)
                .ironwood_join_splits
                .into_iter()
                .map(|r| (r.nullifiers.len(), r.outputs.len()))
                .collect::<Vec<_>>()
        });
        assert_eq!(shapes[0], [(10, 2)]);
        assert_eq!(shapes[1], [(10, 2), (10, 2)]);
        assert!(shapes[2] == [(2, 2), (5, 5)] || shapes[2] == [(5, 5), (2, 2)]);
    }
}
