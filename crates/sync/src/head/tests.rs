use ztreamer_chain::test_utils::{capture_spans, closed_spans_under, hash, raw_block};
use ztreamer_index::index::BlockId;
use ztreamer_index::test_utils::open_index;

use super::*;
use zakura_chain::transaction;

struct Source(Vec<RawIndexBlock>);

struct TipOnly(BlockId);

#[tonic::async_trait]
impl CanonicalBlockSource for Source {
    async fn tip(&mut self) -> Result<Option<BlockId>, HeadError> {
        Ok(self.0.last().map(|block| BlockId::new(block.height.0, block.hash)))
    }

    async fn block(&mut self, height: u32) -> Result<Option<RawIndexBlock>, HeadError> {
        Ok(self.0.get(height as usize).cloned())
    }
}

/// A source that records the height of each block read.
struct Counted {
    source: Source,
    bodies: Vec<u32>,
}

#[tonic::async_trait]
impl CanonicalBlockSource for Counted {
    async fn tip(&mut self) -> Result<Option<BlockId>, HeadError> {
        self.source.tip().await
    }

    async fn block(&mut self, height: u32) -> Result<Option<RawIndexBlock>, HeadError> {
        self.bodies.push(height);
        self.source.block(height).await
    }

    async fn block_hash(&mut self, height: u32) -> Result<Option<block::Hash>, HeadError> {
        self.source.block_hash(height).await
    }
}

/// A source that serves `before` until its first block read, then serves `after`. It models
/// a chain that changes after the hash search and before the block reads.
struct Switching {
    before: Source,
    after: Source,
    switched: bool,
}

impl Switching {
    fn new(before: Source, after: Source) -> Self {
        Self { before, after, switched: false }
    }

    fn current(&mut self) -> &mut Source {
        if self.switched { &mut self.after } else { &mut self.before }
    }
}

#[tonic::async_trait]
impl CanonicalBlockSource for Switching {
    async fn tip(&mut self) -> Result<Option<BlockId>, HeadError> {
        self.current().tip().await
    }

    async fn block(&mut self, height: u32) -> Result<Option<RawIndexBlock>, HeadError> {
        self.switched = true;
        self.after.block(height).await
    }

    async fn block_hash(&mut self, height: u32) -> Result<Option<block::Hash>, HeadError> {
        self.current().block_hash(height).await
    }
}

#[tonic::async_trait]
impl CanonicalBlockSource for TipOnly {
    async fn tip(&mut self) -> Result<Option<BlockId>, HeadError> {
        Ok(Some(self.0))
    }

    async fn block(&mut self, _height: u32) -> Result<Option<RawIndexBlock>, HeadError> {
        panic!("unchanged tips must not trigger block reads")
    }
}

#[test]
fn polls_a_stable_canonical_suffix() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let mut source = Source((0..=3).map(raw_block).collect());
        let blocks = poll_canonical_head(&mut source, 1, hash(0), &[]).await.unwrap().blocks;
        assert_eq!(blocks.iter().map(|block| block.height).collect::<Vec<_>>(), [1, 2, 3]);

        source.0[0].hash = block::Hash([9; 32]);
        assert!(matches!(
            poll_canonical_head(&mut source, 1, hash(0), &[]).await,
            Err(HeadError::Anchor { height: 0 })
        ));
    });
}

#[test]
fn persists_depth_ten_and_returns_the_volatile_head() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=12).map(raw_block).collect());
        let (state, volatile) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        assert_eq!(state.durable_tip().unwrap().height, 2);
        assert_eq!(
            volatile.iter().map(|block| block.height).collect::<Vec<_>>(),
            (3..=12).collect::<Vec<_>>()
        );
    });
}

#[test]
fn unchanged_tip_skips_suffix_reads() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=20).map(raw_block).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();
        let mut source = TipOnly(BlockId::new(20, hash(20)));

        let (next_state, next_head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(next_state, state);
        assert_eq!(next_head, head);
    });
}

#[test]
fn a_tip_change_reads_the_new_blocks_only() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=150).map(raw_block).collect());
        let (_, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        let mut source =
            Counted { source: Source((0..=152).map(raw_block).collect()), bodies: Vec::new() };
        let (state, head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(source.bodies, [151, 152, 153]);
        assert_eq!(state.durable_tip().unwrap().height, 142);
        assert_eq!(
            head.iter().map(|block| block.height).collect::<Vec<_>>(),
            (143..=152).collect::<Vec<_>>()
        );
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

#[test]
fn a_reorg_in_the_window_reads_the_changed_blocks_and_replaces_the_suffix() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=150).map(raw_block).collect());
        let (_, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();
        let branch = || Source((0..=152).map(|height| raw_branch_block(height, 145)).collect());

        let mut source = Counted { source: branch(), bodies: Vec::new() };
        let (state, head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(source.bodies, (145..=153).collect::<Vec<_>>());
        // An index that reads the branch from genesis has the same records.
        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh = open_index(fresh_dir.path());
        let (fresh_state, fresh_head) =
            sync_head_once(&fresh, &mut branch(), &[], PipelineConfig::default()).await.unwrap();
        assert_eq!(state.durable_tip(), fresh_state.durable_tip());
        assert_eq!(head, fresh_head);
        assert_eq!(head[2].hash, branch_hash(145));
        for height in 140..=142 {
            assert_eq!(
                index
                    .snapshot(state.generation())
                    .unwrap()
                    .block::<CompactBlockRecord>(height)
                    .unwrap(),
                fresh
                    .snapshot(fresh_state.generation())
                    .unwrap()
                    .block::<CompactBlockRecord>(height)
                    .unwrap()
            );
        }
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

#[test]
fn a_retained_block_that_leaves_the_chain_fails_the_parent_check() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=150).map(raw_block).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();
        // The search retains block 150. Then the chain forks at 148.
        let fork = || Source((0..=152).map(|height| raw_branch_block(height, 148)).collect());
        let mut source = Switching::new(Source((0..=151).map(raw_block).collect()), fork());

        let result = sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await;

        assert!(
            matches!(result, Err(HeadSyncError::Head(HeadError::Parent { height: 151 }))),
            "{result:?}"
        );
        assert_eq!(index.state().unwrap(), state);
        let (_, head) =
            sync_head_once(&index, &mut fork(), &head, PipelineConfig::default()).await.unwrap();
        assert_eq!(head.last().unwrap().hash, branch_hash(152));
    });
}

#[test]
fn replaces_only_the_volatile_head_without_rewriting_the_index() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=20).map(raw_block).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        source = Source((0..=20).map(|height| raw_branch_block(height, 15)).collect());
        let (next_state, head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(next_state, state);
        assert_eq!(head.first().unwrap().height, 11);
        assert_eq!(head[4].hash, branch_hash(15));
        assert_eq!(head.last().unwrap().hash, branch_hash(20));
    });
}

#[test]
fn rolls_the_durable_tip_back_to_a_shorter_chain() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=20).map(raw_block).collect());
        let (_, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        source = Source((0..=5).map(raw_block).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(state.durable_tip().unwrap().height, 5);
        assert!(head.is_empty());
        assert!(
            index
                .snapshot(state.generation())
                .unwrap()
                .block_by_hash::<CompactBlockRecord>(hash(6))
                .unwrap()
                .is_none()
        );
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

#[test]
fn atomically_replaces_a_durable_reorg() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=120).map(raw_block).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();
        assert_eq!(state.durable_tip().unwrap().height, 110);

        source = Source((0..=121).map(|height| raw_branch_block(height, 21)).collect());
        let (state, head) =
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await.unwrap();

        assert_eq!(state.durable_tip().unwrap().height, 111);
        assert_eq!(
            index
                .snapshot(state.generation())
                .unwrap()
                .block::<CompactBlockRecord>(21)
                .unwrap()
                .hash,
            branch_hash(21)
        );
        assert_eq!(head.first().unwrap().height, 112);
        assert_eq!(head.last().unwrap().height, 121);
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

#[test]
fn deep_reorg_is_reported_then_recovered() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=120).map(raw_block).collect());
        let (_, head) =
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        source = Source((0..=121).map(|height| raw_branch_block(height, 20)).collect());
        assert!(matches!(
            sync_head_once(&index, &mut source, &head, PipelineConfig::default()).await,
            Err(HeadSyncError::DeepReorg { height: 20 })
        ));
        let (state, head) =
            recover_deep_reorg(&index, &mut source, &head, PipelineConfig::default())
                .await
                .unwrap();

        assert_eq!(state.durable_tip().unwrap().height, 111);
        assert_eq!(
            index
                .snapshot(state.generation())
                .unwrap()
                .block::<CompactBlockRecord>(20)
                .unwrap()
                .hash,
            branch_hash(20)
        );
        assert_eq!(head.first().unwrap().height, 112);
        assert_eq!(head.last().unwrap().height, 121);
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

#[test]
fn restart_recovers_a_persisted_noncanonical_suffix() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let mut source = Source((0..=120).map(raw_block).collect());
        sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();

        let mut source = Source((0..=105).map(|height| raw_branch_block(height, 100)).collect());
        assert!(matches!(
            sync_head_once(&index, &mut source, &[], PipelineConfig::default()).await,
            Err(HeadSyncError::DeepReorg { height: 110 })
        ));

        let (state, head) =
            recover_deep_reorg(&index, &mut source, &[], PipelineConfig::default()).await.unwrap();
        assert_eq!(state.durable_tip().unwrap().height, 99);
        assert_eq!(
            index
                .snapshot(state.generation())
                .unwrap()
                .block::<CompactBlockRecord>(99)
                .unwrap()
                .hash,
            hash(99)
        );
        assert_eq!(head.first().unwrap().height, 100);
        assert_eq!(head.first().unwrap().hash, branch_hash(100));
        assert_eq!(head.last().unwrap().height, 105);
        index.latest().unwrap().verify_continuity().unwrap();
    });
}

fn raw_branch_block(height: u32, fork: u32) -> RawIndexBlock {
    let mut block = raw_block(height);
    if height >= fork {
        block.hash = branch_hash(height);
        block.txids[0] = transaction::Hash(branch_hash(height).0);
        block.bytes[4..36].copy_from_slice(
            &if height == fork { hash(height - 1) } else { branch_hash(height - 1) }.0,
        );
    }
    block
}

fn branch_hash(height: u32) -> block::Hash {
    let mut hash = hash(height);
    hash.0[31] = 1;
    hash
}

#[test]
fn only_a_tip_change_makes_a_reconcile_span() {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let ((), lines) = capture_spans(|| {
        let test = tracing::info_span!("test.head_reconcile");
        let work = async {
            let dir = tempfile::tempdir().unwrap();
            let index = open_index(dir.path());
            let config = PipelineConfig::default();
            let mut source = Source((0..=150).map(raw_block).collect());
            let (_, head) = sync_head_once(&index, &mut source, &[], config).await.unwrap();
            let mut unchanged = TipOnly(BlockId::new(150, hash(150)));
            let (_, head) = sync_head_once(&index, &mut unchanged, &head, config).await.unwrap();
            let mut branch =
                Source((0..=152).map(|height| raw_branch_block(height, 145)).collect());
            sync_head_once(&index, &mut branch, &head, config).await.unwrap();
        };
        runtime.block_on(work.instrument(test));
    });

    // The first fill and the reorg each make a span. The unchanged tip makes none.
    let spans: Vec<_> =
        closed_spans_under(&lines, "head.reconcile", "test.head_reconcile").collect();
    assert_eq!(spans.len(), 2, "{spans:?}");
    assert!(spans[0].get("from_height").is_none());
    let reorg = spans[1];
    assert_eq!(reorg["from_height"], 150);
    assert_eq!(reorg["to_height"], 152);
    // The old durable tip is 140, below the first changed block 145.
    assert_eq!(reorg["ancestor_height"], 140);
    assert_eq!(reorg["replaced"], 2);
    assert!(reorg.get("otel.status_code").is_none());
}

#[test]
fn incomplete_volatile_head_stays_incomplete_across_unchanged_tip_and_extension() {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = open_index(dir.path());
        let config = PipelineConfig::default();

        // Seed durable blocks 0..=90 (PERSIST_DEPTH = 10 behind tip 100) with payload coverage through 90.
        let mut source = Source((0..=100).map(raw_block).collect());
        let HeadSyncOutcome::Updated { state, volatile: seeded } =
            sync_head_outcome(&index, &mut source, &[], &[], true, config).await.unwrap()
        else {
            panic!("expected initial sync update");
        };
        assert!(seeded.ironwood_payloads_complete);
        let durable_h = state.durable_tip().unwrap().height;
        assert_eq!(durable_h, 90);
        assert_eq!(index.latest().unwrap().ironwood_payloads_through().unwrap(), Some(durable_h));

        // Build an incomplete volatile head over heights 91..=92 on top of durable 90.
        let mut builder = OrderedBuilder::new(state, config.max_pending_bytes).unwrap();
        for h in (durable_h + 1)..=(durable_h + 2) {
            builder.push(ztreamer_chain::parser::parse_block(&raw_block(h)).unwrap()).unwrap();
        }
        let (volatile, volatile_payloads, _) =
            builder.drain_records_with_payloads(durable_h + 2, config.max_batch_bytes).unwrap();
        assert_eq!(volatile.len(), 2);

        // (a) Unchanged-tip poll returns Unchanged without cloning the volatile head or payloads.
        let mut unchanged = TipOnly(BlockId::new(durable_h + 2, hash(durable_h + 2)));
        assert_eq!(
            sync_head_outcome(&index, &mut unchanged, &volatile, &volatile_payloads, false, config)
                .await
                .unwrap(),
            HeadSyncOutcome::Unchanged(state)
        );

        // (b) Extending to 95 keeps retained incomplete blocks 91..=92 volatile, so volatile remains incomplete.
        let mut mid_source = Source((0..=(durable_h + 5)).map(raw_block).collect());
        let HeadSyncOutcome::Updated { state: mid_state, volatile: mid_volatile } =
            sync_head_outcome(
                &index,
                &mut mid_source,
                &volatile,
                &volatile_payloads,
                false,
                config,
            )
            .await
            .unwrap()
        else {
            panic!("expected extension update");
        };
        assert_eq!(mid_state.durable_tip().unwrap().height, durable_h);
        assert!(!mid_volatile.ironwood_payloads_complete);
        assert_eq!(mid_volatile.blocks.len(), 5);

        // (c) Extending from 95 -> 105 promotes retained incomplete blocks 91..=92 into durable 91..=95;
        // durable watermark must remain at 90, while the new volatile tail 96..=105 is complete.
        let mut extended = Source((0..=(durable_h + 15)).map(raw_block).collect());
        let HeadSyncOutcome::Updated { state: next_state, volatile: next_volatile } =
            sync_head_outcome(
                &index,
                &mut extended,
                &mid_volatile.blocks,
                &mid_volatile.ironwood_payloads,
                mid_volatile.ironwood_payloads_complete,
                config,
            )
            .await
            .unwrap()
        else {
            panic!("expected promotion update");
        };
        assert_eq!(next_state.durable_tip().unwrap().height, durable_h + 5);
        assert_eq!(index.latest().unwrap().ironwood_payloads_through().unwrap(), Some(durable_h));
        assert_eq!(next_volatile.blocks.len(), 10);
        assert!(next_volatile.ironwood_payloads_complete);
    });
}

#[test]
fn unchanged_head_poll_reuses_volatile_payload_allocation() {
    use std::sync::Arc;
    use ztreamer_chain::types::{
        IRONWOOD_OPAQUE_PAYLOAD_BYTES, IronwoodBlockPayloads, IronwoodTxPayloads,
    };

    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let index = Arc::new(open_index(dir.path()));
        let config = PipelineConfig::default();

        let mut source = Source((0..=12).map(raw_block).collect());
        let HeadSyncOutcome::Updated { state, mut volatile } =
            sync_head_outcome(&index, &mut source, &[], &[], true, config).await.unwrap()
        else {
            panic!("expected initial sync update");
        };
        let tip = volatile.blocks.last().unwrap();
        let tip_id = BlockId::new(tip.height, tip.hash);
        volatile.ironwood_payloads = vec![IronwoodBlockPayloads {
            height: tip.height,
            entries: vec![IronwoodTxPayloads {
                tx_index: 1,
                action_count: 1,
                payload_len: IRONWOOD_OPAQUE_PAYLOAD_BYTES as u16,
                raw_bytes: vec![0xab; IRONWOOD_OPAQUE_PAYLOAD_BYTES],
            }],
        }];

        let follower = HeadFollower::new(Arc::clone(&index), state);
        follower.publish_volatile_head(state, volatile).unwrap();
        let before = follower.snapshot();

        let mut unchanged = TipOnly(tip_id);
        follower.sync_head(&mut unchanged, config).await.unwrap();
        let after = follower.snapshot();

        assert!(Arc::ptr_eq(&before.volatile_head, &after.volatile_head));
        assert!(Arc::ptr_eq(&before.volatile_ironwood_payloads, &after.volatile_ironwood_payloads));
        assert!(after.tip_fresh);
    });
}
