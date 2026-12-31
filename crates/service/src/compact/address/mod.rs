//! Transparent address requests: transaction lookups, balances, and UTXOs.

mod history;

use std::{collections::HashSet, time::Duration};

use futures_util::stream;
use prost::Message as _;
use tonic::Status;
use zakura_chain::block;
use ztreamer_backend::{AddressUtxo, AddressUtxoOutput, TransparentAddress};
use ztreamer_protocol::proto;

use super::{
    CompactService, RpcStream,
    idle::{StreamTimeouts, eager_idle_guarded_stream, idle_guarded_stream},
    work_limit::{WorkClass, WorkPermit},
};

/// Default no-progress idle timeout for transparent-address response streams (`GetTaddressTxids`,
/// `GetTaddressTransactions`, and `GetAddressUtxosStream`).
pub const DEFAULT_ADDRESS_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const ADDRESS_STREAM_IDLE_TIMEOUT_MESSAGE: &str =
    "address stream timed out waiting for client progress";

const MAX_UTXO_ADDRESSES: usize = 1_000;

/// Default maximum encoded protobuf bytes returned by one `GetAddressUtxos` or
/// `GetAddressUtxosStream` response (16 MiB).
pub const MAX_UTXO_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

impl CompactService {
    pub(crate) async fn taddress_transactions(
        &self,
        request: proto::TransparentAddressBlockFilter,
    ) -> Result<RpcStream<proto::RawTransaction>, Status> {
        let address = self.parse_address_syntax(&request.address)?;
        let range =
            request.range.ok_or_else(|| Status::invalid_argument("block range is required"))?;
        let endpoint = |endpoint: Option<proto::BlockId>| -> Result<Option<u32>, Status> {
            endpoint
                .map(|block| {
                    if address.is_pq() && !block.hash.is_empty() {
                        return Err(Status::invalid_argument("PQ range endpoints must be heights"));
                    }
                    u32::try_from(block.height)
                        .map_err(|_| Status::invalid_argument("block height exceeds u32"))
                })
                .transpose()
        };
        let raw_start = endpoint(range.start)?;
        let raw_end = endpoint(range.end)?;
        let permit = self.work_limit(WorkClass::AddressHistory).admit().await?;
        let idle_timeout = self.address_stream_idle_timeout;
        if address.is_pq() {
            let start =
                raw_start.ok_or_else(|| Status::invalid_argument("range.start is required"))?;
            let stream = history::pq_history(self.backend.clone(), address, start, raw_end).await?;
            return Ok(idle_guarded_stream(
                stream,
                permit,
                StreamTimeouts {
                    idle: idle_timeout,
                    max_duration: None,
                    message: ADDRESS_STREAM_IDLE_TIMEOUT_MESSAGE,
                },
            ));
        }
        let tip = self.zakura_tip().await?;
        let mut start = raw_start.map_or(0, |height| height.min(tip));
        let mut end = raw_end.map_or(tip, |height| height.min(tip));
        if end == 0 {
            end = tip;
        }
        if start > end {
            std::mem::swap(&mut start, &mut end);
        }
        let transactions = self
            .backend
            .address_transaction_ids(address, block::Height(start)..=block::Height(end))
            .await?;

        let service = self.clone();
        let inner = stream::try_unfold(
            (service, transactions.into_iter()),
            |(service, mut ids)| async move {
                let Some(hash) = ids.next() else {
                    return Ok(None);
                };
                match service.mined_transaction(hash).await? {
                    Some(transaction) => Ok(Some((transaction, (service, ids)))),
                    None => Err(Status::unavailable(
                        "Zakura address index referenced a missing transaction",
                    )),
                }
            },
        );
        Ok(eager_idle_guarded_stream(
            inner,
            permit,
            StreamTimeouts {
                idle: idle_timeout,
                max_duration: None,
                message: ADDRESS_STREAM_IDLE_TIMEOUT_MESSAGE,
            },
        ))
    }

    pub(crate) async fn taddress_balance(
        &self,
        addresses: Vec<String>,
    ) -> Result<proto::Balance, Status> {
        self.taddress_balance_parsed(self.parse_addresses(addresses)?).await
    }

    pub(crate) async fn taddress_balance_parsed(
        &self,
        addresses: HashSet<TransparentAddress>,
    ) -> Result<proto::Balance, Status> {
        self.check_address_support(&addresses)?;
        let _permit = self.work_limit(WorkClass::Address).admit().await?;
        let balance = self.backend.address_balance(addresses).await?;
        Ok(proto::Balance {
            value_zat: i64::try_from(u64::from(balance))
                .map_err(|_| Status::out_of_range("transparent balance exceeds i64"))?,
        })
    }

    pub(crate) async fn address_utxos(
        &self,
        request: proto::GetAddressUtxosArg,
    ) -> Result<Vec<proto::GetAddressUtxosReply>, Status> {
        let (utxos, _permit) = self.fetch_filtered_utxos(request).await?;
        let max_bytes = self.utxo_max_response_bytes;
        let mut total_bytes = 0usize;
        let mut replies = Vec::with_capacity(utxos.len());
        for utxo in utxos {
            let reply = utxo_reply(utxo)?;
            total_bytes = total_bytes.saturating_add(reply.encoded_len());
            if total_bytes > max_bytes {
                return Err(utxo_budget_exceeded(max_bytes));
            }
            replies.push(reply);
        }
        Ok(replies)
    }

    pub(crate) async fn address_utxos_stream(
        &self,
        request: proto::GetAddressUtxosArg,
    ) -> Result<RpcStream<proto::GetAddressUtxosReply>, Status> {
        let (utxos, permit) = self.fetch_filtered_utxos(request).await?;
        let max_bytes = self.utxo_max_response_bytes;
        let mut total_bytes = 0usize;
        let mut iter = utxos.into_iter();
        let inner = tokio_stream::iter(std::iter::from_fn(move || {
            let utxo = iter.next()?;
            let reply = match utxo_reply(utxo) {
                Ok(reply) => reply,
                Err(error) => return Some(Err(error)),
            };
            total_bytes = total_bytes.saturating_add(reply.encoded_len());
            if total_bytes > max_bytes {
                return Some(Err(utxo_budget_exceeded(max_bytes)));
            }
            Some(Ok(reply))
        }));
        Ok(idle_guarded_stream(
            inner,
            permit,
            StreamTimeouts {
                idle: self.address_stream_idle_timeout,
                max_duration: None,
                message: ADDRESS_STREAM_IDLE_TIMEOUT_MESSAGE,
            },
        ))
    }

    async fn fetch_filtered_utxos(
        &self,
        request: proto::GetAddressUtxosArg,
    ) -> Result<(Vec<AddressUtxo>, WorkPermit), Status> {
        if request.addresses.len() > MAX_UTXO_ADDRESSES {
            return Err(Status::invalid_argument(format!(
                "too many addresses: {} exceeds {MAX_UTXO_ADDRESSES}",
                request.addresses.len()
            )));
        }
        let addresses = self.parse_addresses(request.addresses)?;
        self.check_address_support(&addresses)?;
        let permit = self.work_limit(WorkClass::Address).admit().await?;
        let mut utxos = self.backend.address_utxos(addresses).await?;
        utxos.retain(|utxo| u64::from(utxo.height.0) >= request.start_height);
        if let Ok(limit) = usize::try_from(request.max_entries)
            && limit > 0
        {
            utxos.truncate(limit);
        }
        for utxo in &utxos {
            i32::try_from(utxo.outpoint.index)
                .map_err(|_| Status::data_loss("transparent output index exceeds i32"))?;
            i64::try_from(u64::from(utxo.output.value()))
                .map_err(|_| Status::out_of_range("transparent output value exceeds i64"))?;
        }
        Ok((utxos, permit))
    }

    fn parse_addresses(
        &self,
        addresses: impl IntoIterator<Item = String>,
    ) -> Result<HashSet<TransparentAddress>, Status> {
        addresses.into_iter().map(|address| self.parse_address_syntax(&address)).collect()
    }

    fn check_address_support(&self, parsed: &HashSet<TransparentAddress>) -> Result<(), Status> {
        if !self.backend.supports_pq_transparent() && parsed.iter().any(TransparentAddress::is_pq) {
            return Err(Status::unimplemented(
                "post-quantum transparent addresses are not supported by this backend",
            ));
        }
        Ok(())
    }

    pub(crate) fn parse_address_syntax(&self, address: &str) -> Result<TransparentAddress, Status> {
        TransparentAddress::parse(address, &self.backend.network())
            .map_err(|error| Status::invalid_argument(error.to_string()))
    }

    async fn zakura_tip(&self) -> Result<u32, Status> {
        self.backend
            .tip_height()
            .await?
            .map(|height| height.0)
            .ok_or_else(|| Status::unavailable("Zakura chain is empty"))
    }
}

fn utxo_budget_exceeded(limit: usize) -> Status {
    Status::resource_exhausted(format!("UTXO response exceeds {limit} bytes"))
}

fn utxo_reply(utxo: AddressUtxo) -> Result<proto::GetAddressUtxosReply, Status> {
    let index = i32::try_from(utxo.outpoint.index)
        .map_err(|_| Status::data_loss("transparent output index exceeds i32"))?;
    let value_zat = i64::try_from(u64::from(utxo.output.value()))
        .map_err(|_| Status::out_of_range("transparent output value exceeds i64"))?;
    let (script, pq) = match utxo.output {
        AddressUtxoOutput::Legacy(output) => (output.lock_script.as_raw_bytes().to_vec(), None),
        AddressUtxoOutput::Pq { lock, .. } => (
            Vec::new(),
            Some(proto::PqOutputData {
                format: u32::from(lock.format),
                scheme: u32::from(lock.scheme),
                commitment: lock.commitment.to_vec(),
            }),
        ),
    };
    Ok(proto::GetAddressUtxosReply {
        address: utxo.address.to_string(),
        txid: utxo.outpoint.hash.0.to_vec(),
        index,
        script,
        value_zat,
        height: u64::from(utxo.height.0),
        pq,
    })
}

#[cfg(test)]
mod tests;
