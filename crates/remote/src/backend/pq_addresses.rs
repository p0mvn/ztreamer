//! The indexed node returns PQ locks as canonical addresses with an empty script field.

use std::collections::HashSet;

use serde::Deserialize;
use zakura_chain::{amount::Amount, block, parameters::Network, transparent};
use zakura_rpc::{client::GetAddressBalanceRequest, methods::GetAddressUtxosRequest};
use ztreamer_backend::{AddressUtxo, AddressUtxoOutput, BackendError, PqLock, TransparentAddress};

use super::{ZakuraClient, error::NodeCallError};

/// A successful balance lookup for a public probe address establishes that the index is readable.
pub(crate) async fn probe(node: &ZakuraClient, network: &Network) -> bool {
    if !matches!(network, Network::Testnet(parameters) if parameters.is_regtest()) {
        return false;
    }
    let probe =
        TransparentAddress::pq(network, PqLock { format: 0, scheme: 1, commitment: [0; 32] });
    node.get_address_balance(&GetAddressBalanceRequest::new(vec![probe.to_string()])).await.is_ok()
}

pub(crate) async fn utxos(
    node: &ZakuraClient,
    network: &Network,
    requested: &HashSet<TransparentAddress>,
) -> Result<Vec<AddressUtxo>, BackendError> {
    let request =
        GetAddressUtxosRequest::new(requested.iter().map(ToString::to_string).collect(), false);
    node.indexed_utxos::<IndexedUtxo>(&request)
        .await
        .map_err(NodeCallError)?
        .into_iter()
        .map(|row| row.into_output(network, requested))
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IndexedUtxo {
    address: String,
    txid: String,
    output_index: u32,
    script: String,
    satoshis: u64,
    height: block::Height,
}

impl IndexedUtxo {
    fn into_output(
        self,
        network: &Network,
        requested: &HashSet<TransparentAddress>,
    ) -> Result<AddressUtxo, BackendError> {
        let address = TransparentAddress::parse(&self.address, network)
            .map_err(|_| BackendError::Unexpected("invalid indexed output address".into()))?;
        if !requested.contains(&address) {
            return Err(BackendError::Unexpected("node returned an unrequested address".into()));
        }
        let hash = self
            .txid
            .parse()
            .map_err(|_| BackendError::Unexpected("invalid indexed output txid".into()))?;
        let value = Amount::try_from(self.satoshis)?;
        let output = match address {
            TransparentAddress::Pq { lock, .. } if self.script.is_empty() => {
                AddressUtxoOutput::Pq { value, lock }
            }
            TransparentAddress::Pq { .. } => {
                return Err(BackendError::Unexpected("PQ output carries a legacy script".into()));
            }
            TransparentAddress::Legacy(_) => {
                let script = hex::decode(self.script)
                    .map_err(|_| BackendError::Unexpected("invalid legacy output script".into()))?;
                AddressUtxoOutput::Legacy(transparent::Output {
                    value,
                    lock_script: transparent::Script::new(&script),
                })
            }
        };
        Ok(AddressUtxo {
            address,
            outpoint: transparent::OutPoint { hash, index: self.output_index },
            output,
            height: self.height,
        })
    }
}
