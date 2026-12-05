//! The indexed node returns PQ locks as canonical addresses with an empty script field.

use std::collections::HashSet;

use zakura_chain::{amount::Amount, parameters::Network, transparent};
use zakura_rpc::{
    client::{GetAddressBalanceRequest, Utxo},
    methods::UtxoAddress,
};
use ztreamer_backend::{AddressUtxo, AddressUtxoOutput, BackendError, PqLock, TransparentAddress};

use super::ZakuraClient;

/// A successful balance lookup for a public probe address establishes that the index is readable.
pub(crate) async fn probe(node: &ZakuraClient, network: &Network) -> bool {
    if !matches!(network, Network::Testnet(parameters) if parameters.is_regtest()) {
        return false;
    }
    let probe =
        TransparentAddress::pq(network, PqLock { format: 0, scheme: 1, commitment: [0; 32] });
    node.get_address_balance(&GetAddressBalanceRequest::new(vec![probe.to_string()])).await.is_ok()
}

/// Checks the indexed coin belongs to the query and preserves its typed lock.
pub(crate) fn indexed_coin(
    utxo: &Utxo,
    network: &Network,
    requested: &HashSet<TransparentAddress>,
) -> Result<AddressUtxo, BackendError> {
    let (address, hash, index, lock_script, zatoshis, height) = utxo.into_parts();
    let value = Amount::try_from(zatoshis)?;
    let (address, output) = match address {
        UtxoAddress::Transparent(address) => (
            TransparentAddress::Legacy(address),
            AddressUtxoOutput::Legacy(transparent::Output { value, lock_script }),
        ),
        UtxoAddress::Pq(address) => {
            if !lock_script.as_raw_bytes().is_empty() || address.network_kind() != network.kind() {
                return Err(BackendError::Unexpected(
                    "PQ output has an unexpected network or legacy script".into(),
                ));
            }
            let coin = address.lock();
            let lock = PqLock {
                format: coin.parameters.format(),
                scheme: coin.parameters.scheme(),
                commitment: coin.commitment,
            };
            (TransparentAddress::pq(network, lock), AddressUtxoOutput::Pq { value, lock })
        }
    };
    if !requested.contains(&address) {
        return Err(BackendError::Unexpected("node returned an unrequested address".into()));
    }
    Ok(AddressUtxo {
        address,
        output,
        outpoint: transparent::OutPoint { hash, index: index.index() },
        height,
    })
}
