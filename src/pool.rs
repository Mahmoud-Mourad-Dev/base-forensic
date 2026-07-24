use std::{collections::HashMap, str::FromStr, sync::Arc};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_provider::Provider;
use alloy_rpc_types::{BlockId, TransactionInput, TransactionRequest};
use anyhow::Result;
use serde::Deserialize;

use crate::{
    fetcher::BaseProvider,
    types::{EvidenceItem, EvidenceStatus, PoolIdentity, PoolType},
};

#[derive(Debug, Deserialize)]
struct Registry {
    schema_version: String,
    entries: Vec<RegistryEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct RegistryEntry {
    factory: String,
    dex_name: String,
    relationship_method: String,
    fee_model: String,
    provenance: String,
}

/// يتحقق من كل مسبح عند رقم الكتلة نفسه. فشل أي استدعاء لا يتحول إلى ثقة صامتة.
pub async fn verify_pools(
    provider: Arc<BaseProvider>,
    addresses: impl IntoIterator<Item = Address>,
    block_number: u64,
) -> HashMap<Address, PoolIdentity> {
    let registry = load_registry();
    let mut result = HashMap::new();
    for address in addresses {
        let identity = verify_pool(&provider, address, block_number, &registry)
            .await
            .unwrap_or_else(|error| {
                PoolIdentity::unsupported(address, format!("فشل التحقق on-chain: {error}"))
            });
        result.insert(address, identity);
    }
    result
}

async fn verify_pool(
    provider: &BaseProvider,
    pool: Address,
    block_number: u64,
    registry: &Registry,
) -> Result<PoolIdentity> {
    let token0 = call_address(provider, pool, selector("token0()"), block_number).await?;
    let token1 = call_address(provider, pool, selector("token1()"), block_number).await?;
    anyhow::ensure!(token0 != token1, "token0 يساوي token1");
    let factory = call_address(provider, pool, selector("factory()"), block_number).await?;
    let code = provider
        .get_code_at(pool)
        .block_id(BlockId::number(block_number))
        .await?;
    anyhow::ensure!(!code.is_empty(), "لا يوجد runtime bytecode عند عنوان المسبح");
    let code_hash = keccak256(&code);
    let stable = call_bool(provider, pool, selector("stable()"), block_number)
        .await
        .ok();

    let registry_entry = registry.entries.iter().find(|entry| {
        Address::from_str(&entry.factory)
            .ok()
            .is_some_and(|known| known == factory)
    });
    let relationship = if stable.is_some() {
        verify_get_pool(
            provider,
            factory,
            token0,
            token1,
            stable.unwrap_or(false),
            pool,
            block_number,
        )
        .await
    } else {
        verify_get_pair(provider, factory, token0, token1, pool, block_number).await
    };
    let relationship_verified = relationship.unwrap_or(false);
    let trusted = relationship_verified && registry_entry.is_some();
    let pool_type = match stable {
        Some(true) => PoolType::AerodromeClassicStable,
        Some(false) => PoolType::AerodromeClassicVolatile,
        None => PoolType::UniswapV2Compatible,
    };
    let status = if trusted {
        EvidenceStatus::Verified
    } else if relationship_verified {
        EvidenceStatus::Inferred
    } else {
        EvidenceStatus::Unsupported
    };
    let mut evidence = vec![
        EvidenceItem {
            kind: "eth_call".into(),
            value: format!("token0={token0:#x},token1={token1:#x}"),
            source: format!("block {block_number}"),
            status: EvidenceStatus::Verified,
        },
        EvidenceItem {
            kind: "factory".into(),
            value: format!("{factory:#x}"),
            source: format!("factory() at block {block_number}"),
            status: EvidenceStatus::Verified,
        },
        EvidenceItem {
            kind: "factory_relationship".into(),
            value: relationship_verified.to_string(),
            source: registry_entry
                .map(|entry| entry.relationship_method.clone())
                .unwrap_or_else(|| "getPair/getPool probe".into()),
            status: if relationship_verified {
                EvidenceStatus::Verified
            } else {
                EvidenceStatus::Unsupported
            },
        },
        EvidenceItem {
            kind: "runtime_bytecode_hash".into(),
            value: code_hash.to_string(),
            source: format!("eth_getCode at block {block_number}"),
            status: EvidenceStatus::Verified,
        },
    ];
    if let Some(entry) = registry_entry {
        evidence.push(EvidenceItem {
            kind: "registry_provenance".into(),
            value: entry.dex_name.clone(),
            source: entry.provenance.clone(),
            status: EvidenceStatus::Verified,
        });
    }
    evidence.push(EvidenceItem {
        kind: "registry_schema".into(),
        value: registry.schema_version.clone(),
        source: "config/dex-registry.json".into(),
        status: EvidenceStatus::Verified,
    });

    let mut warnings = Vec::new();
    if registry_entry.is_none() {
        warnings.push("factory غير موجود في registry ذي provenance؛ لم يُعيّن اسم DEX".into());
    }
    if !relationship_verified {
        warnings.push("تعذر إثبات علاقة المصنع بالمسبح عبر getPair/getPool".into());
    }
    warnings.push("لم يُثبت proxy implementation؛ الحقل يبقى مجهولاً".into());

    Ok(PoolIdentity {
        pool_address: pool,
        factory_address: Some(factory),
        token0: Some(token0),
        token1: Some(token1),
        pool_type,
        dex_name: registry_entry.map(|entry| entry.dex_name.clone()),
        fee_model: registry_entry.map(|entry| entry.fee_model.clone()),
        stable,
        runtime_bytecode_hash: Some(code_hash),
        implementation_address: None,
        swap_method_selector: Some("0x022c0d9f".into()),
        swap_event_signature: format!(
            "{:#x}",
            keccak256("Swap(address,uint256,uint256,uint256,uint256,address)")
        ),
        evidence_status: status,
        evidence,
        warnings,
    })
}

async fn verify_get_pair(
    provider: &BaseProvider,
    factory: Address,
    token0: Address,
    token1: Address,
    expected: Address,
    block: u64,
) -> Result<bool> {
    let mut input = selector("getPair(address,address)").to_vec();
    input.extend(encode_address(token0));
    input.extend(encode_address(token1));
    Ok(call_address(provider, factory, input, block).await? == expected)
}

async fn verify_get_pool(
    provider: &BaseProvider,
    factory: Address,
    token0: Address,
    token1: Address,
    stable: bool,
    expected: Address,
    block: u64,
) -> Result<bool> {
    let mut input = selector("getPool(address,address,bool)").to_vec();
    input.extend(encode_address(token0));
    input.extend(encode_address(token1));
    let mut encoded_bool = [0u8; 32];
    encoded_bool[31] = u8::from(stable);
    input.extend(encoded_bool);
    Ok(call_address(provider, factory, input, block).await? == expected)
}

async fn call_address(
    provider: &BaseProvider,
    to: Address,
    input: impl Into<Vec<u8>>,
    block: u64,
) -> Result<Address> {
    let output = eth_call(provider, to, input.into(), block).await?;
    anyhow::ensure!(output.len() >= 32, "استجابة address أقصر من 32 بايت");
    Ok(Address::from_slice(&output[output.len() - 20..]))
}

async fn call_bool(
    provider: &BaseProvider,
    to: Address,
    input: impl Into<Vec<u8>>,
    block: u64,
) -> Result<bool> {
    let output = eth_call(provider, to, input.into(), block).await?;
    anyhow::ensure!(output.len() >= 32, "استجابة bool أقصر من 32 بايت");
    Ok(output[output.len() - 1] != 0)
}

async fn eth_call(
    provider: &BaseProvider,
    to: Address,
    input: Vec<u8>,
    block: u64,
) -> Result<Bytes> {
    let request = TransactionRequest::default()
        .to(to)
        .input(TransactionInput::new(Bytes::from(input)));
    Ok(provider
        .call(request.into())
        .block(BlockId::number(block))
        .await?)
}

fn selector(signature: &str) -> [u8; 4] {
    let hash: B256 = keccak256(signature.as_bytes());
    hash[..4].try_into().expect("طول selector ثابت")
}

fn encode_address(address: Address) -> [u8; 32] {
    let mut encoded = [0u8; 32];
    encoded[12..].copy_from_slice(address.as_slice());
    encoded
}

fn load_registry() -> Registry {
    serde_json::from_str(include_str!("../config/dex-registry.json"))
        .expect("config/dex-registry.json صالح وقت البناء")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_entries_have_provenance() {
        let registry = load_registry();
        assert!(!registry.entries.is_empty());
        assert!(registry.entries.iter().all(|entry| {
            Address::from_str(&entry.factory).is_ok()
                && entry.provenance.starts_with("https://")
                && !entry.dex_name.is_empty()
        }));
    }

    #[test]
    fn abi_address_encoding_preserves_all_twenty_bytes() {
        let address = Address::with_last_byte(0xab);
        let encoded = encode_address(address);
        assert_eq!(&encoded[..12], &[0u8; 12]);
        assert_eq!(&encoded[12..], address.as_slice());
    }
}
