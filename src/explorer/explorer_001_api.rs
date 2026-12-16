//! RemzarScan read-only HTTP API.

use crate::blockchain::block_002_blocks::Block;
use crate::blockchain::transaction_004_tx_kind::TxKind;
use crate::blockchain::transaction_005_tx_batch::TransactionBatch;
use crate::storage::rocksdb_005_manager::RockDBManager;
use crate::storage::rocksdb_006_manager_ext::CanonicalTipView;
use crate::utility::alpha_001_global_configuration::GlobalConfiguration as G;
use crate::utility::helper::UNIT_DIVISOR;
use axum::{
    Router,
    body::Body,
    extract::{
        Path, Query, Request, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::{
    fmt::{self, Debug},
    io::{self, Write},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};
use tower_http::cors::CorsLayer;

type Hash = [u8; 64];
type ReadRecord<'a> = dyn Fn(&str, &[u8]) -> Result<Option<Vec<u8>>, ApiError> + 'a;
const MAX_PAGE: usize = 20;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct ApiState {
    manager: Arc<RockDBManager>,
    permits: Arc<Semaphore>,
    max_record_bytes: usize,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: &'static str,
}

impl ApiError {
    fn bad(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }

    fn unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "Canonical block data is unavailable or inconsistent.",
        }
    }

    fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: "The canonical view changed. Refresh and try again.",
        }
    }

    fn missing() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: "Block not found.",
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            axum::Json(json!({
                "error": self.message
            })),
        )
            .into_response();
        if self.status == StatusCode::TOO_MANY_REQUESTS
            || self.status == StatusCode::SERVICE_UNAVAILABLE
        {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        }
        response
    }
}

fn internal(error: impl Debug) -> ApiError {
    tracing::warn!(?error, "[EXPLORER] Read failed");
    ApiError::unavailable()
}

#[must_use = "Keep the explorer guard alive for the lifetime of the node loop"]
pub struct ExplorerHandle {
    shutdown: Option<oneshot::Sender<()>>,
    permits: Arc<Semaphore>,
    _task: JoinHandle<()>,
}

impl Drop for ExplorerHandle {
    fn drop(&mut self) {
        self.permits.close();
        if let Some(sender) = self.shutdown.take()
            && sender.send(()).is_err()
        {
            tracing::debug!("[EXPLORER] HTTP task already stopped");
        }
    }
}

/// Returns None when REMZAR_EXPLORER_BIND is absent.
/// Loopback binding is intentional: publish through an HTTPS proxy/tunnel.
pub async fn start_from_env(manager: Arc<RockDBManager>) -> io::Result<Option<ExplorerHandle>> {
    let configured = match std::env::var("REMZAR_EXPLORER_BIND") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
    };
    let address: SocketAddr = configured
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "REMZAR_EXPLORER_BIND must be a loopback address with a nonzero port",
        ));
    }
    if UNIT_DIVISOR != 100_000_000 {
        return Err(io::Error::other(
            "Explorer requires the frontend amount scale to be updated",
        ));
    }
    let max_record_bytes = usize::try_from(G::MAX_BLOCK_SIZE)
        .map_err(io::Error::other)?
        .checked_add(G::MAX_BATCH_SERIALIZED_OVERHEAD)
        .ok_or_else(|| io::Error::other("Explorer record limit overflow"))?;
    manager.open_db_blockchain().map_err(io::Error::other)?;
    let listener = TcpListener::bind(address).await?;
    let permits = Arc::new(Semaphore::new(2));
    let api_state = ApiState {
        manager,
        permits: Arc::clone(&permits),
        max_record_bytes,
    };
    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("https://www.remzar.com"),
            HeaderValue::from_static("https://remzar.com"),
            HeaderValue::from_static("https://explorer.remzar.com"),
            HeaderValue::from_static("http://localhost:5500"),
            HeaderValue::from_static("http://127.0.0.1:5500"),
            HeaderValue::from_static("http://localhost:8080"),
            HeaderValue::from_static("http://127.0.0.1:8080"),
        ])
        .allow_methods([Method::GET, Method::HEAD])
        .allow_headers([header::ACCEPT]);
    let app = Router::new()
        .route("/api/v1/blocks", get(list_blocks))
        .route("/api/v1/blocks/{id}", get(block_details))
        .fallback(|| async { ApiError::missing() })
        .with_state(api_state)
        .layer(middleware::from_fn(response_policy))
        .layer(cors);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let shutdown = async move {
            if shutdown_rx.await.is_err() {
                tracing::debug!("[EXPLORER] Shutdown sender dropped");
            }
        };
        if let Err(error) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
        {
            tracing::error!(%error, "[EXPLORER] HTTP server stopped");
        }
    });
    tracing::info!(%address, "[EXPLORER] Read-only API listening");
    Ok(Some(ExplorerHandle {
        shutdown: Some(shutdown_tx),
        permits,
        _task: task,
    }))
}

async fn response_policy(request: Request, next: Next) -> Response {
    let mut response = if request.uri().to_string().len() > 1024 {
        ApiError::bad("Request URI is too long.").into_response()
    } else if request.method() != Method::GET && request.method() != Method::HEAD {
        ApiError {
            status: StatusCode::METHOD_NOT_ALLOWED,
            message: "Only GET and HEAD are supported.",
        }
        .into_response()
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if response.status() == StatusCode::METHOD_NOT_ALLOWED {
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    }
    response
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    limit: Option<usize>,
    before: Option<String>,
    tip_hash: Option<String>,
}

async fn list_blocks(
    State(state): State<ApiState>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(query) = query.map_err(|_| ApiError::bad("Invalid query parameters."))?;
    let limit = query.limit.unwrap_or(MAX_PAGE);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(ApiError::bad("limit must be between 1 and 20."));
    }
    if query.before.is_some() != query.tip_hash.is_some() {
        return Err(ApiError::bad(
            "before and tip_hash must be supplied together.",
        ));
    }
    let before = query.before.as_deref().map(parse_height).transpose()?;
    let anchor = query.tip_hash.as_deref().map(parse_hash).transpose()?;
    execute(state, move |read| page(read, limit, before, anchor)).await
}

async fn block_details(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(id) = path.map_err(|_| ApiError::bad("Invalid block identifier."))?;
    let lookup = if id.len() <= 20 && id.bytes().all(|byte| byte.is_ascii_digit()) {
        Lookup::Height(parse_height(&id)?)
    } else {
        Lookup::Hash(parse_hash(&id)?)
    };
    execute(state, move |read| detail(read, lookup)).await
}

enum Lookup {
    Height(u64),
    Hash(Hash),
}

async fn execute<F>(state: ApiState, operation: F) -> Result<Response, ApiError>
where
    F: FnOnce(&ReadRecord<'_>) -> Result<Value, ApiError> + Send + 'static,
{
    if state.permits.is_closed() {
        return Err(ApiError::unavailable());
    }
    let permit = Arc::clone(&state.permits)
        .try_acquire_owned()
        .map_err(|_| ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "Explorer is busy. Try again shortly.",
        })?;
    let work = tokio::task::spawn_blocking(move || {
        // The permit remains held even when the HTTP request times out.
        let _permit = permit;
        let started = Instant::now();
        let db = state.manager.open_db_blockchain().map_err(internal)?;
        let snapshot = db.snapshot();
        let read = |column: &str, key: &[u8]| -> Result<Option<Vec<u8>>, ApiError> {
            if started.elapsed() >= READ_TIMEOUT {
                return Err(ApiError::unavailable());
            }
            let cf = db.cf_handle(column).ok_or_else(ApiError::unavailable)?;
            // Pin first so the size check happens before copying the record.
            let stored = snapshot.get_pinned_cf(cf, key).map_err(internal)?;
            match stored {
                Some(bytes) if bytes.len() <= state.max_record_bytes => Ok(Some(bytes.to_vec())),
                Some(_) => Err(internal("Stored record exceeds explorer bounds")),
                None => Ok(None),
            }
        };
        let data = operation(&read)?;
        let mut output = BoundedOutput {
            bytes: Vec::new(),
            started,
        };
        serde_json::to_writer(&mut output, &data).map_err(internal)?;
        Ok::<Vec<u8>, ApiError>(output.bytes)
    });
    let bytes = tokio::time::timeout(READ_TIMEOUT, work)
        .await
        .map_err(|_| ApiError::unavailable())?
        .map_err(internal)??;
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}

struct BoundedOutput {
    bytes: Vec<u8>,
    started: Instant,
}

impl Write for BoundedOutput {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.started.elapsed() >= READ_TIMEOUT {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Explorer work deadline exceeded",
            ));
        }
        if input.len() > MAX_RESPONSE_BYTES.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other(
                "Explorer JSON response exceeds frontend size limit",
            ));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn parse_height(value: &str) -> Result<u64, ApiError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ApiError::bad("Invalid block height."));
    }
    value
        .parse()
        .map_err(|_| ApiError::bad("Invalid block height."))
}

fn parse_hash(value: &str) -> Result<Hash, ApiError> {
    if value.len() != 128 {
        return Err(ApiError::bad(
            "Hash must contain 128 hexadecimal characters.",
        ));
    }
    let mut result = [0_u8; 64];
    hex::decode_to_slice(value, &mut result).map_err(|_| ApiError::bad("Invalid block hash."))?;
    Ok(result)
}

fn required(read: &ReadRecord<'_>, column: &str, key: &[u8]) -> Result<Vec<u8>, ApiError> {
    read(column, key)?.ok_or_else(ApiError::unavailable)
}

fn canonical_hash(read: &ReadRecord<'_>, height: u64) -> Result<Hash, ApiError> {
    let bytes = required(
        read,
        G::CANONICAL_HEIGHT_TO_HASH_COLUMN_NAME,
        &height.to_be_bytes(),
    )?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::unavailable())
}

fn tip(read: &ReadRecord<'_>) -> Result<CanonicalTipView, ApiError> {
    let bytes = required(
        read,
        G::CANONICAL_CHAIN_VIEW_COLUMN_NAME,
        b"canonical_tip_view",
    )?;
    let view = CanonicalTipView::from_bytes(&bytes).map_err(internal)?;
    if canonical_hash(read, view.tip_height)? != view.tip_hash {
        return Err(ApiError::unavailable());
    }
    Ok(view)
}

fn decode_block(bytes: &[u8], expected: &Hash) -> Result<Block, ApiError> {
    let block = Block::deserialize_from_storage(bytes).map_err(internal)?;
    if block.block_hash != *expected {
        return Err(ApiError::unavailable());
    }
    // Stored genesis is also a Block::new projection in this source tree.
    if !block.verify_block_hash().map_err(internal)? {
        return Err(ApiError::unavailable());
    }
    if block.metadata.index == 0 && block.metadata.previous_hash != [0_u8; 64] {
        return Err(ApiError::unavailable());
    }
    Ok(block)
}

fn block_at(read: &ReadRecord<'_>, height: u64) -> Result<Block, ApiError> {
    let block_hash = canonical_hash(read, height)?;
    let bytes = required(read, G::BLOCK_TO_HASH_COLUMN_NAME, &block_hash)?;
    let block = decode_block(&bytes, &block_hash)?;
    if block.metadata.index != height {
        return Err(ApiError::unavailable());
    }
    let projected = required(
        read,
        G::BLOCKMINT_DATA_COLUMN_NAME,
        format!("block_{height:010}").as_bytes(),
    )?;
    if decode_block(&projected, &block_hash)? != block {
        return Err(internal("Block height/hash projections disagree"));
    }
    if let Some(parent_height) = height.checked_sub(1)
        && canonical_hash(read, parent_height)? != block.metadata.previous_hash
    {
        return Err(ApiError::unavailable());
    }
    Ok(block)
}

// Same serialized field order as TransactionBatch, with a bounded sequence
// decoder so the transaction count is checked while allocating the vector.
#[derive(Deserialize)]
struct StoredBatch {
    index: u64,
    timestamp: u64,
    #[serde(deserialize_with = "bounded_transactions")]
    transactions: Vec<TxKind>,
    #[serde(default)]
    guardian_signature: Option<Vec<u8>>,
}

fn bounded_transactions<'de, D>(deserializer: D) -> Result<Vec<TxKind>, D::Error>
where
    D: Deserializer<'de>,
{
    struct TransactionsVisitor;
    impl<'de> Visitor<'de> for TransactionsVisitor {
        type Value = Vec<TxKind>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a transaction sequence within Remzar's configured limit")
        }
        fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let limit = usize::try_from(G::MAX_TXS_PER_BLOCK).map_err(de::Error::custom)?;
            if sequence.size_hint().is_some_and(|count| count > limit) {
                return Err(de::Error::custom("Too many transactions"));
            }
            let mut transactions = Vec::new();
            while let Some(transaction) = sequence.next_element::<TxKind>()? {
                if transactions.len() >= limit {
                    return Err(de::Error::custom("Too many transactions"));
                }
                transactions.push(transaction);
            }
            Ok(transactions)
        }
    }
    deserializer.deserialize_seq(TransactionsVisitor)
}

fn decode_batch(bytes: &[u8]) -> Result<TransactionBatch, ApiError> {
    let (stored, remaining): (StoredBatch, &[u8]) =
        postcard::take_from_bytes(bytes).map_err(internal)?;
    if !remaining.is_empty() {
        return Err(internal("Trailing data in transaction batch"));
    }
    Ok(TransactionBatch {
        index: stored.index,
        timestamp: stored.timestamp,
        transactions: stored.transactions,
        guardian_signature: stored.guardian_signature,
    })
}

fn batch_for(read: &ReadRecord<'_>, block: &Block) -> Result<Option<TransactionBatch>, ApiError> {
    let key = format!("tx_batch_{:010}", block.metadata.index);
    let stored = read(G::BATCH_BY_BLOCK_HASH_COLUMN_NAME, &block.block_hash)?;
    let projected = read(G::TRANSACTION_BATCH_COLUMN_NAME, key.as_bytes())?;
    let bytes = match (stored, projected) {
        (None, None) if block.metadata.index == 0 && block.batch_key.is_none() => return Ok(None),
        (Some(bytes), Some(height_bytes)) if bytes == height_bytes => bytes,
        _ => return Err(internal("Missing or mismatched batch projections")),
    };
    if block.metadata.index > 0 && block.batch_key.as_deref() != Some(key.as_str()) {
        return Err(internal("Block points to an unexpected batch key"));
    }
    let batch = decode_batch(&bytes)?;
    if batch.index != block.metadata.index {
        return Err(internal("Batch height mismatch"));
    }
    if batch.compute_merkle_root().map_err(internal)? != block.metadata.merkle_root {
        return Err(internal("Batch Merkle root does not match block header"));
    }
    Ok(Some(batch))
}

fn summary(block: &Block, transaction_count: usize) -> Value {
    json!({
        "height": block.metadata.index.to_string(),
        "timestamp": block.metadata.timestamp.to_string(),
        "hash": hex::encode(block.block_hash),
        "parent_hash": hex::encode(block.metadata.previous_hash),
        "transaction_count": transaction_count.to_string(),
        "reward_atomic": block.reward.to_string()
    })
}

fn page(
    read: &ReadRecord<'_>,
    limit: usize,
    before: Option<u64>,
    anchor: Option<Hash>,
) -> Result<Value, ApiError> {
    let current = tip(read)?;
    let view = if let Some(anchor_hash) = anchor {
        let bytes =
            read(G::BLOCK_TO_HASH_COLUMN_NAME, &anchor_hash)?.ok_or_else(ApiError::conflict)?;
        let anchor_block = decode_block(&bytes, &anchor_hash)?;
        let height = anchor_block.metadata.index;
        if height > current.tip_height || canonical_hash(read, height)? != anchor_hash {
            return Err(ApiError::conflict());
        }
        // Normal chain growth does not invalidate an ancestor anchor.
        CanonicalTipView {
            tip_hash: anchor_hash,
            tip_height: height,
        }
    } else {
        current
    };
    let mut height = match before {
        Some(cursor) if cursor <= view.tip_height => cursor
            .checked_sub(1)
            .ok_or_else(|| ApiError::bad("No blocks exist before height zero."))?,
        Some(_) => return Err(ApiError::bad("Cursor exceeds the anchored tip.")),
        None => view.tip_height,
    };
    let mut blocks = Vec::with_capacity(limit);
    let mut next_before = None;
    for _ in 0..limit {
        let block = block_at(read, height)?;
        let batch = batch_for(read, &block)?;
        let count = batch.as_ref().map_or(0, |value| value.transactions.len());
        blocks.push(summary(&block, count));
        next_before = if height == 0 {
            None
        } else {
            Some(height.to_string())
        };
        match height.checked_sub(1) {
            Some(previous) => height = previous,
            None => break,
        }
    }
    Ok(json!({
        "tip_height": view.tip_height.to_string(),
        "tip_hash": hex::encode(view.tip_hash),
        "blocks": blocks,
        "next_before": next_before
    }))
}

fn detail(read: &ReadRecord<'_>, lookup: Lookup) -> Result<Value, ApiError> {
    let current = tip(read)?;
    let height = match lookup {
        Lookup::Height(height) => height,
        Lookup::Hash(block_hash) => {
            let bytes =
                read(G::BLOCK_TO_HASH_COLUMN_NAME, &block_hash)?.ok_or_else(ApiError::missing)?;
            let block = decode_block(&bytes, &block_hash)?;
            let height = block.metadata.index;
            if height > current.tip_height || canonical_hash(read, height)? != block_hash {
                return Err(ApiError::conflict());
            }
            height
        }
    };
    if height > current.tip_height {
        return Err(ApiError::missing());
    }
    let block = block_at(read, height)?;
    let batch = batch_for(read, &block)?;
    let transactions = match batch {
        Some(value) => value
            .transactions
            .iter()
            .map(public_transaction)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let mut result = summary(&block, transactions.len());
    let fields = result.as_object_mut().ok_or_else(ApiError::unavailable)?;
    fields.insert("canonical".into(), Value::Bool(true));
    fields.insert(
        "merkle_root".into(),
        Value::String(hex::encode(block.metadata.merkle_root)),
    );
    fields.insert("miner".into(), Value::String(block.miner));
    fields.insert("transactions".into(), Value::Array(transactions));
    Ok(result)
}

fn wallet(bytes: &[u8]) -> Result<String, ApiError> {
    let text = std::str::from_utf8(bytes).map_err(internal)?;
    crate::utility::helper::canon_wallet_id_checked(text).map_err(internal)
}

fn public_transaction(tx: &TxKind) -> Result<Value, ApiError> {
    // Explicit public fields only. No fabricated transaction identifiers.
    match tx {
        TxKind::Transfer(value) => Ok(json!({
            "type": "Transfer",
            "sender": wallet(&value.sender)?,
            "receiver": wallet(&value.receiver)?,
            "amount_atomic": value.amount.to_string(),
            "timestamp": value.timestamp.to_string(),
            // Export complete public proof bytes. Never expose a signing/private key.
            // Decimal strings preserve integer precision in browser clients.
            "public_key": hex::encode(value.authorization.public_key),
            "signature": hex::encode(value.authorization.signature),
            "authorization_version": value.version.to_string(),
            "genesis_hash": hex::encode(value.genesis_hash),
            "sequence": value.sequence.to_string()
        })),
        TxKind::RegisterNode(value) => Ok(json!({
            "type": "RegisterNode",
            "wallet_address": wallet(&value.wallet_address)?,
            "timestamp": value.timestamp.to_string()
        })),
        TxKind::Reward(value) => Ok(json!({
            "type": "Reward",
            "receiver": wallet(&value.receiver)?,
            "amount_atomic": value.amount.to_string(),
            "block_height": value.block_height.to_string(),
            "timestamp": value.timestamp.to_string()
        })),
        TxKind::NftMint(value) => Ok(json!({
            "type": "NftMint",
            "nft_id": hex::encode(value.nft_id),
            "content_hash": hex::encode(value.content_hash),
            "title": value.title,
            "description": value.description
        })),
        TxKind::NftTransfer(value) => Ok(json!({
            "type": "NftTransfer",
            "nft_id": hex::encode(value.nft_id),
            "new_owner_wallet": value.new_owner_wallet
        })),
    }
}
