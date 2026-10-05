//! Brings Ethproofs proofs to a proof relay.
//!
//! Ethproofs proves mainnet execution blocks. A Gloas payload commits its execution block hash in
//! its bid, so this walks the beacon chain to learn which beacon block committed which execution
//! block, asks Ethproofs for proofs of the blocks it has seen, and posts each one to a relay's
//! `POST /proofs` — the same route a proving service uses, so this gets no privileged path.
//!
//! Ethproofs has no feed, so a payload nobody has proven yet is asked about again on a timer, under
//! a request budget, until its proofs appear or it ages out. The first proofs for a block land
//! about five minutes after it, so this is always working on the recent past.
//!
//! Everything from the chain is passed through as the strings the beacon node gave, because nothing
//! here needs to understand them.

mod ethproofs;

use clap::Parser;
use ethproofs::FetchedProof;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

/// How often the chain is walked and the queue examined.
const TICK: Duration = Duration::from_secs(4);

#[derive(Parser)]
#[command(
    name = "ethproofs_bridge",
    about = "Post Ethproofs proofs to a proof relay"
)]
struct Config {
    /// Relay to post proofs to.
    #[arg(long, default_value = "http://127.0.0.1:8025")]
    relay: String,
    /// Beacon node to read the chain from.
    #[arg(long, default_value = "http://127.0.0.1:5052")]
    beacon_node: String,
    /// Proofs to post per payload.
    #[arg(long, default_value_t = 4)]
    max_proofs_per_payload: usize,
    /// Ethproofs requests a minute. Their quota is ten.
    #[arg(long, default_value_t = 8)]
    requests_per_minute: u32,
    /// How long to wait before asking Ethproofs about a payload. At five minutes a block has about
    /// four proof systems, at ten about seven, so asking later asks once instead of twice.
    #[arg(long, default_value_t = 10)]
    first_poll_after_minutes: u64,
    /// How long to wait before asking again about a payload that is not fully proven.
    #[arg(long, default_value_t = 15)]
    retry_after_minutes: u64,
    /// How long to keep asking Ethproofs about a payload before giving up on it.
    #[arg(long, default_value_t = 45)]
    give_up_after_minutes: u64,
}

/// A payload being worked on: what the relay needs to sign a proof of it, what has already gone to
/// the relay, and when to ask Ethproofs again.
struct Tracked {
    beacon_root: String,
    parent_hash: String,
    slot: String,
    posted: Vec<u8>,
    first_seen: Instant,
    next_poll: Instant,
}

/// Ethproofs allows fewer requests a minute than mainnet produces blocks, so requests are counted.
struct Budget {
    tokens: u32,
    per_minute: u32,
    refilled_at: Instant,
}

impl Budget {
    fn take(&mut self) -> bool {
        if self.refilled_at.elapsed() >= Duration::from_secs(60) {
            self.tokens = self.per_minute;
            self.refilled_at = Instant::now();
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

struct Bridge {
    config: Config,
    http: reqwest::Client,
    /// Payloads being worked on, by execution block hash. One entry per payload holds everything
    /// known about it, so a payload leaving the cache takes its schedule with it.
    tracked: LruCache<String, Tracked>,
    budget: Budget,
}

impl Bridge {
    async fn get(&self, url: String) -> Result<serde_json::Value, String> {
        self.http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("cannot reach {url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("{url}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("{url} is not json: {e}"))
    }

    /// Walk back from the head, learning which beacon block committed which execution block.
    ///
    /// Walking by parent root rather than by slot means a re-org is followed: the walk stops at the
    /// first block already known, which is the common ancestor, so blocks that became canonical
    /// below the previous head are picked up. Returns how many payloads this pass added, which is
    /// the only sign the bridge is following anything until Ethproofs has something to give.
    async fn track_payloads(&mut self) -> usize {
        let node = self.config.beacon_node.trim_end_matches('/').to_string();
        let head = match self.get(format!("{node}/eth/v1/beacon/blocks/head/root")).await {
            Ok(response) => response["data"]["root"].as_str().unwrap_or_default().to_string(),
            Err(e) => {
                println!("{e}");
                return 0;
            }
        };

        let first_poll =
            Duration::from_secs(self.config.first_poll_after_minutes.saturating_mul(60));
        let mut beacon_root = head;
        let mut added = 0;
        for _ in 0..self.tracked.cap().get() {
            if beacon_root.is_empty() || self.is_tracked(&beacon_root) {
                break;
            }

            let block = match self
                .get(format!("{node}/eth/v2/beacon/blocks/{beacon_root}"))
                .await
            {
                Ok(block) => block,
                Err(e) => {
                    println!("{e}");
                    break;
                }
            };
            let message = &block["data"]["message"];
            let bid = &message["body"]["signed_execution_payload_bid"]["message"];

            // A fork with no payload bid has no execution block hash to ask Ethproofs about, but
            // its ancestors may, so the walk continues either way.
            if let (Some(block_hash), Some(parent_hash), Some(slot)) = (
                bid["block_hash"].as_str(),
                bid["parent_block_hash"].as_str(),
                message["slot"].as_str(),
            ) {
                let now = Instant::now();
                self.tracked.put(
                    block_hash.to_string(),
                    Tracked {
                        beacon_root: beacon_root.clone(),
                        parent_hash: parent_hash.to_string(),
                        slot: slot.to_string(),
                        posted: vec![],
                        first_seen: now,
                        next_poll: now + first_poll,
                    },
                );
                added += 1;
            }

            beacon_root = message["parent_root"].as_str().unwrap_or_default().to_string();
        }

        added
    }

    /// Whether this beacon block's payload is already known, which ends the walk.
    fn is_tracked(&self, beacon_root: &str) -> bool {
        self.tracked
            .iter()
            .any(|(_, state)| state.beacon_root == beacon_root)
    }

    /// Ask Ethproofs about the payloads that are due, and post what comes back.
    async fn poll_and_post(&mut self) {
        let give_up = Duration::from_secs(self.config.give_up_after_minutes.saturating_mul(60));
        let retry = Duration::from_secs(self.config.retry_after_minutes.saturating_mul(60));
        let now = Instant::now();

        // Oldest due first. The budget is always short, so spending it on the payloads closest to
        // ageing out beats spending it on the newest, which have the most chances left.
        let mut eligible = self
            .tracked
            .iter()
            .filter(|(_, state)| {
                state.first_seen.elapsed() <= give_up
                    && state.posted.len() < self.config.max_proofs_per_payload
                    && state.next_poll <= now
            })
            .map(|(block_hash, state)| (block_hash.clone(), state.next_poll))
            .collect::<Vec<_>>();
        eligible.sort_by_key(|(_, next_poll)| *next_poll);

        let mut due = vec![];
        for (block_hash, _) in eligible {
            if !self.budget.take() {
                break;
            }
            if let Some(state) = self.tracked.peek_mut(&block_hash) {
                state.next_poll = now + retry;
            }
            due.push(block_hash);
        }

        for block_hash in due {
            let proofs = match ethproofs::fetch_by_hash(
                &self.http,
                &block_hash,
                self.config.max_proofs_per_payload,
            )
            .await
            {
                Ok(proofs) => proofs,
                Err(e) => {
                    println!("ethproofs error for {block_hash}: {e}");
                    continue;
                }
            };

            for proof in proofs {
                let Some(state) = self.tracked.peek(&block_hash) else {
                    continue;
                };
                if state.posted.len() >= self.config.max_proofs_per_payload {
                    break;
                }
                if state.posted.contains(&proof.proof_type) {
                    continue;
                }
                let (beacon_root, parent_hash, slot) = (
                    state.beacon_root.clone(),
                    state.parent_hash.clone(),
                    state.slot.clone(),
                );

                match self
                    .post(&block_hash, &beacon_root, &parent_hash, &slot, &proof)
                    .await
                {
                    Ok(()) => {
                        println!(
                            "posted {} proof of {block_hash} (slot {slot}, type {}, {} bytes)",
                            proof.team,
                            proof.proof_type,
                            proof.bytes.len()
                        );
                        if let Some(state) = self.tracked.peek_mut(&block_hash) {
                            state.posted.push(proof.proof_type);
                        }
                    }
                    Err(e) => println!("relay refused a proof of {block_hash}: {e}"),
                }
            }
        }
    }

    async fn post(
        &self,
        block_hash: &str,
        beacon_root: &str,
        parent_hash: &str,
        slot: &str,
        proof: &FetchedProof,
    ) -> Result<(), String> {
        let response = self
            .http
            .post(format!("{}/proofs", self.config.relay.trim_end_matches('/')))
            .query(&[
                ("beacon_root", beacon_root),
                ("slot", slot),
                ("block_hash", block_hash),
                ("parent_hash", parent_hash),
                ("proof_type", &proof.proof_type.to_string()),
            ])
            .header("content-type", "application/octet-stream")
            .body(proof.bytes.clone())
            .send()
            .await
            .map_err(|e| format!("cannot reach the relay: {e}"))?;

        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        Err(format!(
            "{status}: {}",
            response.text().await.unwrap_or_default()
        ))
    }
}

#[tokio::main]
async fn main() {
    let config = Config::parse();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("cannot build http client");

    // Hold a payload for as long as this is willing to ask Ethproofs about it: evicting one before
    // its proofs appear is the same as never asking. Sized in slots because that is what the chain
    // hands over, so the node's own slot length decides it.
    let node = config.beacon_node.trim_end_matches('/').to_string();
    let slot_seconds = loop {
        match http
            .get(format!("{node}/eth/v1/config/spec"))
            .send()
            .await
            .map_err(|e| e.to_string())
        {
            Ok(response) => match response.json::<serde_json::Value>().await {
                Ok(spec) => {
                    break spec["data"]["SECONDS_PER_SLOT"]
                        .as_str()
                        .and_then(|seconds| seconds.parse::<u64>().ok())
                        .expect("the beacon node did not report SECONDS_PER_SLOT");
                }
                Err(e) => println!("waiting for the beacon node: {e}"),
            },
            Err(e) => println!("waiting for the beacon node: {e}"),
        }
        tokio::time::sleep(TICK).await;
    };
    let retention = (config.give_up_after_minutes.saturating_mul(60) / slot_seconds.max(1)).max(8);

    let mut bridge = Bridge {
        tracked: LruCache::new(NonZeroUsize::new(retention as usize).expect("non-zero")),
        budget: Budget {
            tokens: config.requests_per_minute,
            per_minute: config.requests_per_minute,
            refilled_at: Instant::now(),
        },
        http,
        config,
    };

    println!(
        "ethproofs bridge posting to {}, holding {retention} payloads",
        bridge.config.relay.trim_end_matches('/')
    );
    loop {
        let added = bridge.track_payloads().await;
        if added > 0 {
            println!("tracking {added} more payloads ({} held)", bridge.tracked.len());
        }
        bridge.poll_and_post().await;
        tokio::time::sleep(TICK).await;
    }
}
