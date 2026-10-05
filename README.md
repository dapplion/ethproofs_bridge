# ethproofs_bridge

Posts [Ethproofs](https://ethproofs.org) execution proofs to an EIP-8025 proof relay.

```sh
ethproofs_bridge --relay http://127.0.0.1:8025 --beacon-node http://127.0.0.1:5052
```

It walks the beacon chain to learn which beacon block committed which execution block, asks Ethproofs for proofs of the blocks it has seen, and posts each one to the relay's `POST /proofs` — the same route a proving service uses. `--help` has the flags.

Ethproofs serves a block's first proofs about five minutes after it and fills to seven systems by twenty, and allows fewer requests a minute than mainnet produces blocks, so the bridge asks about the oldest payloads first and holds each one for as long as it is willing to retry.

Proof types are assigned per proving team by a fixed table. That is provisional: a `proof_type` is really an immutable `(system, guest, version)` triple with a pinned verifying key, so a real verifier will not accept an artifact under a number assigned by team name.

Apache-2.0 OR MIT.
