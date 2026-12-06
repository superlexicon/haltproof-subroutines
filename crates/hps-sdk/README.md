# `hps-sdk` — Haltproof Subroutines Guest API & HFS Studio Authoring Reference

`hps-sdk` is the zero-dependency `#![no_std]` Rust SDK for authoring deterministic **Haltproof Subroutines (HPS / HFS)** compiled to `wasm32-unknown-unknown` on **SuperLexicon**, paired with the zero-server **`window.HFS`** frontend bridge in **HFS Studio IDE** (`/hfs-ide.html` and offline `cargo hps studio`).

This single document contains every rule, Rust signature, ABI convention, and JavaScript frontend helper needed by a developer—or an AI coding assistant—to write full-stack SuperLexicon applications without scanning any other repository files.

---

## 1. Execution Model & Strict Halt-Free Rules (`src/main.rs`)

Every Haltproof Subroutine compiles to a standalone WebAssembly module (`<= 110,000` bytes / `107.4 KiB` radio-mesh cap, 2–4 MiB linear memory, `$0.00` transaction gas) executed deterministically by `WasmtimeAdapter` on chain and `BrowserHfsVm` inside the IDE.

### Mandatory Top-of-File Header
```rust
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
```

### Six Hard Rules for `wasm32` Guest Code
1. **No `std` and NO Heap Allocator outside `#[cfg(test)]`**:
   - Do **not** use `std::*`, `Vec`, `String`, `Box`, `BTreeMap`, `HashMap`, or `format!` in contract code.
   - Use `core::*` (`core::str::from_utf8`, slices, iterators), fixed-size stack arrays (`[u8; N]`), `KeyBuilder<CAP>`, and `CallEncoder<CAP>`.
2. **Zero Floating-Point (`f32` / `f64`)**:
   - Use integer / fixed-point math (`u64`, `u128`, `i64`, basis points `10_000 = 100.00%`) so execution is bit-identical across every validator architecture.
3. **Bounded Loops Only**:
   - Every `for` / `while` loop must iterate over a small bounded range (e.g. `0..count.min(MAX_ITEMS)`) so every call is guaranteed to halt.
4. **Checked / Saturating Integer Math**:
   - Use `.checked_sub(x).ok_or(-21)?`, `.checked_add(x).ok_or(-20)?`, or `.saturating_add(x)` instead of unchecked `+` / `-`.
5. **Atomic Revert via Negative `Err(-code)`**:
   - Handlers return `Result<(), i32>` (or `Result<i32, i32>`). Returning `Ok(())` commits all `storage::set*` writes, emits events, and flushes `ret::write_*`. Returning `Err(-code)` (any negative `i32`, e.g. `Err(-3)` bad args, `Err(-21)` insufficient balance, `Err(-40)` unauthorized) atomically rolls back all state writes and events.
6. **Single-File Studio Compatibility**:
   - In HFS Studio (`src/main.rs`), keep all Rust code inside `src/main.rs`. Do not use `include!`, `include_bytes!`, `include_str!`, `env!`, `#[path]`, or external crates other than `hps_sdk` and `core`.

---

## 2. Entrypoint Routing (`hps_entry!`) & Canonical ABI Signatures

Declare all public contract endpoints inside `hps_entry!`:

```rust
use hps_sdk::abi::CalldataReader;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, storage};

const TASK_CREATED: [u8; 32] = event_topic("TaskCreated(uint64,address,uint64)");

hps_entry! {
    "createTask(string,uint64)" => handle_create_task,
    "completeTask(uint64)"      => handle_complete_task,
    "getTaskCount()"            => handle_get_task_count,
    "getTaskOwner(uint64)"      => handle_get_task_owner,
    "getTaskTitle(uint64)"      => handle_get_task_title,
    "isTaskDone(uint64)"        => handle_is_task_done,
}
```

### ABI Signature Rules (Critical for `window.HFS` Auto-Wiring)
- **Zero whitespace** inside signature strings: write `"transfer(address,uint64)"`, **never** `"transfer(address, uint64)"`.
- **Supported parameter types** for `CalldataReader` & `window.HFS`:
  - `uint64` — 64-bit unsigned integer (ABI 32-byte big-endian word; upper 24 bytes zero)
  - `bool` — boolean (`0` or `1` in 32-byte word)
  - `address` — 20-byte account / HFS Identity address (`[u8; 20]`, right-aligned in 32-byte word)
  - `bytes32` — 32-byte fixed word / hash / identifier (`[u8; 32]`)
  - `bytes4` — 4-byte function selector (`[u8; 4]`, left-aligned in 32-byte word)
  - `string` — UTF-8 dynamic string (decoded in Rust via `args.dynamic_bytes(index)`)
  - `bytes` — arbitrary dynamic byte slice (decoded in Rust via `args.dynamic_bytes(index)`)
- **Automatic `VIEW` vs `TX` & Return Type Inference**:
  - HFS Studio inspects each handler body:
    - Any handler calling `storage::set*` or `events::emit` is classified as a state-mutating transaction (`HFS.tx.<name>(...)`).
    - Read-only handlers (especially named `get*`, `is*`, `has*`, `can*`, `total*`, `read*`, `query*`, `list*`, `count*`, `balance*`, `owner`, `admin`, `version`) that call `ret::write_*` without mutating state are classified as `view` (`HFS.views.<name>(...)`).
  - Return decoding in `HFS.views.<name>()` is inferred automatically from the `ret::write_*` helper used in the handler:
    - `ret::write_u64_word(v)` $\to$ `BigInt` in JS
    - `ret::write_bool(b)` $\to$ `boolean` in JS
    - `ret::write_address(&addr)` $\to$ `"0x..."` (40-hex lowercase string) in JS
    - `ret::write_word(&w)` $\to$ `"0x..."` (64-hex string) in JS
    - `ret::write_abi_bytes(slice)` $\to$ UTF-8 `string` in `HFS.views.<name>()` (or raw hex via `HFS.call.<name>()`)

---

## 3. Complete `hps_sdk` Rust API Reference

### 3.1 `hps_sdk::abi::CalldataReader` — Decoding Arguments
`index` is the **0-based argument position** in the function signature (`0`, `1`, `2`, ...), even when mixing static words and dynamic `string`/`bytes` arguments.

```rust
fn example_decoder(args: &CalldataReader) -> Result<(), i32> {
    let id: u64            = args.u64(0).ok_or(-3)?;
    let flag: bool         = args.bool(1).ok_or(-3)?;
    let user: [u8; 20]     = args.address(2).ok_or(-3)?;
    let tag: [u8; 32]      = args.bytes32(3).ok_or(-3)?;
    let text_bytes: &[u8]  = args.dynamic_bytes(4).ok_or(-3)?; // for `string` or `bytes`
    Ok(())
}
```
Available methods on `CalldataReader<'a>`:
- `args.u64(index: usize) -> Option<u64>`
- `args.bool(index: usize) -> Option<bool>`
- `args.address(index: usize) -> Option<[u8; 20]>`
- `args.bytes32(index: usize) -> Option<[u8; 32]>`
- `args.bytes4(index: usize) -> Option<[u8; 4]>`
- `args.word(index: usize) -> Option<[u8; 32]>`
- `args.dynamic_bytes(index: usize) -> Option<&'a [u8]>`
- `args.raw_args() -> &'a [u8]`

### 3.2 `hps_sdk::context` — Caller, Self & Block Context
- `context::msg_sender() -> [u8; 20]` — Caller address (verified `Identity` HFS on SuperLexicon, or active persona in Local WASM VM).
- `context::self_address() -> [u8; 20]` — This subroutine's own 20-byte address.
- `context::block_number() -> u64` — Current block height.
- `context::code_hash_of(target: &[u8; 20]) -> Option<[u8; 32]>` — `keccak256(wasm)` of another deployed HFS (`None` for EOAs).

### 3.3 `hps_sdk::storage` & `KeyBuilder` — Persistent WorldState KV
Each HFS owns an isolated persistent key-value store. Passing `&[]` to `storage::set` deletes the key.

- `storage::exists(key: &[u8]) -> bool`
- `storage::get_u64(key: &[u8]) -> u64` (returns `0` if unset; stored as 8-byte LE)
- `storage::set_u64(key: &[u8], val: u64)`
- `storage::get_address(key: &[u8]) -> Option<[u8; 20]>`
- `storage::set_address(key: &[u8], addr: &[u8; 20])`
- `storage::get_bytes32(key: &[u8]) -> Option<[u8; 32]>`
- `storage::get_into(key: &[u8], out: &mut [u8]) -> Option<usize>` — Copies up to `out.len()` bytes into `out` and returns total stored byte length (`None` if key absent).
- `storage::get_slice(key: &[u8], val_offset: usize, out: &mut [u8]) -> Option<usize>` — Reads a sub-slice `[val_offset .. val_offset + out.len()]` of a large stored blob in $O(\text{slice})$ host gas without reading the full value; returns total stored byte length (`None` if absent).
- `storage::patch_slice(key: &[u8], val_offset: usize, data: &[u8]) -> Result<usize, i32>` — Overwrites `[val_offset .. val_offset + data.len()]` in place (auto-extending with zero-bytes up to `64 KiB` if needed), ideal for circular time-series ring buffers and bitmaps.
- `storage::get_ref(key: &[u8]) -> Option<&'static [u8]>` — Borrows `VAL_BUF` directly (**warning**: overwritten by the very next `storage::get_*` call; prefer `get_into` when reading multiple keys).
- `storage::set(key: &[u8], val: &[u8])` — Writes arbitrary bytes (`val = &[]` clears the key).

**Composite Stack Keys with `KeyBuilder<const CAP: usize = 128>`:**
```rust
let bal_key = KeyBuilder::<48>::new()
    .push(b"bal:")
    .push(&user_addr)
    .push_u64_be(pool_id);
let cur = storage::get_u64(bal_key.as_slice());
storage::set_u64(bal_key.as_slice(), cur.saturating_add(delta));
```
(`KeyBuilder::new()`, `.push(&[u8])`, `.push_u64_be(u64)`, `.push_u64_le(u64)`, `.as_slice()`).

### 3.4 `hps_sdk::ret` — Writing Return Values
- `ret::write_u64_word(val: u64)` — 32-byte ABI `uint64` word.
- `ret::write_bool(val: bool)` — 32-byte ABI `bool` word.
- `ret::write_address(addr: &[u8; 20])` — 32-byte ABI `address` word.
- `ret::write_word(word: &[u8; 32])` — 32-byte `bytes32` word.
- `ret::write_bytes4(sel: &[u8; 4])` — 32-byte `bytes4` word.
- `ret::write_abi_bytes(data: &[u8])` — ABI-encoded dynamic `bytes` / `string` (`[0x20][len][padded]`). Ideal for returning UTF-8 strings **or** fixed-size packed byte arrays!
- `ret::write(raw: &[u8])` — Raw unpadded return bytes.

### 3.5 `hps_sdk::events`, `selector` & `event_topic`
- `pub const fn selector(sig: &str) -> [u8; 4]` — Compile-time 4-byte Keccak-256 selector.
- `pub const fn event_topic(sig: &str) -> [u8; 32]` — Compile-time 32-byte event topic0 hash.
- `events::emit(topics: &[[u8; 32]], data: &[u8])` — Emits an indexed log (`topics.len() <= 4`). Pack 32-byte big-endian words in `data` so `rcpt.decodedEvents[i].words` decodes `uint64` values cleanly on the frontend:
```rust
const ITEM_SAVED: [u8; 32] = event_topic("ItemSaved(uint64,address,uint64)");

let mut ev = [0u8; 96]; // 3 ABI words
ev[24..32].copy_from_slice(&item_id.to_be_bytes());
ev[44..64].copy_from_slice(&sender);
ev[88..96].copy_from_slice(&amount.to_be_bytes());
events::emit(&[ITEM_SAVED], &ev);
```

### 3.6 `hps_sdk::call` & `hps_sdk::keccak` — Cross-HPS Calls & Hashing
- `hps_sdk::keccak::keccak256(bytes: &[u8]) -> [u8; 32]` (`const fn` friendly!).
- Cross-contract calls (`msg_sender` inside callee becomes `self_address()`):
```rust
use hps_sdk::call::{self, CallEncoder};
use hps_sdk::selector;

let cd = CallEncoder::<128>::new(selector("balanceOf(address)"))
    .push_address(&holder)
    .as_slice(); // note: bind `let enc = CallEncoder::...; enc.as_slice()`
```
```rust
let enc = CallEncoder::<128>::new(selector("balanceOf(address)")).push_address(&holder);
let bal: u64 = call::call_u64(&ledger_addr, enc.as_slice())?;
```
Helpers: `call::call_u64`, `call::call_bool`, `call::call_raw`, `call::call_into`, `call::call_abi_bytes_into`, plus read-only **`STATICCALL`** helpers (`call::static_call_raw`, `call::static_call_into`, `call::static_call_u64`) that guarantee zero state mutation or event emission across the entire sub-call tree (`Err(-105)` on violation) while skipping `StorageTree` checkpoint clones on the host. (Specialized domain modules also exist under `hps_sdk::{governance, ifrs, social, spatial, vrf, bulletproofs}`.)

### 3.6b `hps_sdk::ml` & `hps_sdk::crypto` — Deterministic TinyML & Hardware Crypto Host Kernels
All matrix and cryptographic kernels execute inside native C/Rust host syscalls using 100% associative integer arithmetic (zero IEEE-754 floats), guaranteeing bit-identical outputs across x86_64, ARM64, and RISC-V validators:
- **Quantized `int8` / `Q32` / `GF(2^8)` Linear Algebra (`hps_sdk::ml`)**:
  - `ml::dense_i8_relu(inp: &[i8], weights: &[i8], bias: &[i32], m, k, n, mult: i32, shift: u8, zero_point: i8, scratch_acc: &mut [i32], out: &mut [i8]) -> Result<(), i32>` — Quantized `int8` dense + `ReLU` hidden layer. Pin model weights as `static` arrays in `.rodata` for zero storage-read overhead!
  - `ml::conv1d_valid_i8_relu(seq: &[i8], seq_len, in_ch, kernel_w, out_ch, weights: &[i8], bias: &[i32], mult: i32, shift: u8, zero_point: i8, im2col_buf: &mut [i8], scratch_acc: &mut [i32], out: &mut [i8]) -> Result<usize, i32>` — Valid-padding 1D-CNN layer via `im2col` + host `matmul_i8_acc32`.
  - Low-level kernels: `ml::matmul_i8_acc32`, `ml::requant_relu_i8`, `ml::matmul_q32` (`i64` fixed-point via `i128` intermediates), and `ml::gf256_matmul` (AES polynomial `0x11B` Reed-Solomon erasure coding).
- **Hardware Attestation, Hashing & Classical Signatures (`hps_sdk::crypto`)**:
  - `crypto::verify_p256_sha256(pk: &[u8], msg: &[u8], sig64: &[u8; 64]) -> bool` — Native **NIST P-256 (`secp256r1`)** ECDSA verification (`33`B compressed, `64`B raw `X||Y`, or `65`B SEC1 pubkey, low-$S$ enforced) for `ATECC608B` secure elements and Apple/Android WebAuthn Passkeys (`Identity::executeWithPasskey`).
  - `crypto::ecrecover_secp256k1(hash32: &[u8; 32], v: u8, sig64: &[u8; 64]) -> Option<[u8; 20]>` & `crypto::verify_secp256k1_eoa(...) -> bool` — EIP-2 low-$S$ `secp256k1` recovery.
  - `crypto::verify_ed25519_strict(pk32: &[u8; 32], msg: &[u8], sig64: &[u8; 64]) -> bool` — Strict ZIP-215 / RFC 8032 Ed25519 verification.
  - Unified `host_hash` helpers: `crypto::keccak256_host(data: &[u8]) -> [u8; 32]`, `crypto::sha256(data: &[u8]) -> [u8; 32]`, `crypto::blake3(data: &[u8]) -> [u8; 32]`, and `crypto::blake3_domain(domain: &[u8], data: &[u8]) -> [u8; 32]`.

### 3.7 Native Unit Tests (`#[cfg(test)]` with `hps_sdk::mock`)
`std` (`Vec`, `assert_eq!`) **is** available inside `#[cfg(test)] mod tests` for instant native `cargo test` runs:
```rust
#[cfg(test)]
mod tests {
    use super::*;
    use hps_sdk::{mock, selector};

    #[test]
    fn test_roundtrip() {
        mock::reset();
        mock::set_sender([0xA1; 20]);
        mock::set_block_number(100);

        let mut cd = Vec::from(selector("completeTask(uint64)"));
        let mut w = [0u8; 32];
        w[24..32].copy_from_slice(&0u64.to_be_bytes());
        cd.extend_from_slice(&w);

        let rc = dispatch_calldata(&cd);
        assert!(rc == 0 || rc < 0);
    }
}
```

---

## 4. Full-Stack HFS Studio Frontend (`ui/*` & Auto-Generated `window.HFS`)

Every HFS Studio project consists of 5 workspace files:
1. `main.rs` — Single-file `#![no_std]` Rust Haltproof Subroutine (`hps-sdk`).
2. `index.html` — App markup referencing `<link rel="stylesheet" href="./styles.css" />` and `<script type="module" src="./app.js"></script>`. Do **not** load external CDNs; bundles are gzipped into self-contained on-chain `0x0101` UI artifacts that must work 100% offline.
3. `styles.css` — Self-contained responsive CSS.
4. `app.js` — Frontend ES module using the global **`HFS`** (`window.HFS`) bridge injected automatically before `app.js` (do **not** `import` `HFS`; it is already on `window.HFS`!).
5. `app.json` — App Store metadata JSON:
   ```json
   {
     "slug": "my-app-slug",
     "title": "My Zero-Server HFS App",
     "version": "1.0.0",
     "category": 6,
     "icon": "⚡",
     "summary": "Short <= 240 char description for the SuperLexicon App Store."
   }
   ```
   *(Categories: `1` Financial/DEX, `2` Corporate/IFRS, `3` Commerce/Mobility, `4` Social/Messaging, `5` Games/Education, `6` Utilities/DevTools).*

### `window.HFS` JavaScript Bridge API (Available Globally in `ui/app.js`)
- **`const ctx = await HFS.getContext()`**:
  - Returns `{ blockNumber, instanceAddr, actorAddr, user: { nickname, eoa, identityAddr, tag4 } }`.
  - Always use `ctx.actorAddr` when passing the current user's `address` to views!
- **`await HFS.views.<fnName>(...args)`**:
  - Calls any `view` endpoint and auto-decodes the return (`BigInt` for `uint64`, `boolean` for `bool`, `"0x..."` for `address`/`bytes32`, UTF-8 `string` for `ret::write_abi_bytes`).
  - Remember: `uint64` views return **`BigInt`** (convert with `Number(val)` or `.toString()` before math/DOM display).
- **`const rcpt = await HFS.tx.<fnName>(...args)`**:
  - Executes a state-changing transaction (0ms in Local WASM VM, or `$0.00`-gas signed tx on Subnet 1).
  - Returns `{ txHash, blockNumber, logs, decodedEvents }` where each `decodedEvents[i]` has `{ name, signature, topics, data, words }` (`words` is an array of `BigInt` 32-byte words).
- **`await HFS.call.<fnName>(...args)`**:
  - Raw `eth_call` returning `"0x..."` hex (useful when decoding custom multi-field binary slices returned via `ret::write_abi_bytes`).
- **Built-in Encoding/Decoding Helpers**:
  - `HFS.bytes32FromText("topic-name")` $\to$ `"0x..."` (32-byte right-padded UTF-8 hex)
  - `HFS.u64(hex)` $\to$ `BigInt`, `HFS.num(hex)` $\to$ `number`, `HFS.bool(hex)` $\to$ `boolean`
  - `HFS.addr(hex)` $\to$ `"0x..."`, `HFS.utf8(hex)` $\to$ `string`, `HFS.words(hex)` $\to$ `BigInt[]`

---

## 5. Complete Minimal Full-Stack Reference Template

### `main.rs`
```rust
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

use hps_sdk::abi::CalldataReader;
use hps_sdk::storage::KeyBuilder;
use hps_sdk::{context, event_topic, events, hps_entry, ret, storage};

const IDEA_VOTED: [u8; 32] = event_topic("IdeaVoted(uint64,address,uint64)");
const MAX_TITLE_LEN: usize = 160;

hps_entry! {
    "proposeIdea(string)"   => handle_propose,
    "upvoteIdea(uint64)"    => handle_upvote,
    "totalIdeas()"          => handle_total,
    "getIdeaTitle(uint64)"  => handle_get_title,
    "getIdeaVotes(uint64)"  => handle_get_votes,
    "getIdeaAuthor(uint64)" => handle_get_author,
}

fn handle_propose(args: &CalldataReader) -> Result<(), i32> {
    let title = args.dynamic_bytes(0).ok_or(-3)?;
    if title.is_empty() || title.len() > MAX_TITLE_LEN {
        return Err(-10);
    }
    let sender = context::msg_sender();
    let id = storage::get_u64(b"ideas:count");

    let t_key = KeyBuilder::<24>::new().push(b"it:").push_u64_be(id);
    let a_key = KeyBuilder::<24>::new().push(b"ia:").push_u64_be(id);
    let v_key = KeyBuilder::<24>::new().push(b"iv:").push_u64_be(id);

    storage::set(t_key.as_slice(), title);
    storage::set_address(a_key.as_slice(), &sender);
    storage::set_u64(v_key.as_slice(), 1);
    storage::set_u64(b"ideas:count", id.saturating_add(1));

    ret::write_u64_word(id);
    Ok(())
}

fn handle_upvote(args: &CalldataReader) -> Result<(), i32> {
    let id = args.u64(0).ok_or(-3)?;
    if id >= storage::get_u64(b"ideas:count") {
        return Err(-11);
    }
    let sender = context::msg_sender();
    let voter_key = KeyBuilder::<40>::new().push(b"voted:").push_u64_be(id).push(&sender);
    if storage::get_u64(voter_key.as_slice()) != 0 {
        return Err(-12); // Already voted
    }
    storage::set_u64(voter_key.as_slice(), 1);

    let v_key = KeyBuilder::<24>::new().push(b"iv:").push_u64_be(id);
    let next_votes = storage::get_u64(v_key.as_slice()).saturating_add(1);
    storage::set_u64(v_key.as_slice(), next_votes);

    let mut ev = [0u8; 96];
    ev[24..32].copy_from_slice(&id.to_be_bytes());
    ev[44..64].copy_from_slice(&sender);
    ev[88..96].copy_from_slice(&next_votes.to_be_bytes());
    events::emit(&[IDEA_VOTED], &ev);

    ret::write_u64_word(next_votes);
    Ok(())
}

fn handle_total(_args: &CalldataReader) -> Result<(), i32> {
    ret::write_u64_word(storage::get_u64(b"ideas:count"));
    Ok(())
}

fn handle_get_title(args: &CalldataReader) -> Result<(), i32> {
    let id = args.u64(0).ok_or(-3)?;
    let t_key = KeyBuilder::<24>::new().push(b"it:").push_u64_be(id);
    let mut buf = [0u8; MAX_TITLE_LEN];
    let len = storage::get_into(t_key.as_slice(), &mut buf).unwrap_or(0);
    ret::write_abi_bytes(&buf[..len.min(MAX_TITLE_LEN)]);
    Ok(())
}

fn handle_get_votes(args: &CalldataReader) -> Result<(), i32> {
    let id = args.u64(0).ok_or(-3)?;
    let v_key = KeyBuilder::<24>::new().push(b"iv:").push_u64_be(id);
    ret::write_u64_word(storage::get_u64(v_key.as_slice()));
    Ok(())
}

fn handle_get_author(args: &CalldataReader) -> Result<(), i32> {
    let id = args.u64(0).ok_or(-3)?;
    let a_key = KeyBuilder::<24>::new().push(b"ia:").push_u64_be(id);
    let addr = storage::get_address(a_key.as_slice()).unwrap_or([0u8; 20]);
    ret::write_address(&addr);
    Ok(())
}
```

### `app.js`
```js
async function refreshBoard() {
  const ctx = await HFS.getContext();
  document.getElementById('actor').textContent = `${ctx.user.nickname} • Blk #${ctx.blockNumber}`;

  const total = Number(await HFS.views.totalIdeas());
  const listEl = document.getElementById('list');
  listEl.innerHTML = '';

  for (let i = total - 1; i >= Math.max(0, total - 20); i--) {
    const [title, votes, author] = await Promise.all([
      HFS.views.getIdeaTitle(i),
      HFS.views.getIdeaVotes(i),
      HFS.views.getIdeaAuthor(i),
    ]);
    const row = document.createElement('div');
    row.className = 'row';
    row.innerHTML = `<div><strong>${title.replace(/</g, '&lt;')}</strong><div class="sub">${author.slice(0, 10)}…</div></div>`;
    const btn = document.createElement('button');
    btn.textContent = `▲ ${votes}`;
    btn.onclick = async () => {
      await HFS.tx.upvoteIdea(i);
      await refreshBoard();
    };
    row.appendChild(btn);
    listEl.appendChild(row);
  }
}

document.getElementById('btnAdd').addEventListener('click', async () => {
  const inp = document.getElementById('inTitle');
  if (!inp.value.trim()) return;
  await HFS.tx.proposeIdea(inp.value.trim());
  inp.value = '';
  await refreshBoard();
});

refreshBoard();
```

---

## 9. `PaperUSD` (`PUSD`) Standard Settlement `AssetLedger`

Across SuperLexicon applications requiring demo-friendly non-monetary cash settlement — including E-Commerce Storefronts, Spot & Futures `DexClob` exchanges, CorporateCharter share issuances, IFRS double-entry ledgers, Metro Rides, WeatherShield pools, and SuperLexicon World Cup match pools — **`PUSD` (`PaperUSD`)** is the canonical `AssetLedger` symbol:

- **Direct Holder Payments (`POLICY_HOLDER_SELF`)**: Verified `Identity` holders transfer `PUSD` via `transferDirect(address,uint64)` or `approve(address,uint64,address)` + `transferFrom(address,address,uint64)` (remember to declare the `PUSD` `AssetLedger` address in `touches` / `target_addresses`).
- **Multi-Protocol Atomic Clearing (`setAuthorizedClearer`)**: A shared `PUSD` `AssetLedger` supports both a primary `setAttachedDex(address,address)` and additional clearing subroutines via `setAuthorizedClearer(address,bool,address)` / `isAuthorizedClearer(address)`, allowing multiple `DexClob`, `ProductLedger`, and escrow pool subroutines to settle atomically via `dexTransfer(address,address,uint64)` or `charterModuleClearTransfer(address,address,uint64)`.

