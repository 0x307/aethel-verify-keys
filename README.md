# aethel-verify-keys

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

The public keyset for Aethel Verify on the **Base Sepolia testnet**. Test funds have no value. A mainnet keyset does not exist.

A keyset is the list of public keys the service signs receipts with, signed by an offline root key. It is public by design.

## What is here

| File | What it is |
|---|---|
| `sepolia.json` | The root-signed testnet keyset |
| `ROOT-PUBLIC-KEY.txt` | The testnet root public key |
| `scripts/check-keyset.mjs` | Refuses a keyset with any field that is not part of a keyset |

CI refuses any other file, so a seed or private key has nowhere to hide.

## Check that this is the file the service serves

```
curl -sS https://verify-sepolia.0x307.com/.well-known/aethel-verify/keys.json -o live.json
node scripts/check-keyset.mjs same sepolia.json live.json
```

Then compare `ROOT-PUBLIC-KEY.txt` with `SEPOLIA_ROOT_PUBLIC_KEY` in `src/networks.js` of the `@0x307/aethel-verify` package you installed.

## What these checks do and do not show

The script checks the shape of the file and whether two files hold the same keyset. It does not verify the root signature. The package does that when it fetches the keyset, and refuses one that does not verify (`KeysetBadSignature`).

## History

Every version of the keyset is a commit here.

## Support and security

AI-reviewed, fuzzed, scanned; not a third-party audit. Support for the testnet: verify@0x307.com, best effort, a reply within two business days, no SLA. Security reports: see [SECURITY.md](SECURITY.md).
