# tronlink-android-core

TronLink Wallet is a decentralized non-custodial wallet.TronLink-Core is the core module of TronLink Wallet, which provides core functions such as Create Wallet, Get Address and Sign Transaction.

## Privacy

TronLink Android only transmits aggregated, anonymized usage statistics. **Wallet addresses, private keys, mnemonics, transaction hashes, counter-parties, IPs, and device identifiers are never transmitted.** The backend receives only opaque per-address UUIDs minted on-device, plus same-day aggregated counts and 9-bucket logarithmic amount histograms — individual transactions cannot be reconstructed.

Reporting is gated by an in-app **Basic Mode** toggle in TronLink Android Settings. When Basic Mode is **on**, no payload is built and no request is made.

For full details — what is collected, what is never collected, how anonymization / aggregation / encryption work, retention, and your controls — see [PRIVACY-POLICY.md](./PRIVACY-POLICY.md).


## Requirements

- Android 21+
- Java 1.8+

## How to use

Add the JitPack maven repository.

```
maven { url "https://jitpack.io"  }
```

Add dependency.

```
implementation 'com.github.TronLink:tronlink-android-core:1.0.2@aar'
```

## Integrity Check

tronlink-android-core.aar is signed by the gpg key as below. You can use the gpg public key to verify the integrity of the officially released core library.

  ```
  sub: C5A30CD9A99B0BB19505D6D62C03195F1223B148
  uid: build_tronlink <build@tronlink.org>
  ```

Get the public key:

  ```
  # Current key (keys.openpgp.org)
  gpg --keyserver hkps://keys.openpgp.org --recv-keys C5A30CD9A99B0BB19505D6D62C03195F1223B148

  # Previous key, retired (keyserver.ubuntu.com)
  gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 7B910EA80207596075E6D7BA5D34F7A6550473BA
  ```

Signatures and SHA-256 checksums of each release are in [signatures/](./signatures).

 For example:

  ```
  #gpg --verify tronlink-android-core-xxx.aar.asc tronlink-android-core-xxx.aar
  gpg:                using RSA key C5A30CD9A99B0BB19505D6D62C03195F1223B148
  gpg: Good signature from "build_tronlink <build@tronlink.org>"
  ```

The previous key `7B910EA80207596075E6D7BA5D34F7A6550473BA` is retired; see the key transition statement signed by the [old](./keys/migration-statement.old-subkey.asc) and [new](./keys/migration-statement.new-subkey.asc) keys.

## Demo

- [Create new wallet](./core/src/test/java/org/tron/WalletCoreUnitTest.java)
- [Sign transaction](./core/src/test/java/org/tron/TransactionCoreUnitTest.java)
- [Sign message](./core/src/test/java/org/tron/TransactionCoreUnitTest.java)
