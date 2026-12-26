# Poor man's OTP on a FIDO2 key

A TOTP authenticator for a plain FIDO2 key with no OATH/OTP applet. You need only the key and this app. The encrypted vault is stored in the key's largeBlob, so any computer running the app can unlock it.

## How it works

The app creates one discoverable credential, `rpId = "poormans-otp"`, with `hmac-secret`, `largeBlobKey` and `credProtect = 3` (UV required).

Unlocking is one `getAssertion` (PIN + touch) that returns two secrets:

| Secret | Used for |
|---|---|
| `hmac-secret(SHA-256("poormans-otp/vault-key/v1"))` → HKDF-SHA-256 | Inner layer: AES-256-GCM over the seeds |
| `largeBlobKey` | Outer layer: a standard CTAP 2.1 largeBlob entry (DEFLATE + AES-256-GCM, AD = `"blob" ‖ origSize`) |

The vault plaintext is one `otpauth://totp/...` URI per line. Saving rewrites only this vault's entry and leaves other credentials' blobs untouched. The app then reads the array back and checks that the entry decrypts to exactly what was written.

TOTP (RFC 6238; SHA-1/256/512; 6–8 digits; any period) is computed in the Rust backend. The web UI only ever receives labels and current codes, never seeds.

## Vendored `ctap-hid-fido2`

`vendor/ctap-hid-fido2` is `ctap-hid-fido2` 3.6.0 (MIT) with two fixes:

1. **Canonical CBOR.** Upstream serialises CBOR maps in insertion order. For example, the largeBlobs command sent key `0x03` before `0x01`/`0x02`. Strict authenticators reject this. Every command is now put into CTAP2 canonical order (`src/fidokey/common.rs`).
2. **Fragmented largeBlob I/O.** `read_large_blob_array()` and `write_large_blob_array()` transfer the whole array in `maxMsgSize − 64` fragments. Upstream used a single 1024-byte read and a single-fragment write. The vault is now limited by the key's `maxSerializedLargeBlobArray` instead.

## Limits

- **Seeds in RAM while unlocked.** They are kept in `Zeroizing` buffers and wiped on Lock, or after 120 s idle when there are no unsaved changes.
- **Key requirements.** The key needs a PIN set and support for `hmac-secret`, `largeBlobKey`, `largeBlobs` and discoverable credentials.
- **Windows.** Raw FIDO HID access needs an elevated process (Windows 10 1903+).
- **Linux.** Your user needs access to the hidraw device, which normally means a udev rule such as the one shipped with libfido2.

## Build

Requirements: Rust 1.80+. On Linux, also the Tauri system libraries:

```
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libudev-dev
```

Build the release binary (no Node.js needed; the UI is plain HTML/JS in `ui/`):

```
cargo build --release          # binary: target/release/poormans-otp
```

For installers (.msi / .dmg / .deb / .AppImage), use the Tauri CLI:

```
cargo install tauri-cli --version '^2'
cargo tauri build
```

To try the UI without a key, use a debug build in demo mode. It never touches the key and is compiled out of release builds:

```
POORMANS_DEMO=1 cargo run
```

## Use

1. Enter the key PIN and click **Unlock**.
2. On a fresh key the app offers **Create vault on this key**. Click it, touch the key, and the app then unlocks.
3. Open **Add account**. Paste a base32 secret or a full `otpauth://` URI; a URI fills in the label automatically. Click **Add**.
4. Click **Save to key**. It reuses the PIN from unlocking and needs no touch.
5. Click a code or **Copy** to copy it.
