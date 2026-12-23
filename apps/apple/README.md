# Mac app

Requires macOS 26, an Apple silicon Mac and Xcode 26 or newer.

```
./build-core.sh
open Vault.xcodeproj
```

`build-core.sh` compiles the Rust library and writes it to `Core/`, together with its Swift bindings. Run it again after every change in `core/`.

Touch ID and AutoFill need entitlements that Apple only grants to developer accounts. `Signing.xcconfig` describes how to sign with yours. Without one, the app works without them.

- `App/` is the app. Views only read the snapshot in `AppModel`.
- `AutoFill/` is the extension that fills in passwords, one-time codes and passkeys. It has no network access and only reads the data of the app. New passkeys are left in an encrypted file, which the app takes over.
- `Shared/` is compiled into both. Calls into the library block, so they go through `inBackground`.

The encrypted data is in the container of the app group, under `Library/Application Support/Vault`. Without a developer account it is in the sandbox container of the app, under `Application Support/Vault`.

Not there yet: an icon.
