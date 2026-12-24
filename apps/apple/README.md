# Mac, iPhone and iPad app

Requires macOS 26 or iOS 26, an Apple silicon Mac and Xcode 26 or newer.

```
./build-core.sh macosx iphonesimulator iphoneos
open Vault.xcodeproj
```

`build-core.sh` compiles the Rust library and writes it to `Core/`, together with its Swift bindings. Run it again after every change in `core/`. Without arguments it only builds for the Mac. The other platforms need `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`.

Touch ID and AutoFill need entitlements that Apple only grants to developer accounts. `Signing.xcconfig` describes how to sign with yours. Without one, the app works without them on the Mac and in the simulator. An iPhone always needs one.

- `App/` is the app. Views only read the snapshot in `AppModel`.
- `AutoFill/` is the extension that fills in passwords, one-time codes and passkeys. It has no network access and only reads the data of the app. New passkeys are left in an encrypted file, which the app takes over.
- `App/Platform.swift` has the small differences between the platforms. Most views are the same.
- `Shared/` is compiled into both. Calls into the library block, so they go through `inBackground`.

The encrypted data is in the container of the app group, under `Library/Application Support/Vault`. Without a developer account it is in the sandbox container of the app, under `Application Support/Vault`.

On iPhone and iPad, AutoFill only unlocks with Face ID or Touch ID. Extensions get about 120 MB of memory there, and stretching the master password takes 256 MB. We did not want to weaken it for that.

`UITests/` creates an account and an organization in the simulator. It needs a local server:

```
export VAULT_LISTEN=127.0.0.1:18081 VAULT_REGISTRATION=open VAULT_PUSH_RELAY=http://127.0.0.1:18070
cargo run -p vault-server -- serve
xcodebuild test -project Vault.xcodeproj -scheme Vault -destination 'platform=iOS Simulator,name=iPhone 17' VAULT_PUSH_RELAY=127.0.0.1:18070
```

It removes the account that is in the simulator. The screenshots are in the result bundle.

Notifications need a [relay](../../relay/README.md). To use your own, your app ID needs the capability Push Notifications, and `Local.xcconfig` the address of your relay. The app only offers notifications if the server uses the same relay.

Not there yet: an icon.
