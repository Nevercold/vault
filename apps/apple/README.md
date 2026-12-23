# Mac app

Requires macOS 26, an Apple silicon Mac and Xcode 26 or newer.

```
./build-core.sh
open Vault.xcodeproj
```

`build-core.sh` compiles the Rust library and writes it to `Core/`, together with its Swift bindings. Run it again after every change in `core/`.

The app keeps its encrypted data in its sandbox container, under `Application Support/Vault`. Calls into the library block, so they go through `inBackground`. Views only read the snapshot in `AppModel`.

Not there yet: Touch ID, AutoFill, translations and an icon.
