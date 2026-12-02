# D-18B XPC listener canary

This canary is a synthetic experiment. It does not launch Rapid-MLX, process source content, or accept credentials. It is not a production launcher. It does not authenticate the caller. Do not connect it to the runtime.

The host binds one IPv4 loopback listener and sends that descriptor to the XPC service. The service checks the listener address and performs a one-byte synthetic exchange. It also checks whether a new loopback bind and a new loopback connection are denied. A success does not prove filesystem, Mach, IOKit, GPU, or complete network containment.

Build and ad-hoc sign the bundle without launching it:

```sh
python3 native/knowledge/app_sandbox_canary/build.py
```

The script places unsigned and signed copies under the repository's `.state` directory. It signs with `-`, uses a private temporary home, and verifies the sandbox entitlement. It writes a SHA-bound receipt. It does not read Keychain or invoke the bundle.

The user has not authorized writes outside the project. macOS may create an App Sandbox container and operating-system records on first launch. Resolve that write boundary before launching the signed canary. Preserve all failed builds and test evidence.
