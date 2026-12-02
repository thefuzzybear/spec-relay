# D-18B qualification decision

On 2026-12-03, the user selected D-18B for this work. The user required ad-hoc signing and a closed Keychain. The user also required all qualification gates to remain in force.

The selected hypothesis is the existing H1 proposal: a separate App Sandbox XPC launcher receives a pre-bound loopback listener. It starts the pinned engine without network entitlements. The host retains source and authority access. The service must not receive those capabilities.

This decision does not admit the model, authorize a weaker gate, or establish that the launcher works. Keep the existing runtime and saved runs unchanged until qualification succeeds. Use direct development and tests. Do not use the UB workflow for this work.

The current engine environment uses an interpreter outside its virtual environment. Its Mach-O executable names an absolute Homebrew framework path. A packaged candidate must resolve and verify its complete runtime closure without an unapproved external dependency or loader environment override.

The repository instructions still prohibit modifications outside the project. App Sandbox may create a container and operating-system records outside that directory. Do not launch an App Sandbox candidate until the permitted write boundary is explicit. Project-local source, build, and ad-hoc signing remain in scope.
