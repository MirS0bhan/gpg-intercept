# gpg-intercept — on-the-fly GPG decryption via LD_PRELOAD

- gpgintercept is an LD_PRELOAD interposer that transparently decrypts OpenPGP/GPG-encrypted files on open() and hands the process a RAM-backed plaintext fd (memfd). Decryption is performed with libgpgme so you get the usual gpg-agent / pinentry prompts.
- Build: produces `libgpgintercept.so`. Use per-command via:
  - LD_PRELOAD=/full/path/libgpgintercept.so <command>

Quick usage
- Build:
  - Install dependencies (libgpgme dev, gcc, make).
  - make
- Run one-off:
  - LD_PRELOAD=/full/path/libgpgintercept.so cat secret.txt.gpg
- Debug:
  - Export `GPGINTERCEPT_DEBUG=1` to enable logging to stderr.

Important safety warning — do NOT install globally without understanding consequences
- Do NOT put this library into `/etc/ld.so.preload` or enable it system-wide unless you understand the high blast radius.
- A global preload can break programs and toolchains that expect ciphertext on disk: tools that themselves call gpg may receive plaintext instead and either fail or attempt to decrypt plaintext again, causing incorrect behavior in pipelines and automation.
- Prefer per-process LD_PRELOAD for testing, or use an allowlist/denylist to limit interception to known paths.

Trust & provenance
- This code is 100% AI-generated. It has not been independently audited.
- This project is intended only for testing, learning, and experimental purposes.
- Use with extreme caution: review and audit the source before running it on sensitive systems.
- Test in an isolated environment (container or disposable VM) first.
