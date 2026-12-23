# Contributing

Bug reports and pull requests are welcome. Report vulnerabilities in private, as [SECURITY.md](SECURITY.md) describes.

## Scope

Culvert implements the protocol for one peer and does no I/O. Sockets, TUN devices, routing and configuration files belong in the app that uses it. For anything larger than a fix, open an issue first.

## Before you open a pull request

1. Add a test for the behavior that you change. Tests that depend on time use the clock in `TestSupport.h`, not `sleep`.
2. Run the tests:

   ```sh
   swift test
   swift test --sanitize=address
   ```

3. If you changed the handshake, the sessions or the timers, also run `Tests/Interop/run.sh`. It needs cargo.
4. If you changed the C interface, update the comments in `Culvert.h` and the example in `README.md`.

Use four spaces for indentation and keep lines within 120 columns. Do not put real keys or server addresses in tests, issues or pull requests.

## License

By contributing, you agree to license your work under the [BSD 3-Clause License](LICENSE). If you adapt code from another project, keep its notice and add it to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
