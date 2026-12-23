# Security policy

Please do not report a vulnerability in a public issue. Use [**Report a vulnerability**](https://github.com/ChuteDevs/culvert/security/advisories/new) to open a private report, or write to [support@chute.life](mailto:support@chute.life).

Include the version or commit, what an attacker can do, and the steps or a test that shows it. Use keys that you made for the report, never real ones.

## What counts

- Accepting data that is forged or replayed, or that comes from another peer.
- Reading or writing outside a buffer, or a crash caused by a datagram.
- Leaking keys or packet contents, for example in log messages.
- A way for someone without the keys to stop a tunnel from working.

Culvert has not had an independent security audit.

## What the app has to do

These are not vulnerabilities in Culvert, but they matter to every app that uses it:

- Check the source address of each packet that comes out of a tunnel. Culvert does not know which addresses the peer may use.
- Serialize all calls for one tunnel.
- Store private keys safely, for example in the keychain.
