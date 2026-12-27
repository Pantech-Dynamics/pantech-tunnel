# Contributing

Thanks for helping improve pantech-tunnel.

## Before you start

- Security problems: do not open an issue. See [SECURITY.md](SECURITY.md).
- For a larger change, open an issue first so we can agree on the approach.

## Making a change

1. Fork and create a branch from `main`.
2. Keep the change focused: one concern per pull request.
3. Run `make check` (gofmt, `go vet`, the tests with the race detector including the end-to-end test, and a build for every released target) and `make vuln`.
4. Add tests: unit tests for new logic, and extend `internal/e2e` when the client and edge behave differently together.
5. Write commit messages in the conventional style, for example `fix(edge): keep certificates when a refresh fails`.

## Rules the code follows

- The standard library first. A new dependency needs a reason in the pull request.
- The tunnel transport (frp) is pinned. Upgrading it is its own pull request, with its release notes read and the end-to-end test passing.
- Never log a credential, a token or a private key, and never print a credential.
- Every listener has timeouts and size limits; every network call has a timeout.
- TLS 1.2 or later everywhere, and certificates are always verified.

## Licence

By contributing you agree that your contribution is licensed under the [MIT licence](LICENSE).
