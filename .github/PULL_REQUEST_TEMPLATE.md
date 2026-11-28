# Pull request

## What changed

<!-- Summarize the change and link any related issue. -->

## Tests run

<!-- List the commands you ran, for example `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --locked`. -->

## Checklist

- [ ] The change is described above and related issues are linked.
- [ ] Relevant tests and checks were run and the required GitHub checks stay clean.
- [ ] No new `unsafe` code was introduced.
- [ ] No network calls were added to the product.
- [ ] Artifacts remain untrusted data: no execution of artifact text and no artifact-derived paths used as commands.
- [ ] Canonical status labels from `contracts/status-vocabulary.json` are respected.
