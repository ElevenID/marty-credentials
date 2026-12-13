# Marty Credentials

Rust and WebAssembly credential bindings for the Marty Identity Platform. This
repository maintains binding compatibility and verifies credential signing and
verification boundaries. The deployed issuer lives in
[marty-ui](https://github.com/ElevenID/marty-ui), and
[marty-core](https://github.com/ElevenID/marty-core) owns the shared libraries
and published native wheels.

## Start here

- **Deploy Marty** using the [application quickstart](https://github.com/ElevenID/marty-ui#readme).
- **Work on the bindings** in [rust/marty-rs](rust/marty-rs/).
- **Run interoperability tests** with the
  [integration harness](https://github.com/ElevenID/marty-integration-tests#readme).

From the repository root, run the focused source and wheel-pin checks with
Python 3.11 or later:

```sh
python -m pip install pytest
python -m pytest tests/unit/test_retired_python_source.py tests/unit/test_ci_core_wheel_pin.py
```

For native, WASM and hardware-backed signing checks, see
[Development checks](#development-checks) and
[Native build access](docs/private-native-builds.md). Report binding issues in
[GitHub Issues](https://github.com/ElevenID/marty-credentials/issues).

## Python migration status

The Python issuance service was retired in
[#311](https://github.com/ElevenID/marty-credentials/pull/311). The supported
Rust owners of former Python SDK APIs are listed in the
[retirement guide](docs/rust-migrations/full-issuance-python-retirement.md#retired-sdk-ownership).
The root Python project packages metadata for the internal test harness.
Existing immutable Python images and releases remain available for historical
and deployment provenance. The application publishes supported deployments,
and Core publishes the native wheels.

## Source layout

| Area | Location |
| --- | --- |
| Guides, ownership, and migration references | [Documentation index](docs/README.md) |
| Local Rust and WASM binding code and tests | [rust/marty-rs/](rust/marty-rs/) |
| Dependency-graph and test-launch helpers | [scripts/](scripts/) |
| Source and contract checks | [tests/](tests/) |
| Deployment acceptance and responsible repositories | [Owner checklist](docs/operations/DEPLOYMENT_CHECKLIST.md) |

Core owns canonical published native wheels. Canonical executable issuance
fixtures live in [UI contracts](https://github.com/ElevenID/marty-ui/tree/main/contracts),
not a local `contracts/` directory.

## Reviewed fork integration

The Rust bindings use the same pinned Core, SSI, SD-JWT and isomdl graph as the
native services. CI checks the selected sources, KMS-only features, and the
single shared JWT provider, selected SD-JWT roles, and absence of local issuer
signing and unqualified acceleration features. The
`get_ssi_version` compatibility helper reports the umbrella package version in
that SSI source; individual SSI subcrates have independent package versions.

The Python `SdJwtVerifier` and `verify_sd_jwt` compatibility APIs bind the
configured PEM algorithm to the issuer signature. A valid ES256 credential is
rejected when the caller configures ES384, even though both settings can parse
an EC PEM. The SHA-256 digest profile is checked against the verifier's
authenticated algorithm after signature verification succeeds. The generic
fork's additional digest algorithms do not expand this compatibility API. The
existing holder algorithm policy remains separate and uses the
issuer-authenticated `cnf` key. Callers must still establish the PEM key's
authority for the claimed issuer; successful signature verification does not
establish issuer trust or credential-type authorization.

The shared Core verifier supplies the authenticated MSO to mdoc holder checks
and reports unchecked revocation as unknown. Its signed status references are
exposed as read-only data with no URI retrieval or status-authority decision.
These dependency updates preserve
existing credential profiles and key-custody boundaries. They do not activate
new W3C SD-JWT profiles, holder algorithms, or cryptosuites.

Each graph update must repeat the native, Python-extension and WASM gates.
The [shared provider migration guide](docs/credential-crypto-adoption.md)
records the complete JWT 11/PyO3 dependency proposal, profile boundaries,
public-vector provenance and actual Python qualification procedure, including
the short-lived signed mdoc status fixtures. Source checks alone do not qualify
the Python adapters or establish interoperability or release readiness.

## Development checks

CI runs on Ubuntu 26.04 LTS AMD64. See the
[CI scope and native build access guide](docs/private-native-builds.md#authenticated-existing-ci)
for the checks used on code and documentation changes.

### Retained mdoc HSM binding

The internal `_marty_rs.prepare_mdoc_for_hsm` binding now retains Core's opaque
`PreparedMdoc` across signing. `get_tbs_data()` returns the complete COSE Sign1
`Sig_structure`; an external ES256 signer must sign those exact bytes and return
a raw 64-byte `r || s` signature. Completion verifies that signature and consumes
the preparation once. An invalid signature leaves the preparation available for
a corrected retry. The returned bytes are canonical **IssuerSigned CBOR**;
holder presentation and device authentication remain separate operations.

This replaces the historical builder API. Pass `issuer_id`,
`verification_method_id`, public `issuer_public_jwk_json`, `doc_type`,
`namespace`, and `claims_json`, followed by optional `expiration_seconds`,
`credential_id`, and public `holder_jwk_json`. Core validates issuer/key binding,
reserves the credential identifier, and owns validity, salts, digests and COSE.
The previous namespace dictionary, absolute validity timestamps,
`device_key_der`, and digest-selection arguments are no longer accepted. One
Core-supported namespace is prepared per credential. `MdocBuilder` and
`MdocSignedDocument` are removed; their reconstructed MSO and empty holder
presentation output are not compatibility formats. The retained function
`complete_mdoc_with_signature(prepared, signature)` delegates to the same
one-use preparation as `prepared.complete_with_signature(signature)`.

The external-signing regression checks the signature and every salted item
digest independently after completion. Run it with the built internal extension
and `pytest`, `cbor2`, `cryptography`, and `defusedxml` installed:

```bash
python scripts/test_mdoc_hsm_roundtrip.py
```

The Python binding CI lane additionally passes the prebuilt exact-Core status
test executable with `--core-status-test-binary`. That requires all eight signed
status projection cases to pass within the same owned TLS lifecycle; a skipped
or missing case fails qualification. See the
[shared provider migration guide](docs/credential-crypto-adoption.md) for local
execution and fixture provenance.

The runner starts its own disposable TLS OpenBao using the pinned container
image (or an explicitly supplied local `--bao-binary`), marks it before creating
non-exportable test keys, and destroys it on exit. The regression itself refuses
unmarked or non-loopback signing endpoints. Private signing keys never enter the
Python or Rust process.

Native builds use the existing CI with a scoped reader when the Rust forks
are private. See [Native build access](docs/private-native-builds.md) for
authentication, source-cache controls, and local development.

```bash
cargo test --locked --manifest-path rust/marty-rs/Cargo.toml --no-default-features --features native
python -m pytest tests/unit
```

### WebAssembly package checks

CI uses Ubuntu 26.04 LTS on AMD64 and pins wasm-pack 0.15.1. Build the web
package or run the packaged Node.js contract checks from the bindings directory:

```bash
cd rust/marty-rs
wasm-pack build --locked --target web --no-default-features --features wasm
wasm-pack build --locked --target nodejs --no-default-features --features wasm
node --test tests/packaged-wasm.cjs
```

CI also builds the bundler target. The Node.js checks import the generated
package and exercise the public credential offer and Open Badges interfaces.

Open Badges verification uses `open_badge_ob3_verify`. The former
`open_badge_ob2_verify` export is removed. Existing OB2 assertions must be
reissued by their issuer as OB3 credentials; renaming the function or changing
the assertion's context does not migrate the signed credential.

Product deployment and release instructions live in `marty-ui`. The old Credentials Python source distribution, PyPI publisher, and issuance image release path are retired; do not create a new Python package or image from this repository.

Current deployment acceptance is summarized in the
[owner checklist](docs/operations/DEPLOYMENT_CHECKLIST.md). Official and owned interoperability
workflows live in [marty-integration-tests](https://github.com/ElevenID/marty-integration-tests);
the retired migration receipt and its old local Compose commands are not a
supported test entrypoint.

## License

Dual-licensed under MIT OR Apache-2.0.

The historical Python capture, pre-deletion qualification tools and generated
gRPC stubs are retired. Frozen JSON observations remain available for native
regression checks. Current issuance wire-field and transport checks live with
the Rust owner in [marty-ui](https://github.com/ElevenID/marty-ui), including
`tests/test_proto_descriptor_parity.py` and the issuance gRPC behavior suites.
Retiring these historical tools grants no deployment or cutover authorization.

Historical source inventories, including the old Python gRPC stub paths, are
retained in Git history rather than current executable source. The
[migration roadmap](docs/RUST_ISSUANCE_MIGRATION_ROADMAP.md#frozen-baseline)
links the last snapshot. Current wire/schema validation belongs to the native
service owners linked above.

Canvas migration captures and duplicate fixtures are retired here; see
[historical regression ownership](docs/canvas-regression-ownership.md) for provenance
and retained platform rejection checks. Provider protocols, credentials and
storage now belong to [canvas-integration](https://github.com/ElevenID/canvas-integration).
Its sole platform interface is the public Common Gateway; canonical identity,
ownership, evidence, approval and signing remain platform-owned.
