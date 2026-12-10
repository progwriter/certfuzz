# C adapters

The C side of the process transport, the shims of the C libraries under test, and how they are fetched,
built and tested. See [DEVELOPMENT.md](../../DEVELOPMENT.md) for the commands.

`adapters/c` holds the C side of the process transport. `include/certfuzz_adapter.h` is the ABI between the generic
worker (`worker/`: the framing loop in `worker.c`, the verdict encoder behind the sink API in `sink.c`, the byte
primitives in `wire.c`) and a shim for one library. `dummy/shim.c` is a shim that wraps no library and does what the
bytes of the request say (accept with a field view, reject, crash, hang, break the sink rules; a path request is
answered with the chain `[leaf, anchors[0]]`, or, for the leaf `describe`, with a reject that spells out everything
the worker decoded of it). The table of the ABI ends in the `path` slot, which a shim built against the first header
lacks (its `struct_size` is `CERTFUZZ_ADAPTER_V1_BASE_SIZE`): the worker accepts such a shim and stops with an error if
it declares the path operation anyway.

`aws-lc/`, `openssl/` and `boringssl/` each hold a `shim.c`, the declaration of one library (name, version, the
algorithms and RSA sizes it verifies, the fields it reports) and the few calls that differ between them, over
`common/ossl.c`, the target they share. Every pinned AWS-LC version builds `aws-lc/shim.c`, named after its manifest
entry; the shim chooses what differs between the versions (ML-DSA, DSA, iPAddress name constraints, the checks of the
anchor) by the API version of their headers and does not build for one it has not been checked against. `ossl.c` is
`d2i_X509` with the trailing bytes rejected, the field view read from the `X509` and from the input (the octets of the
SPKI and of the times are found in the input, since the libraries re-encode them; the names are what
`X509_NAME_get0_der` returns: the bytes received in AWS-LC and OpenSSL, a re-encoding (declared as one) in BoringSSL),
`X509_verify` against `d2i_PUBKEY` of the issuer SPKI, and the path operation on `X509_verify_cert`: the anchors in an
`X509_STORE` (no default paths, no configuration), the intermediates as the untrusted stack, `PARTIAL_CHAIN` and
`TRUSTED_FIRST`, the time always set, `NEVER_CHECK_SUBJECT`, the purpose, peer name, depth and policy inputs only when
the request has them, and `X509_STRICT` for OpenSSL (these knobs are in the handshake's build string). The chain of
`X509_STORE_CTX_get0_chain` is mapped back to the pool by the objects the shim decoded and cut at its first anchor. Each
shim declares the path features its library's source shows (cited in the shim), and `PolicyExtensions` (cited in
`common/ossl.h`: `X509_supported_extension` names the four policy extensions, so none is refused for being critical;
checked for AWS-LC 5.15.0, OpenSSL and BoringSSL, whose sources `fetch-c-libs` puts in `target/c/src`; aws-lc-5.12 and
fips-3.6 declare it unchecked). The typed extensions are not declared: the libraries decode them on use, so a
certificate whose extension does not decode is still parsed, and there is nothing exact to report.

`cargo xtask fetch-c-libs` downloads the C libraries pinned in `adapters/c/fetch.toml` (three AWS-LC versions, OpenSSL,
BoringSSL: name, version, url, sha256, licence) into `target/c/src/<lib>-<version>.tar.gz`, refuses a tarball whose
sha256 differs, and extracts it next to it; a verified, extracted library is not fetched again. It needs network access
and curl and tar, and `ci` never runs it. `cargo xtask build-c-adapters` then builds each fetched library from source,
in the `plain` variant, into `target/c/<lib>/plain/{include,lib/libcrypto.a}` (AWS-LC and BoringSSL with cmake and
ninja, OpenSSL with perl and `make`; the AWS-LC FIPS module also runs Go and Perl, offline and with its Go caches under
`target/`, and is skipped without them), prints how long each took and records it, and runs `certfuzz-probe`
(`adapters/c/probe/probe.c`: `d2i_X509` of an embedded certificate, with and without a trailing octet) against each,
checking the version it prints against `probe-version` of the manifest. A library is rebuilt only when its tarball hash
or build recipe changes. One that is not fetched is skipped with a notice, so an offline `ci --full` still passes: the
`c-adapters` step then prints `SKIP`, and `cargo xtask fetch-c-libs` followed by `cargo xtask ci --full` builds them
(cold: about 3 minutes; warm: under a second).

`build-c-adapters` also builds the worker of each built library with cmake and ninja (`-Wall -Wextra -Werror
-std=c11`) into `target/c/<lib>/<variant>/certfuzz-worker`, in a `plain` and an `asan` (AddressSanitizer and UBSan)
variant; `ci --full` runs it as the `c-adapters` step before the tests.

## Tests

`crates/certfuzz/tests/c_worker.rs` (feature `driver-subprocess`) runs the dummy worker through `driver::subprocess`,
feeds the sanitized worker every truncation and single-octet mutation of a session, and compares what it does with the
Rust codec's reading of the same bytes. `adapters/rust/runner/tests/c_targets.rs` runs the worker of each built library
through `driver::subprocess` on certificates of every key kind (field view against `certfuzz::asn1`, every declared
algorithm and RSA size bound, trailing data, a set of known behaviours of the libraries, and a mutation loop whose
length `CERTFUZZ_C_MUTATIONS` raises). `adapters/rust/runner/tests/c_path.rs` runs their path operation the same way
on chain cases: the declaration, 1000 generated chains against the generator's expectation (greedy issuer choices and
AKIs that name a decoy counted, the rest asserted; `--nocapture` prints the numbers), each edge defect, each context
item, the anchor checks, issuer matching by key identifier, BetterTLS's explicit path-building cases (none accepted
that BetterTLS expects to fail) and the effect of the order of the intermediates. All three skip what is not built.
