# Java adapters

The JVM side of the process transport and the BouncyCastle adapters. See
[DEVELOPMENT.md](../../DEVELOPMENT.md) for the commands.

## Worker

`adapters/java/worker` is the JVM side of the process transport, in the JDK alone (package `certfuzz.worker`): the
framing loop in `Worker`, the verdict encoder in `Sink`, the request decoder in `Batches`, the byte primitives in
`Wire`, the id tables in `Ids`, and `Adapter`, the interface an adapter implements (`handshake()` once, then `run` per
request with a `Request`, answered with a `Verdict`). The worker validates every BATCH whole before the first request
runs, as the C worker does, and refuses a verdict it cannot encode, also one whose reading throws (an `ERROR` that
names the adapter's bug). An exception thrown by `run` is a Reject of class Other whose detail names the exception's
class and message and those of its causes; an `Error` (a stack overflow, a linkage error) is a crash: the stack trace
goes to standard error, the worker sends ERROR and exits with status 70. Frames go to descriptor 1 directly and
`System.out` to standard error; the stderr marker of spec section 9 precedes every frame. With `--no-core-dumps` the
worker refuses to start unless the JVM was started with `-XX:-CreateCoredumpOnCrash` (it cannot call `prctl`; spec
section 9). `dummy/` is an adapter that wraps no library and answers every request as `adapters/c/dummy/shim.c` does,
plus the ways a JVM fails (an exception, an `Error`, a stack overflow, an exhausted heap, a fatal error of the JVM).

`cargo xtask build-java-adapters` compiles the worker into `target/java/worker` and each adapter into
`target/java/<name>/classes` with `javac --release 21 -Xlint:all -Werror`, and writes `target/java/<name>/worker.args`,
a `java @argfile` with the class path, the fixed JVM flags and the main class: `-XX:+UseSerialGC`,
`-XX:+ExitOnOutOfMemoryError -XX:+DisplayVMOutputToStderr` (an exhausted heap ends the JVM at once with its message on
standard error, which the driver reads as an allocation failure under `MemoryLimit::Worker`),
`-Xlog:disable -Xlog:all=warning:stderr -XX:-UsePerfData` (the JVM's log warnings go to standard output by default,
among them one about an hsperfdata file of a reused pid),
`-XX:ErrorFile=target/java/crash/hs_err_pid%p.log`, `-Xss4m` and the UTC time zone and `en_US` locale. The flags of a
run go before the argfile: `java -Xmx<N>m -XX:-CreateCoredumpOnCrash @target/java/dummy/worker.args`, in an
environment without `JAVA_TOOL_OPTIONS`, `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS` and `CLASSPATH`. `ci --full` runs it as the
`java-adapters` step, after `c-adapters` and before the tests.

## Fetching the jars

`cargo xtask fetch-java-libs` downloads the BouncyCastle jars pinned in `adapters/java/fetch.toml` (name, flavour,
version, url, sha256, licence) from Maven Central into `target/java/libs/<flavour>/<name>-<version>.jar`: bc-fips
2.0.0, bcutil-fips 2.0.8 and bcpkix-fips 2.0.13 for the `bc-fips` flavour, bcprov, bcutil and bcpkix-jdk18on 1.87 for
`bcprov`. A jar whose sha256 differs is deleted and the command fails; a verified jar is not fetched again. Each
licence must be an SPDX identifier on the `[licenses] allow` list of `deny.toml` (all six are MIT). A flavour's
directory holds exactly its pinned jars: anything else in it, such as an older version or a jar of the other flavour,
is removed, so a class path built from it never mixes the two. It needs network access and curl, and `ci` never runs
it. On a host that Maven Central rate-limits, `--from DIR` first copies each missing jar that `DIR` holds as
`<name>-<version>.jar` with its pinned sha256 (a copy that does not match is left alone and the jar is downloaded).

## BouncyCastle

The BouncyCastle targets are `bc-fips` (bc-fips 2.0.0, the certified module, with bcutil-fips 2.0.8 and bcpkix-fips
2.0.13; provider `BCFIPS` in its default mode, approved-only off) and `bcprov` (bcprov, bcutil and bcpkix-jdk18on
1.87; provider `BC`). One adapter, `adapters/java/bc` (package `certfuzz.bc`), serves both; each flavour's `Main`
(`adapters/java/bc-fips`, `adapters/java/bcprov`) holds what differs: the provider, the declaration and the start-up
checks. `build-java-adapters` compiles the shared sources and the flavour's `Main` against that flavour's three jars
only (a class path never holds both), adds `-Dorg.bouncycastle.fips.approved_only=false` to the argfile of `bc-fips`,
and runs each flavour's `Main --probe` through its argfile: it must list exactly the pinned jars, with the versions of
their manifests, and pass a self-test (the parse and verify of a built-in certificate). A flavour whose jars are not
fetched, or do not match their sha256, is skipped with a note. The worker registers the provider at position 1 and
passes it to every `getInstance`; `bc-fips` refuses to start (an ERROR after its preamble) if the module is in
approved-only mode. The argfile's `-Dorg.bouncycastle.fips.approved_only=false` comes after the options of
`JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`, so the same property given there does not switch the mode, but a security
properties file that sets it does, such as one that `-Djava.security.properties=<file>` names (the runner removes those
variables, and the start check refuses the mode). Each start parses and verifies the built-in certificate, so that
class loading and the module's self-tests are paid before the handshake.

Both declare Parse, Verify and Path, the fields Serial, Issuer, Subject, Validity and Extensions, and
`RejectsTrailingData` and `PolicyExtensions` (the verify-only sibling too): `PKIXCertPathValidatorSpi` of bcprov 1.87
and of bc-fips 2.0.0 (`javap` on the pinned jars) removes certificatePolicies, policyMappings, policyConstraints and
inhibitAnyPolicy from the critical extensions it refuses, and Parse and Verify never look at the flag.
Parse is `CertificateFactory.generateCertificate`, then the accessors (bc-fips decodes lazily, so an accessor can
throw); the adapter refuses an input that does not start with 0x30 (`generateCertificate` would read it as PEM), a
SEQUENCE whose first element is a SignedData content type (it would return the first certificate inside) and octets
after the certificate, which `generateCertificate` leaves in the stream. The names are BC's DER re-encoding
(`Provenance::Reencoded`); the SPKI is not declared, since BC only gives a re-encoding of it and the protocol gives the
field no provenance. Verify builds the issuer key with the `KeyFactory` that the SPKI's algorithm OID names and calls
`X509Certificate.verify`, which, like BC's path validator, checks the signature over BC's DER re-encoding of the TBS,
not the received octets: a TBS that is not DER fails verify even when it was signed over exactly its octets. The
algorithms are those of OpenSSL with RSA up to 16384 bits for `bcprov` and up to 15360 bits, without ML-DSA, for
`bc-fips`. A checked exception is a reject of the class of the step that threw it; an unchecked one (an accessor of
bc-fips, a malformed BIT STRING) is a reject of class Other naming the exception, and only those are of class Other,
so that a report can count them; `FipsUnapprovedOperationError` is a reject; any other `Error` is a crash. The
differential compares a re-encoded name with any other by its structure with the elements of every SET sorted, since
BC's DER re-encoding sorts a multi-valued RDN, and two original names still by their octets, so BC in a run does not
hide a target that reorders a SET.

Each flavour also runs as a verify-only sibling, `bc-fips+received-tbs` and `bcprov+received-tbs`: the same worker
started with `--verify=received-tbs`, declaring Verify alone with the flavour's algorithms. It decodes the input as
Verify does, cuts the TBS out of it with BC's `ASN1InputStream`, requires its signature algorithm to be the outer one
(as `X509Certificate.verify` does) and verifies the received TBS octets with bcpkix's
`JcaContentVerifierProviderBuilder` and the flavour's provider (present in bcpkix-fips 2.0.13 too). A case the sibling
accepts and the flavour rejects, or the other way round (a stale signature over the DER of a TBS sent in another
encoding), is BC's re-encoding at work, not its cryptography.

Path (`BcPath`) is the JCA `CertPathBuilder` "PKIX" of the flavour's provider: the anchors as `TrustAnchor`s, the
intermediates in a `Collection` CertStore, the leaf as the target constraints, with the purpose as the selector's
extended key usage (the JDK's `X509CertSelector`; Any sets none), the request's time, revocation off, policies
(explicit, inhibit any, inhibit mapping, the initial set) and `setMaxPathLength` (no limit without a MaxDepth item; the
JDK's default is 5). Each pool certificate must pass the Parse op's acceptance; an intermediate or anchor that does not
is left out, a leaf that does not is the Parse op's reject. The chain is mapped back to the pool by object identity and
reported up to its first anchor. Both flavours declare the purposes, keyUsage (keyCertSign on the CAs: BC does not check
the leaf's keyUsage against the purpose), policies, the five kinds of name constraints, `AnchorOfferedAsIntermediate`,
`CaCertAsAnchor`, `BacktrackingPathBuilder` and `ReportsChain`, not the peer names (PKIX has none) or the anchor checks
(BC takes a `TrustAnchor` as given). Both declare MaxDepth, which is `setMaxPathLength`: bcprov leaves out self-issued
intermediates, and bc-fips 2.0.0 accepts one intermediate more than asked (it prunes at `tbvPath.size() - 1 > max`), a
finding that the classifier explains as `depth-rule`. bc-fips also declares `AkidIssuerMatching` (which it does not
apply to an anchor). BC processes policies on every path, so a requireExplicitPolicy binds without a Policy item (the
build string says "policy constraints always enforced"). bcprov bounds its search at 262144 nodes; bc-fips 2.0.0 has no
bound and no setting for one, so an adversarial pool ends at the request timeout. bc-fips 2.0.0 has no ML-DSA key
factory: it refuses every path to a leaf with an ML-DSA key (the JDK's `PKIXCertPathValidatorResult` refuses the null
key), and takes an ML-DSA anchor that names an issuer without verifying it, then fails on its key; next to an anchor
that does verify, which one it meets first is the identity-hash order of the JDK's set of anchors, so its answer changes
from one request to the next. The `+received-tbs` siblings do not declare Path: the builder verifies every signature
with `X509Certificate.verify`, over BC's DER re-encoding, and has no hook for the received octets.

## Tests

`crates/certfuzz/tests/java_worker.rs` (feature `driver-subprocess`) runs the dummy through `driver::subprocess` and
over raw streams: the tables against the Rust ones, the views, rejects and exceptions, crashes and their replays, a
hang, an exhausted heap, a fatal error of the JVM (a protocol violation: the JVM writes its report's header to
standard output), the stderr markers, every truncation and single-octet mutation of a session and the crafted
violations of `c_worker.rs` against the Rust codec's reading of the same bytes, and random sessions whose answers must
be octet for octet those of the C worker with its dummy shim.

`adapters/rust/runner/tests/java_targets.rs` runs both flavours as the runner starts them, like `c_targets.rs`: the
declarations, the field view of every key kind against `certfuzz::asn1`, serials, extensions, times and re-encoded
names, trailing data, PEM and other input that does not start with a SEQUENCE, a SignedData that holds a certificate,
20000 nested indefinite lengths (a stack overflow, so a crash, of bc-fips), every declared algorithm and the RSA bounds,
the failed verify of a TBS that is not DER and the siblings' answers to it and to a stale signature, a multi-valued RDN
that comes back sorted, a mutation loop (`CERTFUZZ_JAVA_MUTATIONS`, default 1500 per base certificate) that must not
crash or restart a worker, and the differential over every built target, which must have no crash, timeout, resource
kill or contract violation. It skips a flavour that is not built.
`adapters/rust/runner/tests/java_path.rs` pins the path declaration like `c_path.rs`: generated chains against the
generator, each defect's class, the purposes, a leaf keyUsage BC does not check, MaxDepth (and bc-fips's extra
intermediate), policies and their mapping, times, the five kinds of name constraints, the anchors, the BetterTLS
cases, that the order of the intermediates does not decide, the AKI matching of bc-fips, the re-encoded signatures
along a path, bc-fips with ML-DSA leaves and anchors, malformed and mutated pools (`CERTFUZZ_JAVA_PATH_MUTATIONS`);
the classifier's model of BC must predict each flavour's verdict on the generated chains.
