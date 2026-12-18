# certfuzz adapter protocol

Status: version 3. This document is normative. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

The protocol connects the certfuzz driver to a worker: a separate process that wraps one X.509 stack (a C library behind
a shim, a Go or Java program, a Rust adapter) and answers requests to parse a certificate, to verify its signature or
(version 2 and later) to build and validate a chain. The driver and the worker exchange binary frames over two byte
streams: the worker's standard input (driver to worker) and standard output (worker to driver). The worker MUST NOT
write anything but frames to standard output; standard error is free text for humans.

The Rust implementation is `certfuzz_adapter::codec`. Where this text and the code disagree, this text is right and the
code is wrong.

## 1. Conventions

- All integers are unsigned and little-endian unless stated. `i64` is two's complement, little-endian.
- `u8`, `u16`, `u32`, `i64` have 1, 2, 4 and 8 octets.
- `bool` is one octet, 0 or 1. Any other value is an error.
- `bytes` is a `u32` length followed by that many octets.
- `str` is `bytes` whose octets are valid UTF-8 (RFC 3629; no surrogates, no overlong forms). It is not
  NUL-terminated and may contain NUL.
- An `id` is a `u8` from one of the tables of section 6. Zero is never assigned. An unassigned id is an error.
- "rest" means all remaining octets of the enclosing structure; it is always the last element.
- An `X-list` is a `u16` count followed by that many ids of table X, **strictly ascending** by numeric value (so
  without duplicates). The count is at most the number of octets that remain in the enclosing structure, and so at
  most the number of ids the table assigns, since a longer list cannot be strictly ascending.

A decoder MUST reject, with an error and without acting on any part of the message:

1. an unassigned id of any table, a type id included;
2. a length or count that exceeds the bytes that remain in the enclosing structure, or a limit of section 4, and it
   MUST check this before allocating memory for the length or count;
3. octets left over after a structure ended (including after a frame's payload);
4. a `bool` other than 0 or 1, a flags octet with a reserved bit set, a string that is not UTF-8, ids that are not
   strictly ascending where this document requires it, a general name tag above 30, a PeerName item (5.7) whose name
   is not ASCII (an octet above 0x7f) for the kinds Dns and Email or not 4 or 16 octets for the kind Ip.

Consequently every message has exactly one encoding: a decoder accepts a byte string if and only if the encoder would
produce it from the decoded message. Implementations SHOULD test this by decoding and re-encoding mutated messages.

A decoder MUST NOT panic, abort or read outside its input, whatever the input.

## 2. The stream

Each side begins its output stream with the 6-octet preamble

```
offset  size  field
0       4     magic: the ASCII octets "CFZ1" (43 46 5a 31)
4       2     protocol version, u16 (this document: 3)
```

The driver writes its preamble at once; its version is the newest it implements. The worker answers with the version it
will speak: the newest it implements that is not above the driver's. A worker that implements one version writes its
preamble at once as well; a worker that implements several MUST read the driver's preamble first, since the version it
announces depends on it (section 9). Neither side waits for anything else before it writes. A side that reads a
preamble whose magic differs MUST stop. A worker that implements no version up to the driver's MUST stop. A driver that
implements no version equal to the worker's (section 7) MUST stop. Either MAY first send an ERROR frame after its own
preamble. The driver sends its HELLO only after it has read the worker's preamble, and the session is in the version of
the worker's preamble.

After the preamble the stream is a sequence of frames, with no padding or alignment.

## 3. Frames

```
offset  size  field
0       4     payload length, u32 (counts the payload only, not the header)
4       1     message type, id (table 6.1)
5       n     payload
```

The header is 5 octets. A receiver reads the header, checks the type and the length against the limit in force
(section 4) and only then reads the payload. A frame with a length above the limit is an error: the receiver MUST NOT
allocate or read the payload.

## 4. Limits

| Limit       | Meaning                                          | Default | Allowed in HELLO               |
|-------------|--------------------------------------------------|---------|--------------------------------|
| `max_frame` | the largest payload length of a frame, in octets | 2^24    | 2^16 to 2^26, inclusive        |
| `max_batch` | the most requests in one BATCH                   | 4096    | 1 to 2^20, inclusive           |

The defaults apply until the worker has read the HELLO. The HELLO carries the limits that apply to every frame sent
after it, in both directions, the HANDSHAKE included. A HELLO whose limits are outside the allowed range is an error.
Both sides check the limits on what they receive and MUST respect them in what they send; a sender that cannot fit a
message into `max_frame` (for example a VERDICT with a very large field view) MUST send ERROR instead, or, for the
driver, split the work into smaller batches.

The driver chooses `max_frame` at least as large as its largest request and the largest verdict it expects: a request
that does not fit is not sent (the driver reports it), and a worker whose verdict does not fit sends ERROR. For scale, a
self-signed ML-DSA-87 certificate is 7.6 KB and a Verify request with its issuer SPKI about 10 KB; the minimum of 64 KiB
leaves room for large field views. The upper bound keeps what one frame costs a peer finite: a decoder allocates several
times the payload (the buffer that holds it, and the decoded message, in which each small item takes more memory than
its encoding does; 6 to 8 times is the worst case), so a receiver that honours `max_frame` of 2^26 may use some 512 MiB.

The first frame the worker receives MUST be a HELLO, whose payload is exactly 10 octets; the worker SHOULD check that
before reading any more.

## 5. Messages

Direction: D is the driver, W the worker. The payload of BATCH_END and BYE is empty.

| Id | Name      | Direction | Payload                                          |
|----|-----------|-----------|--------------------------------------------------|
| 1  | HELLO     | D to W    | version, limits (5.1)                            |
| 2  | HANDSHAKE | W to D    | the target's declaration (5.2)                   |
| 3  | BATCH     | D to W    | requests (5.3)                                   |
| 4  | VERDICT   | W to D    | the answer to one request (5.4)                  |
| 5  | BATCH_END | W to D    | empty                                            |
| 6  | ERROR     | either    | UTF-8 text, the whole payload (not length-prefixed) |
| 7  | BYE       | D to W    | empty                                            |

### 5.0 The session

1. Both sides send their preamble (section 2).
2. The driver sends HELLO. The worker answers with HANDSHAKE, once, as the first frame it sends; it MAY send ERROR
   instead, as its first frame, if it cannot start (for example, the HELLO is invalid).
3. The driver sends BATCH. The worker answers with exactly one VERDICT per request, in request order, whose `index` is
   the position of the request in the batch (0 for the first), and then BATCH_END. The driver sends the next BATCH only
   after BATCH_END. A BATCH may be empty (the worker answers BATCH_END alone).
4. The driver sends BYE. The worker exits with status 0 without answering. The worker MUST treat end of input like BYE
   when it comes between two frames; end of input inside a frame (a cut header or payload) is an invalid frame (item 5).
5. ERROR ends the session: after sending or receiving it a side stops reading and closes its end. A side that
   receives an invalid frame, or an unexpected type for the state of the session (a second HELLO, a BATCH before the
   HELLO, a VERDICT from the driver), SHOULD send ERROR if it is the worker, and MUST stop. A worker that dies without
   an ERROR is, for the driver, a crash.
6. The text of an ERROR is a `str` like any other: the sender MUST send valid UTF-8 (a worker whose message is not
   converts it as for a Reject detail, section 5.4) and a receiver MUST reject a frame whose text is not.

The driver checks the worker's answers: the HANDSHAKE (the contract version of 5.2, and the consistency of the
capabilities), the index and number of VERDICTs, and that a VERDICT kind fits the request: a request for `Parse` is
answered by Parsed, Reject or Unsupported; for `Verify`, by Verified, Reject or Unsupported; for `Path`, by PathOk,
Reject or Unsupported. A violation is a defect of the target, not of the protocol, and is reported as such.

### 5.1 HELLO

```
u16  protocol version      MUST equal the version in the worker's preamble
u32  max_frame
u32  max_batch
```

The worker MUST stop with ERROR if the version is not the one its preamble announced or the limits are out of range.

### 5.2 HANDSHAKE

```
u32   contract version     the version of the adapter contract (1)
str   name                 the stack under test, e.g. "aws-lc" (the name rule is below)
str   version              the stack's version
str   build                free-form: features, backend, commit
u16 + ids  ops             Op-list (table 6.2)
u16   sig_alg count, then that many entries, strictly ascending in lexicographic order of (op id, sig_alg id), the
                           op first. The count is at most the number of octets that remain divided by 3, the least an
                           entry takes, and so at most the number of (op, sig_alg) pairs of the tables:
        u8   op            id, table 6.2
        u8   sig_alg       id, table 6.3
        bool has sizes
        [u32 min_bits      only if has sizes
         u32 max_bits]     only if has sizes
u16 + ids  fields          Field-list (table 6.4)
u16 + ids  features        Feature-list (table 6.5)
```

The `name` identifies the target in every report and causes file, so it must be unique among the targets of a run. The
runner that registers a worker with `--worker NAME=PATH` requires `NAME` to equal the `name` here and to match
`[a-z0-9][a-z0-9._-]*` (lower case letters, digits, `.`, `_` and `-`, starting with a letter or digit), and refuses a
name that a built-in target already has. A worker meant for that runner SHOULD use such a name.

The contract version is not the protocol version: it versions the meaning of the declarations and of the verdicts (what
a field view means, what a capability gates). The driver refuses a worker whose contract version it does not implement.

`ops` are the operations the target performs. Each `sig_algs` entry declares an algorithm the target verifies, for the
operation of its `op`: `Verify` entries gate a verification, `Path` entries gate a path (every signature along the chain
must be of a declared algorithm and key size, 5.7); `Parse` has none. `min_bits` and `max_bits` give, inclusive, the key
sizes in bits the target accepts (the RSA modulus or the DSA `p`) and are present only for algorithms whose key size
varies (RSA and DSA). A `min_bits` is the smallest key size for which the target verifies a valid signature, not a
policy minimum below which it would reject a key: a signature does not fit in a smaller modulus, so for the keys that a
driver can make the two coincide, and a target that accepts keys smaller than that declares the size at which signatures
begin to fit. `fields` are the fields of table 6.4 that the target reports completely and exactly in every accepted
parse; `features` are the behaviours it declares. The driver validates the semantics (an entry for an operation that is
not in `ops`, which for a `Path` entry means the target did not declare the path operation, an entry for `Parse`, sizes
on an algorithm of fixed size, `min_bits > max_bits`) and refuses an inconsistent declaration; the codec does not.

### 5.3 BATCH

```
u32  count                 at most max_batch, and at most (payload octets left) / 5
count requests, each:
  u8  op                   id, table 6.2
  Parse (op 1):   bytes der            the certificate, possibly followed by garbage
  Verify (op 2):  bytes cert           the certificate DER
                  bytes issuer_spki    the issuer's full SubjectPublicKeyInfo TLV
  Path (op 3):    u32   n              the number of certificates; n times `bytes` follow, each a certificate DER
                  ...   n x bytes      the pool of the case
                  u32   leaf           index of the end-entity certificate, below n
                  u32   k              the number of intermediates; k times `u32` follow, each below n
                  u32   a              the number of anchors; a times `u32` follow, each below n
                  i64   time           the validation time, seconds since the Unix epoch
                  bytes context        the optional items of the context (5.7), possibly none
```

A Path request is in protocol version 2 and later; a driver that speaks version 1 never sends one (section 7). The
counts `n`, `k` and `a` are at most the octets that remain divided by 4. An index that is not below `n` is an error, so
a worker need not check it again. No two certificates of the pool are equal (5.7); that is a rule of the driver, which
does not send such a request, and not of the decoder. The driver never sends a request outside the target's declaration.
A worker that nevertheless gets one answers Unsupported.

### 5.4 VERDICT

```
u32  index                 the position of the request in its batch
u8   kind                  id, table 6.7
...                        by kind
```

| Kind | Name        | Rest of the payload                                              |
|------|-------------|------------------------------------------------------------------|
| 1    | Parsed      | the field view (5.5), up to the end of the payload               |
| 2    | Verified    | nothing                                                          |
| 3    | Reject      | `u8` class (table 6.6), `str` detail                             |
| 4    | Unsupported | the capability (5.6)                                             |
| 5    | PathOk      | `bool` has chain, then (if set) `u32` count (at most the octets left divided by 4), count `u32` (5.7) |

Parsed, Verified and PathOk are the "accept" answers of `Parse`, `Verify` and `Path`. A Reject's `detail` is the stack's
own message or error name; it is kept verbatim, so a worker whose library produces text that is not UTF-8 MUST convert
it (for example by replacing invalid octets with U+FFFD). A rejection that the adapter itself makes, not the library (it
cannot find a part of the input that the library decoded, say), has a detail that starts with `shim:`, and the driver
marks it in the report. The class is for grouping only: two stacks that reject with different classes do not diverge.

### 5.5 The field view

The rest of a Parsed payload is a sequence of items, until the payload ends:

```
u8     field id            table 6.4; items are in strictly ascending id order, so each field occurs at most once
bytes  value               the encoding of the field, below; it MUST be consumed exactly
```

A field that is not reported has no item. A target reports a field only if it declared it in the HANDSHAKE, and then in
every Parsed verdict; the driver checks both. The values below describe what a field contains; where an octet string is
called DER it is a complete TLV and where it is called content octets it has no tag and length.

| Id | Field            | Value                                                                                                  |
|----|------------------|--------------------------------------------------------------------------------------------------------|
| 1  | Serial           | rest: the content octets of the serial INTEGER                                                         |
| 2  | Issuer           | `u8` provenance (table 6.8), then rest: the DER of the issuer Name                                     |
| 3  | Subject          | as Issuer, for the subject Name                                                                        |
| 4  | Validity         | `time` notBefore, `time` notAfter (below)                                                              |
| 5  | Spki             | rest: the full SubjectPublicKeyInfo TLV                                                                |
| 6  | Extensions       | `u32` count (at most the octets left divided by 9), then count extensions (below)                      |
| 7  | BasicConstraints | presence, then (if present) `bool` cA, `bool` has pathLen, [`bytes` pathLen content octets]            |
| 8  | KeyUsage         | presence, then (if present) rest: the BIT STRING contents (unused-bits octet, then the bit octets)     |
| 9  | ExtKeyUsage      | presence, then (if present) `u32` count (at most the octets left divided by 4), count `bytes` OID content octets, in encoded order, duplicates kept |
| 10 | SubjectAltName   | presence, then (if present) `u32` count (at most the octets left divided by 5), count general names (below) |

**provenance**: 1 Original (the bytes were sliced from the input), 2 Reencoded (the stack or the adapter decoded the
name, or wrapped parts of it, and encoded it again, so the bytes may differ from the input).

**time**: `bool` has_tlv; `i64` unix; if has_tlv, `bytes` tlv. `tlv` is the original UTCTime or GeneralizedTime TLV, if
the target exposes it; `unix` is the instant in seconds since the Unix epoch as the target interprets the time
(fractional seconds floored; a non-`Z` offset or a second of 60 as the target resolves it).

**extension**: `bytes` OID content octets; `bool` critical (false when absent from the encoding; an explicit DEFAULT
FALSE is not told apart from an absent flag); `bytes` the contents of the extnValue OCTET STRING without its tag and
length. Extensions are in encoded order; an absent `[3]` and an empty one both give a count of 0. When an extension
occurs more than once, the typed fields (7 to 10) report the first in encoded order.

**presence**: a `bool` that opens the value of a typed extension field. 0 means the item is reported and the extension
is absent from the certificate, and nothing follows; 1 means it is present and its value follows. (No item at all means
the field is not reported.)

**BasicConstraints**: `cA` is false when absent from the encoding; `pathLen` carries the INTEGER content octets, which
can be negative or oversized in a deviant certificate, so it is octets, not a number.

**general name**: `u8` tag, the context-specific tag number of the choice in low-tag form (2 for dNSName, 7 for
iPAddress); then `bytes`, the content octets of the name without tag and length (for a constructed choice such as `[4]`
directoryName, the inner TLVs). The tag is at most 30: an encoder MUST NOT produce a larger one and a decoder MUST
reject it. A target that meets a name with a tag number above 30 rejects the certificate or does not declare
SubjectAltName.

### 5.6 The capability of an Unsupported verdict

```
u8   op                    id, table 6.2: the operation that was requested
u8   flags                 bit 0 (0x01): sig_alg follows; bit 1 (0x02): key_bits follows; bit 2 (0x04): feature
                           follows; other bits MUST be 0
[u8  sig_alg]              id, table 6.3: the algorithm that was not supported
[u32 key_bits]             the key size in bits that lay outside the declared range
[u8  feature]              id, table 6.5: the feature that was missing
```

The optional items are present in this order. For a request inside the declaration, Unsupported is a violation of the
contract.

### 5.7 The path operation

A `Path` request asks the target to build a chain from the certificate `certs[leaf]` to a trust anchor and to validate
it as the target's own rules say, under the context below. The pool `certs` is in the order the driver gave; a target
that takes the first issuer it finds sees that order, so the order is part of the request. `intermediates` are the
indices of the certificates offered as intermediates, in order, and `anchors` those of the trust anchors, in order. An
index may occur in both lists and in either more than once. A certificate that is in the pool and in neither list is
only in the pool.

No two certificates of the pool are equal octet strings: the driver does not send a request whose pool has two (it
reports the request as not run), so a target that finds a certificate it chose by its bytes maps it back to one index. A
target that cannot map the anchor or an intermediate it chose back to one index (its library hands back a copy that it
cannot compare with the pool, say) reports the first index of the pool that matches. A certificate in `intermediates` or
`anchors` that the target cannot decode or does not accept as a certificate (it has bytes after it, or the library's
decoder refuses it, for an unsupported critical extension say) is left out, as if it were not offered, and the target
answers as it would without it; a leaf that it cannot decode is a Reject, of the class of the decoder's error.

The time is any `i64`, before the epoch included; certfuzz generates times after it. A target whose library cannot
represent a negative time MAY reject the request, with a detail that starts with `shim:` (5.4). So MAY a target whose
library cannot represent the time because it overflows there (a library that counts milliseconds in an `i64`, for
one, cannot represent a time beyond ±`i64::MAX` / 1000 seconds), with a reject of class Time.

The `context` of the request is the `bytes` that ends it: a sequence of optional items, each

```
u8     item id             table 6.11; items are in strictly ascending id order, so each occurs at most once
bytes  value               below; it MUST be consumed exactly
```

| Id | Item     | Value                                                                                                        |
|----|----------|--------------------------------------------------------------------------------------------------------------|
| 1  | Purpose  | `u8` purpose (table 6.9), then, for Oid, rest: the OID content octets                                        |
| 2  | PeerName | `u8` kind (table 6.10), then rest: the name (ASCII for DNS and email, 4 or 16 octets for an IP address)      |
| 3  | MaxDepth | `u8`: the most intermediate certificates a chain may have                                                    |
| 4  | Policy   | `bool` explicit, `bool` inhibit any, `bool` inhibit mapping, `u32` count (at most the octets left divided by 4), count `bytes` OID content octets: the initial policy set (empty: anyPolicy) |

The time is not an item: it is always present, so that no verdict depends on the clock. An item that is absent is a
check the harness does not ask for. Each item needs a feature (table 6.5): a PeerName the feature of its kind
(`PeerNameDns`, `PeerNameIp`, `PeerNameEmail`), a Purpose `PurposeCheck` for ServerAuth, ClientAuth and Any and
`PurposeOid` for Oid, MaxDepth `MaxDepth` and Policy `PolicyCheck`. The driver sends a request with an item only to a
target that declares its feature. The other features of the table describe how the target builds and checks a path,
and the driver reads them to know what a divergence means.

A PathOk answer says that the target built and validated a chain. A target that declares `ReportsChain` sends the chain
it built: `has chain` is 1, and the chain is the indices, in the pool of the request, of its certificates from the leaf
to the anchor. A target reports the chain up to and including the first anchor it reaches; a target whose library
builds past an anchor (one that trusts a leaf in its store only after building the chain above it from the
intermediates, say) reports its chain up to the first anchor in it. The driver accepts a chain whose every index is
below `n`, whose first index is `leaf` and last is in `anchors`, whose indices between those are in `intermediates` (so
an anchor appears between the ends only if it is also offered as an intermediate), and in which no index occurs twice; a
chain of one index is a leaf that is itself an anchor. The driver also checks that the chain is sent exactly when
`ReportsChain` is declared. A target that does not declare it sends `has chain` 0. A rejection is a Reject (class Path,
or the class of the cause); the target's own message is the detail.

## 6. Id tables

Ids are fixed forever: an id is never changed or reused, and a retired variant keeps its id reserved. Zero is never
assigned. A new variant takes the next unused number and, because receivers reject unassigned ids, raises the protocol
version (section 7). The Rust tests pin every table.

### 6.1 Message types

| Id | Name      |
|----|-----------|
| 1  | HELLO     |
| 2  | HANDSHAKE |
| 3  | BATCH     |
| 4  | VERDICT   |
| 5  | BATCH_END |
| 6  | ERROR     |
| 7  | BYE       |

### 6.2 Operations

| Id | Name   | Meaning                                                              |
|----|--------|----------------------------------------------------------------------|
| 1  | Parse  | decode a certificate and report whether the stack accepts it         |
| 2  | Verify | check a certificate's signature against an issuer public key         |
| 3  | Path   | build a chain to a trust anchor and validate it (version 2)          |

### 6.3 Signature algorithms

A signature algorithm names the algorithm and the key the signer used, with its parameters fixed.

| Id | Name             | Meaning                         | Key sizes vary |
|----|------------------|---------------------------------|----------------|
| 1  | RsaPkcs1Sha1     | RSASSA-PKCS1-v1_5 with SHA-1    | yes            |
| 2  | RsaPkcs1Sha256   | RSASSA-PKCS1-v1_5 with SHA-256  | yes            |
| 3  | RsaPkcs1Sha384   | RSASSA-PKCS1-v1_5 with SHA-384  | yes            |
| 4  | RsaPkcs1Sha512   | RSASSA-PKCS1-v1_5 with SHA-512  | yes            |
| 5  | RsaPssSha1       | RSASSA-PSS with SHA-1           | yes            |
| 6  | RsaPssSha256     | RSASSA-PSS with SHA-256         | yes            |
| 7  | RsaPssSha384     | RSASSA-PSS with SHA-384         | yes            |
| 8  | RsaPssSha512     | RSASSA-PSS with SHA-512         | yes            |
| 9  | EcdsaP256Sha256  | ECDSA on P-256 with SHA-256     | no             |
| 10 | EcdsaP384Sha384  | ECDSA on P-384 with SHA-384     | no             |
| 11 | EcdsaP521Sha512  | ECDSA on P-521 with SHA-512     | no             |
| 12 | Ed25519          | Ed25519, pure mode              | no             |
| 13 | MlDsa44          | ML-DSA-44                       | no             |
| 14 | MlDsa65          | ML-DSA-65                       | no             |
| 15 | MlDsa87          | ML-DSA-87                       | no             |
| 16 | DsaSha256        | DSA with SHA-256                | yes            |

### 6.4 Fields

| Id | Name             |
|----|------------------|
| 1  | Serial           |
| 2  | Issuer           |
| 3  | Subject          |
| 4  | Validity         |
| 5  | Spki             |
| 6  | Extensions       |
| 7  | BasicConstraints |
| 8  | KeyUsage         |
| 9  | ExtKeyUsage      |
| 10 | SubjectAltName   |

### 6.5 Features

| Id | Name                         | Meaning                                                                                                           |
|----|------------------------------|-------------------------------------------------------------------------------------------------------------------|
| 1  | RejectsTrailingData          | the target, or its adapter, rejects bytes after the certificate; one that does not declare this accepts them      |
| 2  | PeerNameDns                  | the target checks a PeerName item of kind Dns                                                                     |
| 3  | PeerNameIp                   | the target checks a PeerName item of kind Ip                                                                      |
| 4  | PeerNameEmail                | the target checks a PeerName item of kind Email                                                                   |
| 5  | PurposeCheck                 | the target checks a Purpose item of kind ServerAuth, ClientAuth or Any                                            |
| 6  | PurposeOid                   | the target checks a Purpose item of kind Oid                                                                      |
| 7  | KeyUsageCheck                | the target checks keyCertSign in the keyUsage of every CA of the path                                             |
| 8  | MaxDepth                     | the target limits the depth of a path as the MaxDepth item asks                                                   |
| 9  | PolicyCheck                  | the target evaluates certificate policies as the Policy item asks                                                 |
| 10 | NameConstraintsDns           | the target enforces nameConstraints on dNSName names                                                              |
| 11 | NameConstraintsIp            | the target enforces nameConstraints on iPAddress names                                                            |
| 12 | NameConstraintsEmail         | the target enforces nameConstraints on rfc822Name names                                                           |
| 13 | NameConstraintsDn            | the target enforces nameConstraints on directoryName names                                                        |
| 14 | NameConstraintsUri           | the target enforces nameConstraints on uniformResourceIdentifier names                                            |
| 15 | ChecksAnchorValidity         | the target rejects a path whose anchor certificate is not valid at the validation time                            |
| 16 | ChecksAnchorBasicConstraints | the target rejects a path whose anchor certificate is not a CA (no basicConstraints with cA true)                 |
| 17 | AnchorOfferedAsIntermediate  | the target accepts a path that ends in an anchor whose index is also among the intermediates, and stops there     |
| 18 | CaCertAsAnchor               | the target accepts as an anchor a CA certificate that is not self-signed, without asking for its issuer           |
| 19 | BacktrackingPathBuilder      | the target tries other issuers when the first leads nowhere, so the order of the pool does not decide the verdict |
| 20 | ReportsChain                 | an accepted path request reports the chain the target built                                                       |
| 21 | AkidIssuerMatching           | the target takes as intermediates only certificates whose subject key identifier is the authorityKeyIdentifier    |
| 22 | PolicyExtensions             | the target never refuses a certificate for marking one of the four policy extensions critical (version 3)         |

Features 2 to 21 are in version 2 and later, and feature 22 in version 3 and later. Features 2 to 6, 8 and 9 gate the
items of a path request (5.7); the others describe how the target builds and checks a path, and the driver never
withholds a request because of them.

The name-constraint features (10 to 14) are per kind of name. A target that does not declare the feature of a kind MAY
reject a path whose nameConstraints have a subtree of that kind (fail closed) or MAY ignore those subtrees; certfuzz
treats both answers as expected from that target. The anchor-check features (15, 16) say what the target does with the
anchor certificate itself: a target that declares one rejects a path whose anchor breaks that rule, and from one that
does not, both answers are expected (many targets trust an anchor as given). `AnchorOfferedAsIntermediate` (17) is about
a certificate whose index is in both lists of a request; `CaCertAsAnchor` (18) about an anchor whose certificate is not
self-signed. `AkidIssuerMatching` (21) is about a certificate whose authorityKeyIdentifier names another key of its
issuer's name: a target that declares it does not take an intermediate that signed it, and one that matches by name
alone may. The feature says nothing of anchors: a target that declares it may match an anchor by the
authorityKeyIdentifier too, or by name and signature alone. `KeyUsageCheck` (7) is about the CAs of a path only: whether
a target checks the leaf's keyUsage against the purpose (digitalSignature for server authentication, say) is not
declared, and both answers are expected. `PolicyExtensions` (22) is about a certificate that marks one of the four
policy extensions critical: RFC 5280 4.2 has a validator reject a critical extension it does not recognise, so a target
that does not declare the feature MAY reject such a certificate, and certfuzz treats that reject as expected from it in
the parse and verify differential (a target that declares it never refuses for that and has no such excuse). It gates
nothing.

### 6.6 Reject classes

| Id | Name      | Meaning                                         |
|----|-----------|-------------------------------------------------|
| 1  | Encoding  | malformed DER or a violated encoding rule       |
| 2  | Structure | a missing or misplaced element                  |
| 3  | Policy    | a policy rule of the stack                      |
| 4  | Signature | the signature did not verify                    |
| 5  | Algorithm | an unknown or disallowed algorithm              |
| 6  | Time      | a time or validity error                        |
| 7  | Usage     | a key usage or extended key usage error         |
| 8  | Name      | a name error                                    |
| 9  | Other     | anything else                                   |
| 10 | Path      | no path to an anchor, or a rule of path validation (basic constraints, length, name constraints, policies) that is not a time, usage, name or signature error (version 2) |

### 6.7 Verdict kinds

| Id | Name        |
|----|-------------|
| 1  | Parsed      |
| 2  | Verified    |
| 3  | Reject      |
| 4  | Unsupported |
| 5  | PathOk      |

### 6.8 Provenance

| Id | Name      |
|----|-----------|
| 1  | Original  |
| 2  | Reencoded |

### 6.9 Purposes

| Id | Name       | Meaning                                                       |
|----|------------|---------------------------------------------------------------|
| 1  | ServerAuth | TLS server authentication                                     |
| 2  | ClientAuth | TLS client authentication                                     |
| 3  | Any        | any purpose: no extended key usage restriction                |
| 4  | Oid        | another purpose, as OID content octets                        |

### 6.10 Peer name kinds

| Id | Name  |
|----|-------|
| 1  | Dns   |
| 2  | Ip    |
| 3  | Email |

### 6.11 Context items

| Id | Name     |
|----|----------|
| 1  | Purpose  |
| 2  | PeerName |
| 3  | MaxDepth |
| 4  | Policy   |

## 7. Versioning

The protocol has one version number, the `u16` in the preamble and the HELLO (3 here), and no minor version. A driver
implements a range of versions from MIN_SUPPORTED to CURRENT; they are 1 to 3 in this document, and CURRENT is the
version the driver announces. A worker implements one or more versions and answers with one, the newest not above the
driver's (section 2); the driver speaks the worker's version if it is in its range and otherwise reports the worker and
does not use it. Any change to this document that an implementation of the previous version could not handle raises
CURRENT: a new message type, a new id in a table, a new item or trailing octets in a payload, a changed layout or limit
range. Because decoders reject trailing octets and unassigned ids, no extension is invisible to an old peer, and none is
attempted: an extension is a new protocol version. A driver raises MIN_SUPPORTED when it drops a version.

Version 2 added the path operation: op 3 and its request (5.3), the verdict kind PathOk (5.4), the reject class Path,
the features 2 to 21, and the tables 6.9 to 6.11. Version 1 has none of them. A driver that speaks version 1 with a
worker (the worker's preamble says 1) MUST NOT send a Path request, MUST refuse a HANDSHAKE that declares the path
operation or a feature other than RejectsTrailingData, and MUST treat as a protocol violation a VERDICT that uses what
version 2 added (the kind PathOk, the reject class Path, or an Unsupported whose op is Path or whose feature is not
RejectsTrailingData), since a worker of version 1 cannot know what they mean. The decoders of this document are the same
for both versions, so the refusal is a check of the driver and not of the codec; a worker of version 1 that is run
against a driver of version 2 sees no new id or message. A worker that implements version 2 only stops at a driver whose
preamble says 1.

Version 3 added the feature PolicyExtensions (22) and nothing else. A driver that speaks version 2 with a worker MUST
refuse a HANDSHAKE that declares it, since a worker of version 2 cannot know what it means; a worker of version 2 that
does not declare it is served as before, and so is one of version 1 (which can declare no feature but
RejectsTrailingData).

The serve mode planned for a later milestone (certfuzz serving cases to other tools) is not this protocol: it has its
own magic and its own version line, and the versions of the two are unrelated.

The contract version of the HANDSHAKE (5.2) is independent: it changes when the meaning of a declaration or a verdict
changes, without a change of the byte layout.

## 8. Worked examples

All frames below use `max_frame` 65536 and `max_batch` 64. Octets are in hexadecimal; spaces only separate fields.

Preamble: `43465a31 0300`.

HELLO (version 3, limits 65536 and 64):

```
0a000000 01  0300 00000100 40000000
```

HANDSHAKE (contract 1; name "demo", version "1.0", build "x"; ops Parse and Verify; Verify with Ed25519 of any key
size and with RsaPkcs1Sha256 for 2048 to 4096 bits; fields Serial and SubjectAltName; feature RejectsTrailingData):

```
33000000 02
01000000
04000000 64656d6f   03000000 312e30   01000000 78
0200 01 02
0200  02 02 01 00080000 00100000   02 0c 00
0200 01 0a
0100 01
```

BATCH with a Parse of `30 00` and a Verify of cert `30` against issuer SPKI `30 00`:

```
17000000 03  02000000
01 02000000 3000
02 01000000 30  02000000 3000
```

HANDSHAKE of a worker that declares the path operation (contract 1; name "p", version "2", empty build; ops Path; Path
with Ed25519; no fields; features PeerNameDns and ReportsChain):

```
20000000 02
01000000
01000000 70   01000000 32   00000000
0100 03
0100  03 0c 00
0000
0200 02 14
```

BATCH with one Path request: a pool of three certificates `30 00`, `30` and the empty string; the leaf is certificate 1;
the intermediates are 2 and 0; the anchor is 0; time 1000; the context asks for the purpose with the OID `2b 06`, the
peer name DNS `a.b`, a depth of 3 and the policy inputs of explicit and inhibit mapping with the initial set `{55 1d}`:

```
65000000 03  01000000
03                                                    op Path
03000000  02000000 3000  01000000 30  00000000        the pool: three certificates
01000000                                              leaf 1
02000000  02000000 00000000                           intermediates 2, 0
01000000  00000000                                    anchors 0
e803000000000000                                      time 1000
29000000                                              the context: 41 octets of items
  01 03000000 04 2b06                                 Purpose: Oid 2b 06
  02 04000000 01 612e62                               PeerName: Dns "a.b"
  03 01000000 03                                      MaxDepth 3
  04 0d000000 01 00 01 01000000 02000000 551d         Policy: explicit, not inhibit any, inhibit mapping, {55 1d}
```

BATCH with the smallest Path request: one certificate `30`, leaf 0, no intermediates, no anchors, time -1, no items:

```
26000000 03  01000000  03  01000000 01000000 30  00000000  00000000 00000000  ffffffffffffffff  00000000
```

VERDICT, request 1, PathOk, with the chain 1, 2, 0 (a target that declares ReportsChain):

```
16000000 04  01000000  05  01  03000000 01000000 02000000 00000000
```

VERDICT, request 0, PathOk, with no chain (a target that does not declare ReportsChain): `06000000 04 00000000 05 00`.

VERDICT, request 3, Unsupported: Verify with RsaPkcs1Sha256 at 1024 bits and RejectsTrailingData:

```
0d000000 04  03000000  04  02 07 02 00040000 01
```

VERDICT, request 2, Reject with class Encoding and detail "bad":

```
0d000000 04  02000000  03  01 03000000 626164
```

VERDICT, request 0, Verified: `05000000 04 00000000 02`. BATCH_END: `00000000 05`. ERROR "oops": `04000000 06 6f6f7073`.
BYE: `00000000 07`.

VERDICT, request 1, Parsed, with every field:

```
93000000 04  01000000  01
01 02000000 0102                                         Serial 01 02
02 03000000 01 3000                                      Issuer, Original, 30 00
03 04000000 02 300105                                    Subject, Reencoded, 30 01 05
04 19000000  01 e803000000000000 03000000 170130         notBefore: tlv 17 01 30, unix 1000
             00 fbffffffffffffff                         notAfter: no tlv, unix -5
05 05000000 3003010203                                   Spki
06 12000000  01000000  03000000 551d13  01  02000000 3000      one extension, critical
07 08000000  01 01 01 01000000 00                        present, cA true, pathLen 00
08 03000000  01 05a0                                     present, unused bits 5, bits a0
09 0b000000  01 01000000 02000000 2b06                   present, one OID 2b 06
0a 0d000000  01 01000000 02 03000000 612e62              present, one name: dNSName "a.b"
```

## 9. Implementing a worker

The driver starts a worker as a command of its configuration, with that command's own arguments. When a crash of the
worker must not dump core, the driver appends the argument `--no-core-dumps`, after the others. A worker MUST accept
that argument wherever it appears, and when it is given, MUST make itself unable to dump core before it reads the
driver's preamble: on Linux with `prctl(PR_SET_DUMPABLE, 0)`. The driver also sets the worker's `RLIMIT_CORE` to 0, but
that is not enough: where the kernel's `core_pattern` pipes to a helper (systemd-coredump, for one), the kernel hands
the helper the core whatever `RLIMIT_CORE` says, and the worker's output closes only once the helper has read it, which
delays the driver's view of the crash by a tenth of a second or more per dump. A worker that does not recognise an
argument of its own command line may ignore it.

A worker whose runtime gives it no way to make itself not dumpable (a JVM without native code cannot call `prctl`)
MUST instead refuse `--no-core-dumps` unless its runtime is configured not to dump core, and it MUST check that before
it reads the driver's preamble: it sends ERROR after its own preamble and stops. For a JVM, the configuration is the
option `-XX:-CreateCoredumpOnCrash`, which the worker reads back from the running JVM; whoever starts the worker with
`--no-core-dumps` passes that option too. Such a configuration covers the crashes the runtime handles (a fatal error
of the JVM); a native library that aborts outside them may still dump core, through a `core_pattern` pipe even under
an `RLIMIT_CORE` of 0.

A runtime may write to standard output on its own: a JVM writes the header of its fatal-error report to descriptor 1
whatever its options. A worker on such a runtime moves every other writer away from standard output (a JVM worker
writes its frames to descriptor 1 directly and points `System.out` at standard error). What the runtime still writes
there is, for the driver, octets that are not a frame: a protocol violation of the request being answered, not a
crash.

A worker is a loop: write the preamble (the newest version you implement that is not above the driver's, which you know
only after reading its preamble; with one version, write yours at once; a worker that implements 3 only stops at a
driver of 2 or less); read and check the driver's preamble; read the
HELLO; write the HANDSHAKE; then read a frame and answer it until BYE or end of input. Keep one buffer of `max_frame`
octets at most and read frames into it. Read the 5-octet header first and compare the length with `max_frame` before
touching the payload. Use the bytes of a request in place; they stay valid until the next read. Build each VERDICT in a
buffer, check it against `max_frame`, and write it with a single write. Flush standard output after BATCH_END and after
any ERROR. After a fatal error send ERROR once and exit; do not try to resynchronise a stream.

Standard error is the worker's own, and the driver keeps the end of it for crash reports and reads it to tell a crash
from running out of memory. Standard output and standard error are two pipes, so the order in which the driver reads
them says nothing of the order the worker wrote them in. To tell which request wrote what, a worker of version 2 SHOULD
write the 10 octets `00 63 65 72 74 66 75 7a 7a 00` (NUL, `certfuzz`, NUL) to standard error immediately before it
writes each frame (HANDSHAKE, VERDICT, BATCH_END, ERROR), after flushing whatever it or its library has buffered for
standard output and standard error. Everything on standard error before the marker of a frame was then written before
that frame, and the driver attributes what follows the marker of a request's preceding frame to that request. The driver
removes the markers from what it reports. A worker that writes no marker by its HANDSHAKE is served without them, and
its standard error is attributed by when the driver read it, which is a guess.

A minimal worker, as a checklist (each item is stated above; the section number says where):

1. On start, if `--no-core-dumps` is among the arguments (anywhere), make the process not dumpable before reading
   anything: `prctl(PR_SET_DUMPABLE, 0)` on Linux. In Go that is
   `syscall.RawSyscall(syscall.SYS_PRCTL, 4, 0, 0)` (`PR_SET_DUMPABLE` is 4); a runtime that cannot do it refuses the
   argument as described above.
2. Write the 6-octet preamble `43 46 5a 31` and the version, u16 (3 here); then read the driver's preamble and stop if
   its magic differs (section 2).
3. Read the HELLO: the 5-octet header (payload length 10, type 1) and the payload, the version u16, `max_frame` u32 and
   `max_batch` u32, 15 octets in all (section 5.1). Stop with ERROR if the version is not the one you announced.
4. Write the HANDSHAKE with your capabilities and a `build` string (section 5.2). Pick a `name` that matches
   `[a-z0-9][a-z0-9._-]*`: the runner registers the worker as `--worker NAME=PATH` with that same name.
5. Before every frame you write (HANDSHAKE, VERDICT, BATCH_END, ERROR), flush your own output and write the 10-octet
   marker above to standard error.
6. Read each frame header, check its length against `max_frame` before reading the payload, and answer a BATCH with one
   VERDICT per request, in order, and then BATCH_END (5.0); flush standard output after BATCH_END and any ERROR. Exit
   on BYE or end of input.

