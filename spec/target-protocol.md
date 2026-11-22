# certfuzz target protocol

Status: version 1. This document is normative. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

The protocol connects the certfuzz host to a worker: a separate process that wraps one X.509 stack (a C library behind a
shim, a Go or Java program, a Rust adapter) and answers requests to parse a certificate or to verify its signature. The
host and the worker exchange binary frames over two byte streams: the worker's standard input (host to worker) and
standard output (worker to host). The worker MUST NOT write anything but frames to standard output; standard error is
free text for humans.

The Rust implementation is `certfuzz_target::codec`. Where this text and the code disagree, this text is right and the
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
   strictly ascending where this document requires it, a general name tag above 30.

Consequently every message has exactly one encoding: a decoder accepts a byte string if and only if the encoder would
produce it from the decoded message. Implementations SHOULD test this by decoding and re-encoding mutated messages.

A decoder MUST NOT panic, abort or read outside its input, whatever the input.

## 2. The stream

Each side begins its output stream with the 6-octet preamble

```
offset  size  field
0       4     magic: the ASCII octets "CFZ1" (43 46 5a 31)
4       2     protocol version, u16 (this document: 1)
```

The host writes its preamble at once; its version is the newest it implements. The worker answers with the version it
will speak: the newest it implements that is not above the host's. A worker that implements one version writes its
preamble at once as well; a worker that implements several MUST read the host's preamble first, since the version it
announces depends on it (section 9). Neither side waits for anything else before it writes. A side that reads a
preamble whose magic differs MUST stop. A worker that implements no version up to the host's MUST stop. A host that
implements no version equal to the worker's (section 7) MUST stop. Either MAY first send an ERROR frame after its own
preamble. The host sends its HELLO only after it has read the worker's preamble, and the session is in the version of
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
message into `max_frame` (for example a VERDICT with a very large field view) MUST send ERROR instead, or, for the host,
split the work into smaller batches.

The host chooses `max_frame` at least as large as its largest request and the largest verdict it expects: a request
that does not fit is not sent (the host reports it), and a worker whose verdict does not fit sends ERROR. For scale, a
self-signed ML-DSA-87 certificate is 7.6 KB and a Verify request with its issuer SPKI about 10 KB; the minimum of 64 KiB
leaves room for large field views. The upper bound keeps what one frame costs a peer finite: a decoder allocates several
times the payload (the buffer that holds it, and the decoded message, in which each small item takes more memory than
its encoding does; 6 to 8 times is the worst case), so a receiver that honours `max_frame` of 2^26 may use some 512 MiB.

The first frame the worker receives MUST be a HELLO, whose payload is exactly 10 octets; the worker SHOULD check that
before reading any more.

## 5. Messages

Direction: H is the host, W the worker. The payload of BATCH_END and BYE is empty.

| Id | Name      | Direction | Payload                                          |
|----|-----------|-----------|--------------------------------------------------|
| 1  | HELLO     | H to W    | version, limits (5.1)                            |
| 2  | HANDSHAKE | W to H    | the target's declaration (5.2)                   |
| 3  | BATCH     | H to W    | requests (5.3)                                   |
| 4  | VERDICT   | W to H    | the answer to one request (5.4)                  |
| 5  | BATCH_END | W to H    | empty                                            |
| 6  | ERROR     | either    | UTF-8 text, the whole payload (not length-prefixed) |
| 7  | BYE       | H to W    | empty                                            |

### 5.0 The session

1. Both sides send their preamble (section 2).
2. The host sends HELLO. The worker answers with HANDSHAKE, once, as the first frame it sends; it MAY send ERROR
   instead, as its first frame, if it cannot start (for example, the HELLO is invalid).
3. The host sends BATCH. The worker answers with exactly one VERDICT per request, in request order, whose `index` is the
   position of the request in the batch (0 for the first), and then BATCH_END. The host sends the next BATCH only after
   BATCH_END. A BATCH may be empty (the worker answers BATCH_END alone).
4. The host sends BYE. The worker exits with status 0 without answering. The worker MUST treat end of input like BYE
   when it comes between two frames; end of input inside a frame (a cut header or payload) is an invalid frame (item 5).
5. ERROR ends the session: after sending or receiving it a side stops reading and closes its end. A side that
   receives an invalid frame, or an unexpected type for the state of the session (a second HELLO, a BATCH before the
   HELLO, a VERDICT from the host), SHOULD send ERROR if it is the worker, and MUST stop. A worker that dies without an
   ERROR is, for the host, a crash.
6. The text of an ERROR is a `str` like any other: the sender MUST send valid UTF-8 (a worker whose message is not
   converts it as for a Reject detail, section 5.4) and a receiver MUST reject a frame whose text is not.

The host checks the worker's answers: the HANDSHAKE (the contract version of 5.2, and the consistency of the
capabilities), the index and number of VERDICTs, and that a VERDICT kind fits the request: a request for `Parse`
is answered by Parsed, Reject or Unsupported; for `Verify`, by Verified, Reject or Unsupported. A violation is a defect
of the target, not of the protocol, and is reported as such.

### 5.1 HELLO

```
u16  protocol version      MUST equal the version in the worker's preamble
u32  max_frame
u32  max_batch
```

The worker MUST stop with ERROR if the version is not the one its preamble announced or the limits are out of range.

### 5.2 HANDSHAKE

```
u32   contract version     the version of the target contract (1)
str   name                 the stack under test, e.g. "AWS-LC"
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

The contract version is not the protocol version: it versions the meaning of the declarations and of the verdicts (what
a field view means, what a capability gates). The host refuses a worker whose contract version it does not implement.

`ops` are the operations the target performs. Each `sig_algs` entry declares an algorithm the target verifies; only
`Verify` entries are meaningful. `min_bits` and `max_bits` give, inclusive, the key sizes in bits the target accepts
(the RSA modulus or the DSA `p`) and are present only for algorithms whose key size varies (RSA and DSA). A `min_bits`
is the smallest key size for which the target verifies a valid signature, not a policy minimum below which it would
reject a key: a signature does not fit in a smaller modulus, so for the keys that a host can make the two coincide, and
a target that accepts keys smaller than that declares the size at which signatures begin to fit. `fields` are
the fields of table 6.4 that the target reports completely and exactly in every accepted parse; `features` are the
behaviours it declares. The host validates the semantics (an entry for an operation that is not in `ops`, an entry for
`Parse`, sizes on an algorithm of fixed size, `min_bits > max_bits`) and refuses an inconsistent declaration; the codec
does not.

### 5.3 BATCH

```
u32  count                 at most max_batch, and at most (payload octets left) / 5
count requests, each:
  u8  op                   id, table 6.2
  Parse (op 1):   bytes der            the certificate, possibly followed by garbage
  Verify (op 2):  bytes cert           the certificate DER
                  bytes issuer_spki    the issuer's full SubjectPublicKeyInfo TLV
```

The host never sends a request outside the target's declaration. A worker that nevertheless gets one answers
Unsupported.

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

Parsed and Verified are the "accept" answers of `Parse` and `Verify`. A Reject's `detail` is the stack's own message or
error name; it is kept verbatim, so a worker whose library produces text that is not UTF-8 MUST convert it (for example
by replacing invalid octets with U+FFFD). A rejection that the adapter itself makes, not the library (it cannot find a
part of the input that the library decoded, say), has a detail that starts with `shim:`, and the host marks it in the
report. The class is for grouping only: two stacks that reject with different classes do not diverge.

### 5.5 The field view

The rest of a Parsed payload is a sequence of items, until the payload ends:

```
u8     field id            table 6.4; items are in strictly ascending id order, so each field occurs at most once
bytes  value               the encoding of the field, below; it MUST be consumed exactly
```

A field that is not reported has no item. A target reports a field only if it declared it in the HANDSHAKE, and then in
every Parsed verdict; the host checks both. The values below describe what a field contains; where an octet string is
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

| Id | Name                | Meaning                                                                                 |
|----|---------------------|-----------------------------------------------------------------------------------------|
| 1  | RejectsTrailingData | the target, or its adapter, rejects bytes after the certificate; one that does not declare this accepts them |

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

### 6.7 Verdict kinds

| Id | Name        |
|----|-------------|
| 1  | Parsed      |
| 2  | Verified    |
| 3  | Reject      |
| 4  | Unsupported |

### 6.8 Provenance

| Id | Name      |
|----|-----------|
| 1  | Original  |
| 2  | Reencoded |

## 7. Versioning

The protocol has one version number, the `u16` in the preamble and the HELLO (1 here), and no minor version. A host
implements a range of versions from MIN_SUPPORTED to CURRENT; both are 1 in this document, and CURRENT is the version
the host announces. A worker implements one or more versions and answers with one, the newest not above the host's
(section 2); the host speaks the worker's version if it is in its range and otherwise reports the worker and does not
use it. Any change to this document that an implementation of the previous version could not handle raises CURRENT: a
new message type, a new id in a table, a new item or trailing octets in a payload, a changed layout or limit range.
Because decoders reject trailing octets and unassigned ids, no extension is invisible to an old peer, and none is
attempted: an extension is a new protocol version. A host raises MIN_SUPPORTED when it drops a version.

The serve mode planned for a later milestone (certfuzz serving cases to other tools) is not this protocol: it has its
own magic and its own version line, and the versions of the two are unrelated.

The contract version of the HANDSHAKE (5.2) is independent: it changes when the meaning of a declaration or a verdict
changes, without a change of the byte layout.

## 8. Worked examples

All frames below use `max_frame` 65536 and `max_batch` 64. Octets are in hexadecimal; spaces only separate fields.

Preamble: `43465a31 0100`.

HELLO (version 1, limits 65536 and 64):

```
0a000000 01  0100 00000100 40000000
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

A worker is a loop: write the preamble (the newest version you implement that is not above the host's, which you know
only after reading its preamble; with one version, write yours at once); read and check the host's preamble; read the
HELLO; write the HANDSHAKE; then read a frame and answer it until BYE or end of input. Keep one buffer of `max_frame`
octets at most and read frames into it. Read the 5-octet header first and compare the length with `max_frame` before
touching the payload. Use the bytes of a request in place; they stay valid until the next read. Build each VERDICT in a
buffer, check it against `max_frame`, and write it with a single write. Flush standard output after BATCH_END and after
any ERROR. After a fatal error send ERROR once and exit; do not try to resynchronise a stream.
