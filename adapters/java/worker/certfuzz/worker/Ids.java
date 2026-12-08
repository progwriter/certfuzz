// SPDX-License-Identifier: Apache-2.0
package certfuzz.worker;

/**
 * The wire ids of spec/adapter-protocol.md section 6. Ids are fixed forever and zero is never assigned.
 * crates/certfuzz/tests/java_worker.rs checks every table against the Rust codec through {@link #main}.
 */
public final class Ids {
    private Ids() {}

    /** The protocol version this worker implements (it implements no other). */
    public static final int PROTOCOL_VERSION = 3;
    /** The version of the adapter contract that a handshake declares. */
    public static final int CONTRACT_VERSION = 1;

    /** Written to standard error before each frame (spec section 9): NUL "certfuzz" NUL. */
    static final byte[] STDERR_MARKER = {0, 'c', 'e', 'r', 't', 'f', 'u', 'z', 'z', 0};

    // Message types (6.1).
    static final int MSG_HELLO = 1;
    static final int MSG_HANDSHAKE = 2;
    static final int MSG_BATCH = 3;
    static final int MSG_VERDICT = 4;
    static final int MSG_BATCH_END = 5;
    static final int MSG_ERROR = 6;
    static final int MSG_BYE = 7;

    // Verdict kinds (6.7).
    static final int KIND_PARSED = 1;
    static final int KIND_VERIFIED = 2;
    static final int KIND_REJECT = 3;
    static final int KIND_UNSUPPORTED = 4;
    static final int KIND_PATH_OK = 5;

    // Context items (6.11).
    static final int ITEM_PURPOSE = 1;
    static final int ITEM_PEER_NAME = 2;
    static final int ITEM_MAX_DEPTH = 3;
    static final int ITEM_POLICY = 4;

    /** Operations (6.2). */
    public enum Op {
        /** Decode a certificate. */
        PARSE(1),
        /** Check a certificate's signature against an issuer public key. */
        VERIFY(2),
        /** Build a chain to a trust anchor and validate it. */
        PATH(3);

        /** The wire id. */
        public final int id;

        Op(int id) {
            this.id = id;
        }
    }

    /** Signature algorithms (6.3). */
    public enum SigAlg {
        /** RSASSA-PKCS1-v1_5 with SHA-1. */
        RSA_PKCS1_SHA1(1),
        /** RSASSA-PKCS1-v1_5 with SHA-256. */
        RSA_PKCS1_SHA256(2),
        /** RSASSA-PKCS1-v1_5 with SHA-384. */
        RSA_PKCS1_SHA384(3),
        /** RSASSA-PKCS1-v1_5 with SHA-512. */
        RSA_PKCS1_SHA512(4),
        /** RSASSA-PSS with SHA-1. */
        RSA_PSS_SHA1(5),
        /** RSASSA-PSS with SHA-256. */
        RSA_PSS_SHA256(6),
        /** RSASSA-PSS with SHA-384. */
        RSA_PSS_SHA384(7),
        /** RSASSA-PSS with SHA-512. */
        RSA_PSS_SHA512(8),
        /** ECDSA on P-256 with SHA-256. */
        ECDSA_P256_SHA256(9),
        /** ECDSA on P-384 with SHA-384. */
        ECDSA_P384_SHA384(10),
        /** ECDSA on P-521 with SHA-512. */
        ECDSA_P521_SHA512(11),
        /** Ed25519, pure mode. */
        ED25519(12),
        /** ML-DSA-44. */
        ML_DSA_44(13),
        /** ML-DSA-65. */
        ML_DSA_65(14),
        /** ML-DSA-87. */
        ML_DSA_87(15),
        /** DSA with SHA-256. */
        DSA_SHA256(16);

        /** The wire id. */
        public final int id;

        SigAlg(int id) {
            this.id = id;
        }
    }

    /** Fields of the field view (6.4). */
    public enum Field {
        /** The serial number. */
        SERIAL(1),
        /** The issuer name. */
        ISSUER(2),
        /** The subject name. */
        SUBJECT(3),
        /** The validity. */
        VALIDITY(4),
        /** The SubjectPublicKeyInfo. */
        SPKI(5),
        /** The raw extension list. */
        EXTENSIONS(6),
        /** basicConstraints. */
        BASIC_CONSTRAINTS(7),
        /** keyUsage. */
        KEY_USAGE(8),
        /** extKeyUsage. */
        EXT_KEY_USAGE(9),
        /** subjectAltName. */
        SUBJECT_ALT_NAME(10);

        /** The wire id. */
        public final int id;

        Field(int id) {
            this.id = id;
        }
    }

    /** Features (6.5). */
    public enum Feature {
        /** Rejects bytes after the certificate. */
        REJECTS_TRAILING_DATA(1),
        /** Checks a PeerName of kind Dns. */
        PEER_NAME_DNS(2),
        /** Checks a PeerName of kind Ip. */
        PEER_NAME_IP(3),
        /** Checks a PeerName of kind Email. */
        PEER_NAME_EMAIL(4),
        /** Checks a Purpose of kind ServerAuth, ClientAuth or Any. */
        PURPOSE_CHECK(5),
        /** Checks a Purpose of kind Oid. */
        PURPOSE_OID(6),
        /** Checks keyCertSign in the keyUsage of every CA of the path. */
        KEY_USAGE_CHECK(7),
        /** Limits the depth of a path. */
        MAX_DEPTH(8),
        /** Evaluates certificate policies. */
        POLICY_CHECK(9),
        /** Enforces nameConstraints on dNSName names. */
        NAME_CONSTRAINTS_DNS(10),
        /** Enforces nameConstraints on iPAddress names. */
        NAME_CONSTRAINTS_IP(11),
        /** Enforces nameConstraints on rfc822Name names. */
        NAME_CONSTRAINTS_EMAIL(12),
        /** Enforces nameConstraints on directoryName names. */
        NAME_CONSTRAINTS_DN(13),
        /** Enforces nameConstraints on uniformResourceIdentifier names. */
        NAME_CONSTRAINTS_URI(14),
        /** Rejects an anchor that is not valid at the validation time. */
        CHECKS_ANCHOR_VALIDITY(15),
        /** Rejects an anchor that is not a CA. */
        CHECKS_ANCHOR_BASIC_CONSTRAINTS(16),
        /** Stops at an anchor that is also offered as an intermediate. */
        ANCHOR_OFFERED_AS_INTERMEDIATE(17),
        /** Accepts a CA certificate that is not self-signed as an anchor. */
        CA_CERT_AS_ANCHOR(18),
        /** Tries other issuers when the first leads nowhere. */
        BACKTRACKING_PATH_BUILDER(19),
        /** Reports the chain it built. */
        REPORTS_CHAIN(20),
        /** Takes as intermediates only certificates whose subject key identifier is the authorityKeyIdentifier. */
        AKID_ISSUER_MATCHING(21),
        /**
         * Never refuses a certificate for marking certificatePolicies, policyMappings, policyConstraints or
         * inhibitAnyPolicy critical (protocol version 3 and later).
         */
        POLICY_EXTENSIONS(22);

        /** The wire id. */
        public final int id;

        Feature(int id) {
            this.id = id;
        }
    }

    /** Reject classes (6.6), for grouping only. */
    public enum RejectClass {
        /** Malformed DER or a violated encoding rule. */
        ENCODING(1),
        /** A missing or misplaced element. */
        STRUCTURE(2),
        /** A policy rule of the stack. */
        POLICY(3),
        /** The signature did not verify. */
        SIGNATURE(4),
        /** An unknown or disallowed algorithm. */
        ALGORITHM(5),
        /** A time or validity error. */
        TIME(6),
        /** A key usage or extended key usage error. */
        USAGE(7),
        /** A name error. */
        NAME(8),
        /** Anything else. */
        OTHER(9),
        /** No path to an anchor, or a rule of path validation. */
        PATH(10);

        /** The wire id. */
        public final int id;

        RejectClass(int id) {
            this.id = id;
        }
    }

    /** Where the bytes of a name come from (6.8). */
    public enum Provenance {
        /** Sliced from the input. */
        ORIGINAL(1),
        /** Decoded and encoded again by the stack or the adapter. */
        REENCODED(2);

        /** The wire id. */
        public final int id;

        Provenance(int id) {
            this.id = id;
        }
    }

    /** Purposes (6.9). */
    public enum PurposeKind {
        /** TLS server authentication. */
        SERVER_AUTH(1),
        /** TLS client authentication. */
        CLIENT_AUTH(2),
        /** Any purpose. */
        ANY(3),
        /** Another purpose, as OID content octets. */
        OID(4);

        /** The wire id. */
        public final int id;

        PurposeKind(int id) {
            this.id = id;
        }
    }

    /** Peer name kinds (6.10). */
    public enum PeerKind {
        /** A DNS name. */
        DNS(1),
        /** An IP address. */
        IP(2),
        /** An email address. */
        EMAIL(3);

        /** The wire id. */
        public final int id;

        PeerKind(int id) {
            this.id = id;
        }
    }

    /** The constant of {@code values} whose id is {@code id}, or null for an unassigned id. */
    static <E extends Enum<E>> E byId(E[] values, java.util.function.ToIntFunction<E> idOf, int id) {
        for (E e : values) {
            if (idOf.applyAsInt(e) == id) {
                return e;
            }
        }
        return null;
    }

    /**
     * Prints every table as lines {@code <table> <Name> <id>}, names in the spec's CamelCase, for the test that
     * compares them with the Rust tables.
     *
     * @param args ignored
     */
    public static void main(String[] args) {
        StringBuilder out = new StringBuilder();
        table(out, "op", Op.values(), e -> e.id);
        table(out, "sig_alg", SigAlg.values(), e -> e.id);
        table(out, "field", Field.values(), e -> e.id);
        table(out, "feature", Feature.values(), e -> e.id);
        table(out, "reject_class", RejectClass.values(), e -> e.id);
        table(out, "provenance", Provenance.values(), e -> e.id);
        table(out, "purpose", PurposeKind.values(), e -> e.id);
        table(out, "peer_kind", PeerKind.values(), e -> e.id);
        String[] msgs = {"Hello", "Handshake", "Batch", "Verdict", "BatchEnd", "Error", "Bye"};
        int[] msgIds = {MSG_HELLO, MSG_HANDSHAKE, MSG_BATCH, MSG_VERDICT, MSG_BATCH_END, MSG_ERROR, MSG_BYE};
        for (int i = 0; i < msgs.length; i++) {
            out.append("msg_type ").append(msgs[i]).append(' ').append(msgIds[i]).append('\n');
        }
        String[] kinds = {"Parsed", "Verified", "Reject", "Unsupported", "PathOk"};
        int[] kindIds = {KIND_PARSED, KIND_VERIFIED, KIND_REJECT, KIND_UNSUPPORTED, KIND_PATH_OK};
        for (int i = 0; i < kinds.length; i++) {
            out.append("verdict_kind ").append(kinds[i]).append(' ').append(kindIds[i]).append('\n');
        }
        String[] items = {"Purpose", "PeerName", "MaxDepth", "Policy"};
        int[] itemIds = {ITEM_PURPOSE, ITEM_PEER_NAME, ITEM_MAX_DEPTH, ITEM_POLICY};
        for (int i = 0; i < items.length; i++) {
            out.append("context_item ").append(items[i]).append(' ').append(itemIds[i]).append('\n');
        }
        out.append("protocol_version ").append(PROTOCOL_VERSION).append('\n');
        out.append("contract_version ").append(CONTRACT_VERSION).append('\n');
        out.append("stderr_marker");
        for (byte b : STDERR_MARKER) {
            out.append(' ').append(b);
        }
        out.append('\n');
        System.out.print(out);
    }

    private static <E extends Enum<E>> void table(
            StringBuilder out, String name, E[] values, java.util.function.ToIntFunction<E> idOf) {
        for (E e : values) {
            out.append(name).append(' ').append(camel(e.name())).append(' ').append(idOf.applyAsInt(e)).append('\n');
        }
    }

    /** {@code RSA_PKCS1_SHA256} as {@code RsaPkcs1Sha256}. */
    private static String camel(String screaming) {
        StringBuilder s = new StringBuilder();
        for (String word : screaming.split("_")) {
            s.append(word.charAt(0)).append(word.substring(1).toLowerCase(java.util.Locale.ROOT));
        }
        return s.toString();
    }
}
