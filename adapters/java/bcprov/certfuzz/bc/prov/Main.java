// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc.prov;

import certfuzz.bc.Bc;
import certfuzz.bc.Flavour;
import certfuzz.worker.Handshake.SigAlgEntry;
import certfuzz.worker.Ids.Feature;
import certfuzz.worker.Ids.Op;
import certfuzz.worker.Ids.SigAlg;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * The {@code bcprov} target: bcprov, bcutil and bcpkix-jdk18on 1.87 with the provider {@code BC}, which has no
 * approved-only mode.
 *
 * <p>The RSA minima are the smallest moduli each signature fits in (PKCS#1 v1.5: the DigestInfo and 11 octets; PSS:
 * the digest, a salt as long, and 2 octets), as for the C shims: the verify path has no minimum of its own. The
 * maximum is {@code org.bouncycastle.rsa.max_size}, 16384 by default ({@code RSAKeyParameters}). DSA is the 2048-bit p
 * of the only DSA key certfuzz has. All of it is pinned by {@code adapters/rust/runner/tests/java_targets.rs}.
 */
public final class Main {
    private Main() {}

    private static final long RSA_MAX = 16384;

    static final List<SigAlgEntry> SIG_ALGS = List.of(
            rsa(SigAlg.RSA_PKCS1_SHA1, 361),
            rsa(SigAlg.RSA_PKCS1_SHA256, 489),
            rsa(SigAlg.RSA_PKCS1_SHA384, 617),
            rsa(SigAlg.RSA_PKCS1_SHA512, 745),
            rsa(SigAlg.RSA_PSS_SHA1, 330),
            rsa(SigAlg.RSA_PSS_SHA256, 522),
            rsa(SigAlg.RSA_PSS_SHA384, 778),
            rsa(SigAlg.RSA_PSS_SHA512, 1034),
            any(SigAlg.ECDSA_P256_SHA256),
            any(SigAlg.ECDSA_P384_SHA384),
            any(SigAlg.ECDSA_P521_SHA512),
            any(SigAlg.ED25519),
            any(SigAlg.ML_DSA_44),
            any(SigAlg.ML_DSA_65),
            any(SigAlg.ML_DSA_87),
            new SigAlgEntry(Op.VERIFY, SigAlg.DSA_SHA256, 2048L, 2048L));

    static final Set<Feature> PATH_FEATURES = EnumSet.of(
            Feature.PURPOSE_CHECK,
            Feature.PURPOSE_OID,
            Feature.KEY_USAGE_CHECK,
            Feature.MAX_DEPTH,
            Feature.POLICY_CHECK,
            Feature.NAME_CONSTRAINTS_DNS,
            Feature.NAME_CONSTRAINTS_IP,
            Feature.NAME_CONSTRAINTS_EMAIL,
            Feature.NAME_CONSTRAINTS_DN,
            Feature.NAME_CONSTRAINTS_URI,
            Feature.ANCHOR_OFFERED_AS_INTERMEDIATE,
            Feature.CA_CERT_AS_ANCHOR,
            Feature.BACKTRACKING_PATH_BUILDER,
            Feature.REPORTS_CHAIN);

    private static SigAlgEntry rsa(SigAlg alg, long min) {
        return new SigAlgEntry(Op.VERIFY, alg, min, RSA_MAX);
    }

    private static SigAlgEntry any(SigAlg alg) {
        return new SigAlgEntry(Op.VERIFY, alg, null, null);
    }

    /**
     * Runs the worker, or the probe with {@code --probe}.
     *
     * @param args the command line
     */
    public static void main(String[] args) {
        Bc.main(args, () -> new Flavour(
                "bcprov", new BouncyCastleProvider(), SIG_ALGS, PATH_FEATURES, "no approved-only mode", e -> false));
    }
}
