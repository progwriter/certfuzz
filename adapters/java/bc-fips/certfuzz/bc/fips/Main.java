// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc.fips;

import certfuzz.bc.Bc;
import certfuzz.bc.Flavour;
import certfuzz.worker.Handshake.SigAlgEntry;
import certfuzz.worker.Ids.Feature;
import certfuzz.worker.Ids.Op;
import certfuzz.worker.Ids.SigAlg;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.crypto.fips.FipsUnapprovedOperationError;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;

/**
 * The {@code bc-fips} target: the certified module bc-fips 2.0.0 with bcutil-fips 2.0.8 and bcpkix-fips 2.0.13, the
 * provider {@code BCFIPS}, in its default mode: approved-only off, which the argfile forces with
 * {@code -Dorg.bouncycastle.fips.approved_only=false} and the start checks, since {@code JAVA_TOOL_OPTIONS} or a
 * {@code java.security} file could switch it on.
 *
 * <p>The table is bcprov's without ML-DSA (2.0.x has no ML-DSA key factory; 2.1.x adds it) and with the RSA maximum
 * of bc-fips, 15360 ({@code crypto/asymmetric/KeyUtils}). A {@link FipsUnapprovedOperationError}, which bc-fips throws
 * for an operation its mode does not allow, is a refusal of the input, not a crash. All of it is pinned by
 * {@code adapters/rust/runner/tests/java_targets.rs}.
 */
public final class Main {
    private Main() {}

    private static final long RSA_MAX = 15360;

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
            new SigAlgEntry(Op.VERIFY, SigAlg.DSA_SHA256, 2048L, 2048L));

    static final Set<Feature> PATH_FEATURES = EnumSet.of(
            Feature.PURPOSE_CHECK,
            Feature.PURPOSE_OID,
            Feature.KEY_USAGE_CHECK,
            Feature.MAX_DEPTH,
            Feature.AKID_ISSUER_MATCHING,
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
        Bc.main(args, () -> {
            BouncyCastleFipsProvider provider = new BouncyCastleFipsProvider();
            if (CryptoServicesRegistrar.isInApprovedOnlyMode()) {
                throw new IllegalStateException(
                        "bc-fips is in approved-only mode; the bc-fips target runs in the default mode");
            }
            return new Flavour("bc-fips", provider, SIG_ALGS, PATH_FEATURES, "approved-only off",
                    e -> e instanceof FipsUnapprovedOperationError);
        });
    }
}
