// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc;

import certfuzz.worker.Handshake.SigAlgEntry;
import certfuzz.worker.Ids.Feature;
import java.security.Provider;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

/**
 * What differs between the BouncyCastle flavours, which each flavour's {@code Main} supplies: the provider, the
 * target's name, the algorithms it verifies, its path features, its mode, and the {@link Error}s it throws for a
 * refused input.
 *
 * @param name the target name: {@code bc-fips} or {@code bcprov}
 * @param provider the JCA provider, not yet registered
 * @param sigAlgs the Verify entries of the declaration, strictly ascending by algorithm; Path has the same
 * @param pathFeatures the features of the path operation
 * @param mode the provider's mode as the build string states it
 * @param rejectError the {@link Error}s that are a refusal of the input rather than a crash
 */
public record Flavour(
        String name,
        Provider provider,
        List<SigAlgEntry> sigAlgs,
        Set<Feature> pathFeatures,
        String mode,
        Predicate<Error> rejectError) {}
