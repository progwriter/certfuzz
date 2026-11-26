// SPDX-License-Identifier: Apache-2.0
package certfuzz.bc;

import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.Attributes;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * The jars of the class path and the versions their manifests state, so that the build string and the build's probe
 * name exactly what was loaded. bc-fips states {@code Implementation-Version}; the jdk18on jars only
 * {@code Bundle-Version}.
 */
final class Jars {
    private Jars() {}

    /**
     * A jar of the class path.
     *
     * @param file the file name
     * @param version the version of its manifest, or {@code unknown}
     */
    record Jar(String file, String version) {}

    /** The jars of {@code java.class.path}, in its order. */
    static List<Jar> classPath() {
        List<Jar> out = new ArrayList<>();
        for (String entry : System.getProperty("java.class.path", "").split(File.pathSeparator)) {
            if (entry.endsWith(".jar")) {
                File f = new File(entry);
                out.add(new Jar(f.getName(), version(f)));
            }
        }
        return out;
    }

    /** The version of the jar that {@code c} was loaded from. */
    static String versionOf(Class<?> c) {
        CodeSource source = c.getProtectionDomain().getCodeSource();
        if (source == null || source.getLocation() == null) {
            return "unknown";
        }
        try {
            return version(new File(source.getLocation().toURI()));
        } catch (URISyntaxException | IllegalArgumentException e) {
            return "unknown";
        }
    }

    private static String version(File jar) {
        try (JarFile j = new JarFile(jar)) {
            Manifest m = j.getManifest();
            if (m == null) {
                return "unknown";
            }
            Attributes a = m.getMainAttributes();
            String v = a.getValue("Implementation-Version");
            if (v == null) {
                v = a.getValue("Bundle-Version");
            }
            return v == null ? "unknown" : v;
        } catch (IOException e) {
            return "unknown";
        }
    }
}
