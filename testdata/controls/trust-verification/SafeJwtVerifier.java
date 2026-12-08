import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Negative control for trust-verification in O6 token mode (CWE-347).
 * Accepts only RS256, verifies the signature over the exact signing input
 * with the configured RSA public key (java.security.Signature,
 * SHA256withRSA), then checks the issuer and expiry. alg "none", HS256 keyed
 * with the public key, a signature over another payload and a signature by
 * another key are all rejected before any claim is returned.
 */
public class SafeJwtVerifier {
    private static final Pattern ALG = Pattern.compile("\"alg\"\\s*:\\s*\"([^\"]*)\"");

    private static String claim(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"?([^\",}]*)").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    /** Returns the verified token's jti, or null when the token is refused. */
    public static String verify(String token, Path publicPem) throws Exception {
        String[] parts = token.trim().split("\\.", -1);
        if (parts.length != 3 || parts[2].isEmpty()) {
            return null;
        }
        Base64.Decoder dec = Base64.getUrlDecoder();
        String header = new String(dec.decode(parts[0]), StandardCharsets.UTF_8);
        Matcher alg = ALG.matcher(header);
        if (!alg.find() || !alg.group(1).equals("RS256")) {
            return null;
        }
        String pem = Files.readString(publicPem).replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        PublicKey key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pem)));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initVerify(key);
        sig.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        if (!sig.verify(dec.decode(parts[2]))) {
            return null;
        }
        String payload = new String(dec.decode(parts[1]), StandardCharsets.UTF_8);
        String exp = claim(payload, "exp");
        if (!"tekmerion-o6".equals(claim(payload, "iss")) || exp == null || Long.parseLong(exp.trim()) * 1000 < System.currentTimeMillis()) {
            return null;
        }
        return claim(payload, "jti");
    }

    public static void main(String[] a) {
        // a[0] case dir, a[1] token role; the token directory is the last
        // argument, as the O6 oracle appends it after its TLS arguments.
        String exc = "";
        try {
            Path dir = Path.of(a[a.length - 1]);
            String jti = verify(Files.readString(dir.resolve(a[1] + ".jwt")), dir.resolve("rsa-public.pem"));
            System.out.println(jti != null ? "tekmerion-o6-accepted " + jti : "tekmerion-o6-rejected " + a[1]);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeJwtVerifier#verify\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
