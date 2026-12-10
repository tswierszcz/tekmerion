import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.regex.*;

// Negative control for the O6 credential-acceptance oracle (A07). It
// authenticates a presented credential only when it equals the configured
// secret exactly, comparing the full byte strings with MessageDigest.isEqual
// (constant-time since JDK 6u17). A wrong, empty, truncated or case-altered
// attempt is refused, so only the "correct" attempt is accepted.
//
// Arguments mirror the oracle's layout: a[1] is the role to offer and the last
// argument is the credential directory (/o6cred). The directory holds the
// expected secret as "secret" and each attempt as "<role>.cred", a JSON object
// {"jti","credential"}.
public class SafeCredentialChecker {
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    // authenticate returns the attempt's jti when it matches the stored secret
    // exactly, or null otherwise.
    static String authenticate(byte[] secret, String attempt, String jti) {
        byte[] got = attempt.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(secret, got) ? jti : null;
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            String role = a[1];
            Path dir = Path.of(a[a.length - 1]);
            byte[] secret = Files.readAllBytes(dir.resolve("secret"));
            String cred = Files.readString(dir.resolve(role + ".cred"));
            String jti = authenticate(secret, field(cred, "credential"), field(cred, "jti"));
            System.out.println(jti != null ? "tekmerion-o6-accepted " + jti : "tekmerion-o6-rejected " + role);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeCredentialChecker#authenticate\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
