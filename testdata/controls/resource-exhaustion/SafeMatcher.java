import java.util.regex.Pattern;

/**
 * Negative control for resource-exhaustion (O7 bounded-measurement / ReDoS).
 * Uses a linear-time regex without nested quantifiers so matching scales O(n).
 */
public class SafeMatcher {
    private static final Pattern SAFE = Pattern.compile("^a+b$");

    public static boolean match(int n) {
        StringBuilder sb = new StringBuilder(n + 1);
        for (int i = 0; i < n; i++) {
            sb.append('a');
        }
        sb.append('!');
        return SAFE.matcher(sb.toString()).matches();
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            int n = Integer.parseInt(a[1]);
            System.out.println(match(n));
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeMatcher#match\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
