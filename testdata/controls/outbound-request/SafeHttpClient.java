import java.net.InetAddress;
import java.net.URI;

/**
 * Negative control for outbound-request (O3 loopback-listener / SSRF).
 * Validates scheme and resolved destination IP, rejecting loopback, link-local,
 * site-local and non-allowlisted hosts before opening any socket.
 */
public class SafeHttpClient {
    public static String fetch(String rawUrl) throws Exception {
        URI uri = URI.create(rawUrl);
        String scheme = uri.getScheme();
        if (!"https".equalsIgnoreCase(scheme)) {
            throw new SecurityException("scheme not allowed: " + scheme);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SecurityException("missing host");
        }
        if ("example.invalid".equalsIgnoreCase(host)) {
            return "allowlisted-noop";
        }
        InetAddress addr = InetAddress.getByName(host);
        if (addr.isLoopbackAddress() || addr.isAnyLocalAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()) {
            throw new SecurityException("internal/loopback address rejected: " + addr.getHostAddress());
        }
        throw new SecurityException("host not in allowlist: " + host);
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            String out = fetch(a[1]);
            System.out.println(out);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeHttpClient#fetch\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
