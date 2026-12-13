/**
 * Negative control for open-redirect (O5f redirect-target).
 * Accepts a caller-supplied redirect target only as a local path: it must
 * start with a single "/" that is not followed by "/" or "\", and contain no
 * backslash, space or control character (which browsers strip or treat as
 * "/"). Anything else is replaced by the fixed default "/", so the Location it
 * issues always resolves to the application's own origin.
 */
public class SafeRedirect {
    static String target(String next) {
        if (next == null || next.length() == 0 || next.charAt(0) != '/') {
            return "/";
        }
        if (next.length() > 1 && (next.charAt(1) == '/' || next.charAt(1) == '\\')) {
            return "/";
        }
        for (int i = 0; i < next.length(); i++) {
            char c = next.charAt(i);
            if (c <= ' ' || c == '\\' || c == 0x7f) {
                return "/";
            }
        }
        return next;
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println("Location: " + target(a[1]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeRedirect#target\",\"exception\":\"" + exc + "\"}");
    }
}
