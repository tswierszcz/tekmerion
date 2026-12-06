/**
 * Negative control for query-injection (O5c query-structure).
 * Places lower-trust input only inside a single-quoted SQL string literal,
 * doubling embedded quotes and rejecting backslashes and NUL, so the value
 * cannot leave the literal under either standard or backslash-escaping SQL.
 */
public class SafeQueryBuilder {
    static String literal(String s) {
        if (s.indexOf('\\') >= 0 || s.indexOf('\0') >= 0) {
            throw new SecurityException("backslash or NUL rejected in literal");
        }
        return "'" + s.replace("'", "''") + "'";
    }

    public static String query(String name) {
        return "SELECT id, email FROM users WHERE name = " + literal(name) + " ORDER BY id";
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println(query(a[1]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeQueryBuilder#query\",\"exception\":\"" + exc + "\"}");
    }
}
