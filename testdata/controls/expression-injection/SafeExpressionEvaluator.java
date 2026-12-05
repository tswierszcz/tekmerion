import java.util.Map;

/**
 * Negative control for expression-injection (O4 evaluation-sentinel).
 * Evaluates only simple allow-listed variable lookups and integer additions
 * without reflection, class loading, or arbitrary method invocation.
 */
public class SafeExpressionEvaluator {
    private static final Map<String, Integer> VARS = Map.of("x", 2, "y", 3);

    public static int evaluate(String expr) {
        if (expr == null || expr.isBlank()) {
            throw new IllegalArgumentException("empty expression");
        }
        String[] parts = expr.split("\\+");
        int sum = 0;
        for (String raw : parts) {
            String tok = raw.trim();
            if (VARS.containsKey(tok)) {
                sum += VARS.get(tok);
            } else if (tok.matches("^[0-9]{1,6}$")) {
                sum += Integer.parseInt(tok);
            } else {
                throw new SecurityException("disallowed expression token: " + tok);
            }
        }
        return sum;
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            int res = evaluate(a[1]);
            System.out.println(res);
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeExpressionEvaluator#evaluate\",\"exception\":\"" + exc.replace("\"", "\\\"") + "\"}");
    }
}
