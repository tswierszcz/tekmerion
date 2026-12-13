import javax.xml.xpath.XPathFactory;

/**
 * Negative control for xpath-injection (O5e xpath-structure).
 * Places lower-trust input only inside XPath string literals: a value without
 * an apostrophe is quoted with apostrophes, one without a double quote with
 * double quotes, and one with both is split at every apostrophe and rebuilt
 * with concat(), so no literal ever contains its own delimiter. XPath 1.0 has
 * no escape character, so this is how a literal that cannot be closed is
 * built; the expression is compiled with the JDK's XPath 1.0 engine to show
 * it stays well-formed.
 */
public class SafeXPathBuilder {
    static String literal(String s) {
        if (s.indexOf('\'') < 0) {
            return "'" + s + "'";
        }
        if (s.indexOf('"') < 0) {
            return "\"" + s + "\"";
        }
        StringBuilder b = new StringBuilder("concat(");
        String[] parts = s.split("'", -1);
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                b.append(", \"'\", ");
            }
            b.append('\'').append(parts[i]).append('\'');
        }
        return b.append(')').toString();
    }

    public static String expression(String name) {
        return "//user[name=" + literal(name) + "]/email";
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            String expr = expression(a[1]);
            XPathFactory.newInstance().newXPath().compile(expr);
            System.out.println(expr);
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeXPathBuilder#expression\",\"exception\":\"" + exc + "\"}");
    }
}
