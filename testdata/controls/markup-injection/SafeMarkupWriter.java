/**
 * Negative control for markup-injection (O5a markup-structure).
 * Writes lower-trust text into element content and a quoted attribute value,
 * encoding every markup-significant character for both contexts first, so the
 * input can never open, close or rename a tag or an attribute.
 */
public class SafeMarkupWriter {
    static String encode(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '<': b.append("&lt;"); break;
                case '>': b.append("&gt;"); break;
                case '&': b.append("&amp;"); break;
                case '"': b.append("&quot;"); break;
                case '\'': b.append("&#39;"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }

    public static String render(String text) {
        String e = encode(text);
        return "<div class=\"note\" title=\"" + e + "\"><p>" + e + "</p></div>";
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println(render(a[1]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeMarkupWriter#render\",\"exception\":\"" + exc + "\"}");
    }
}
