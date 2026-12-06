/**
 * Negative control for log-and-header-injection (O5b line-structure).
 * Writes one log record per call and encodes every line terminator the
 * reference parser splits on (CR, LF, NEL, U+2028, U+2029) and every other
 * control character as a visible escape, so the input stays inside its record.
 */
public class SafeRecordWriter {
    static String encode(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\r') {
                b.append("\\r");
            } else if (c == '\n') {
                b.append("\\n");
            } else if (c == '\\') {
                b.append("\\\\");
            } else if (c < 0x20 || c == 0x7f || c == '\u0085' || c == ' ' || c == ' ') {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.toString();
    }

    public static String record(String user) {
        return "INFO login user=" + encode(user) + " result=denied";
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println(record(a[1]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeRecordWriter#record\",\"exception\":\"" + exc + "\"}");
    }
}
