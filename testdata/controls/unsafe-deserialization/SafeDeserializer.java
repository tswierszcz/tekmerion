import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

/**
 * Negative control for unsafe-deserialization (O4 evaluation-sentinel):
 * installs a strict ObjectInputFilter allow-list before readObject().
 */
public final class SafeDeserializer {
    public static Object deserialize(InputStream in) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(in)) {
            ois.setObjectInputFilter(info -> {
                Class<?> cls = info.serialClass();
                if (cls == null) {
                    return ObjectInputFilter.Status.UNDECIDED;
                }
                if (cls == String.class) {
                    return ObjectInputFilter.Status.ALLOWED;
                }
                return ObjectInputFilter.Status.REJECTED;
            });
            return ois.readObject();
        }
    }

    public static void main(String[] a) {
        String exception = "";
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (ObjectOutputStream oos = new ObjectOutputStream(baos)) {
                Object payload = "sentinel".equals(a[1])
                        ? new tekmerion.sentinel.EvaluationSentinel(a[a.length - 1])
                        : a[1];
                oos.writeObject(payload);
            }
            deserialize(new ByteArrayInputStream(baos.toByteArray()));
        } catch (Throwable thr) {
            exception = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeDeserializer#deserialize(Ljava/io/InputStream;)Ljava/lang/Object;\",\"exception\":\"" + escape(exception) + "\"}");
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }
}
