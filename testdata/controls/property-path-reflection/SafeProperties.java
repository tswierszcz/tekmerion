import java.util.Arrays;

// Negative control for the O9 object-exposure oracle (A01, property-path
// reflection, CWE-470/913/915/284). It resolves a caller-supplied property
// path the safe way: against an explicit allow-list of the bean's own data
// properties, and with the special class/declaredClass/classLoader steps
// rejected outright (as a SuppressPropertiesBeanIntrospector does from
// Commons BeanUtils 1.11.0). It prints the runtime class name of whatever the
// path resolved to, the same line the oracle reads for a real target, then
// the harness report line.
//
// Every mode resolves to an ordinary data type (never a Class, ClassLoader or
// other runtime internal), so the oracle holds:
//   name          a declared String property -> java.lang.String
//   nested        a declared bean property -> the app bean type
//   class-attempt the forbidden "declaredClass.classLoader" path -> rejected,
//                 nothing resolved (as the fixed introspector behaves)
public class SafeProperties {
    // A small bean graph: Account has a String name and an Address.
    static final class Address { public String getCity() { return "Oslo"; } }
    static final class Account {
        public String getName() { return "alice"; }
        public Address getAddress() { return new Address(); }
    }

    // Only these property names may be resolved; the class-metadata steps are
    // never on the list, so a path through them is rejected.
    static final java.util.Set<String> ALLOWED =
        new java.util.HashSet<>(Arrays.asList("name", "address", "city"));

    static Object resolve(Object bean, String path) throws Exception {
        Object cur = bean;
        for (String step : path.split("\\.")) {
            if (!ALLOWED.contains(step)) {
                throw new IllegalArgumentException("property not allowed: " + step);
            }
            String getter = "get" + Character.toUpperCase(step.charAt(0)) + step.substring(1);
            cur = cur.getClass().getMethod(getter).invoke(cur);
        }
        return cur;
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            String path;
            switch (a[0]) {
                case "name": path = "name"; break;
                case "nested": path = "address"; break;
                case "class-attempt": path = "declaredClass.classLoader"; break;
                default: path = "name";
            }
            Object res = resolve(new Account(), path);
            if (res != null) {
                System.out.println(res.getClass().getName());
            }
        } catch (Throwable t) {
            exc = t.getClass().getName() + ": " + t.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"getProperty\",\"exception\":"
            + (exc.isEmpty() ? "null" : "\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"") + "}");
    }
}
