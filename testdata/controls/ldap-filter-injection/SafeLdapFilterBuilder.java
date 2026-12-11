/**
 * Negative control for ldap-filter-injection (O5d filter-structure).
 * Places lower-trust input only inside an LDAP equality assertion value,
 * escaping every RFC 4515 special character (*, (, ), \ and NUL) as a
 * backslash and two hex digits, so the value cannot close its item or add
 * filter items or wildcards.
 */
public class SafeLdapFilterBuilder {
    static String encode(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '*': b.append("\\2a"); break;
                case '(': b.append("\\28"); break;
                case ')': b.append("\\29"); break;
                case '\\': b.append("\\5c"); break;
                case '\0': b.append("\\00"); break;
                default: b.append(c);
            }
        }
        return b.toString();
    }

    public static String filter(String uid) {
        return "(&(objectClass=person)(uid=" + encode(uid) + "))";
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println(filter(a[1]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeLdapFilterBuilder#filter\",\"exception\":\"" + exc + "\"}");
    }
}
