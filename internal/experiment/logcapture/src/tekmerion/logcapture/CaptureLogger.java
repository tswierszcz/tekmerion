package tekmerion.logcapture;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Arrays;

/**
 * The capture logger behind every SLF4J logger the target obtains during an
 * experiment. It implements the target's own org.slf4j.Logger through a
 * java.lang.reflect.Proxy, so one binary serves SLF4J 1.x and 2.x whatever
 * methods their Logger interfaces declare.
 *
 * Each trace/debug/info/warn/error call prints one record on stdout,
 * "tekmerion-log LEVEL logger - message", with the message formatted the way
 * SLF4J formats it ({} placeholders) and written verbatim, as a plain console
 * pattern layout writes it. A line terminator inside the message therefore
 * starts a new output line, which is what the line-structure oracle detects.
 * Throwables are not printed: only the message the target composed counts.
 * Every level is enabled. Default methods (the SLF4J 2.x fluent API) run their
 * own implementation, which ends in one of the level methods.
 */
final class CaptureLogger implements InvocationHandler {
    private static final Object LOCK = new Object();

    private final String name;

    private CaptureLogger(String name) {
        this.name = name;
    }

    static org.slf4j.Logger create(String name) {
        ClassLoader loader = CaptureLogger.class.getClassLoader();
        try {
            Class<?> loggerInterface = Class.forName("org.slf4j.Logger", false, loader);
            return (org.slf4j.Logger) Proxy.newProxyInstance(loader, new Class<?>[] {loggerInterface}, new CaptureLogger(name));
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
        String m = method.getName();
        if (method.getDeclaringClass() == Object.class) {
            switch (m) {
                case "equals":
                    return proxy == args[0];
                case "hashCode":
                    return System.identityHashCode(proxy);
                default:
                    return "CaptureLogger[" + name + "]";
            }
        }
        switch (m) {
            case "getName":
                return name;
            case "trace":
            case "debug":
            case "info":
            case "warn":
            case "error":
                record(m, method, args);
                return null;
            default:
                break;
        }
        if (m.startsWith("is") && m.endsWith("Enabled") && method.getReturnType() == boolean.class) {
            return Boolean.TRUE;
        }
        if (method.isDefault()) {
            return InvocationHandler.invokeDefault(proxy, method, args);
        }
        Class<?> r = method.getReturnType();
        if (r == boolean.class) {
            return Boolean.FALSE;
        }
        if (r.isPrimitive() && r != void.class) {
            return r == char.class ? (Object) '\0' : (Object) 0;
        }
        return null;
    }

    private void record(String level, Method method, Object[] args) {
        if (args == null) {
            return;
        }
        Class<?>[] types = method.getParameterTypes();
        int at = -1;
        for (int i = 0; i < types.length; i++) {
            if (types[i] == String.class) {
                at = i;
                break;
            }
        }
        if (at < 0) {
            return;
        }
        String pattern = (String) args[at];
        Object[] rest = Arrays.copyOfRange(args, at + 1, args.length);
        if (rest.length == 1 && types[types.length - 1] == Object[].class && rest[0] instanceof Object[]) {
            rest = (Object[]) rest[0];
        }
        String message = format(pattern, rest);
        synchronized (LOCK) {
            System.out.println("tekmerion-log " + level.toUpperCase(java.util.Locale.ROOT) + " " + name + " - " + message);
            System.out.flush();
        }
    }

    /** Formats like SLF4J, through the target's own MessageFormatter. */
    private static String format(String pattern, Object[] args) {
        if (pattern == null || args.length == 0) {
            return String.valueOf(pattern);
        }
        try {
            Class<?> f = Class.forName("org.slf4j.helpers.MessageFormatter", true, CaptureLogger.class.getClassLoader());
            Object tuple = f.getMethod("arrayFormat", String.class, Object[].class).invoke(null, pattern, args);
            return String.valueOf(tuple.getClass().getMethod("getMessage").invoke(tuple));
        } catch (ReflectiveOperationException | LinkageError e) {
            return pattern + " " + Arrays.toString(args);
        }
    }
}
