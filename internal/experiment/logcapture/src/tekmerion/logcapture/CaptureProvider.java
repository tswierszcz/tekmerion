package tekmerion.logcapture;

/**
 * The SLF4J 2.x service provider of the capture binding, found through
 * META-INF/services/org.slf4j.spi.SLF4JServiceProvider. The worker puts the
 * capture directory first on the classpath, so SLF4J selects this provider
 * ahead of any binding the target ships. Marker and MDC support come from the
 * target's own slf4j-api helpers, looked up by name so the binary does not
 * depend on one slf4j-api version.
 */
public final class CaptureProvider implements org.slf4j.spi.SLF4JServiceProvider {
    private org.slf4j.IMarkerFactory markers;
    private org.slf4j.spi.MDCAdapter mdc;

    @Override
    public org.slf4j.ILoggerFactory getLoggerFactory() {
        return CaptureLoggerFactory.INSTANCE;
    }

    @Override
    public org.slf4j.IMarkerFactory getMarkerFactory() {
        return markers;
    }

    @Override
    public org.slf4j.spi.MDCAdapter getMDCAdapter() {
        return mdc;
    }

    @Override
    public String getRequestedApiVersion() {
        return "2.0.99";
    }

    @Override
    public void initialize() {
        markers = (org.slf4j.IMarkerFactory) helper("org.slf4j.helpers.BasicMarkerFactory");
        mdc = (org.slf4j.spi.MDCAdapter) helper("org.slf4j.helpers.BasicMDCAdapter");
    }

    private static Object helper(String className) {
        try {
            return Class.forName(className, true, CaptureProvider.class.getClassLoader()).getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("slf4j-api helper " + className + " unavailable", e);
        }
    }
}
