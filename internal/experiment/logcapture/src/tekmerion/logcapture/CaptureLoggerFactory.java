package tekmerion.logcapture;

import java.util.concurrent.ConcurrentHashMap;

/** The SLF4J logger factory of the capture binding: one capture logger per name. */
public final class CaptureLoggerFactory implements org.slf4j.ILoggerFactory {
    public static final CaptureLoggerFactory INSTANCE = new CaptureLoggerFactory();

    private final ConcurrentHashMap<String, org.slf4j.Logger> loggers = new ConcurrentHashMap<>();

    private CaptureLoggerFactory() {
    }

    @Override
    public org.slf4j.Logger getLogger(String name) {
        return loggers.computeIfAbsent(name, CaptureLogger::create);
    }
}
