package org.slf4j.spi;

// Compile-time stub of the SLF4J 2.x provider interface.
public interface SLF4JServiceProvider {
    org.slf4j.ILoggerFactory getLoggerFactory();

    org.slf4j.IMarkerFactory getMarkerFactory();

    MDCAdapter getMDCAdapter();

    String getRequestedApiVersion();

    void initialize();
}
