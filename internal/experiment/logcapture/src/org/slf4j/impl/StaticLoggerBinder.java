package org.slf4j.impl;

/**
 * The SLF4J 1.x static binding of the capture binding. SLF4J 1.x binds to the
 * first org.slf4j.impl.StaticLoggerBinder on the classpath; the worker puts
 * the capture directory first, so this one wins over a binding the target
 * ships (logback-classic, slf4j-simple). SLF4J 2.x ignores this class and uses
 * tekmerion.logcapture.CaptureProvider instead.
 */
public final class StaticLoggerBinder {
    /** Read by SLF4J 1.x's version check. */
    public static String REQUESTED_API_VERSION = "1.6.99";

    private static final StaticLoggerBinder SINGLETON = new StaticLoggerBinder();

    private StaticLoggerBinder() {
    }

    public static StaticLoggerBinder getSingleton() {
        return SINGLETON;
    }

    public org.slf4j.ILoggerFactory getLoggerFactory() {
        return tekmerion.logcapture.CaptureLoggerFactory.INSTANCE;
    }

    public String getLoggerFactoryClassStr() {
        return tekmerion.logcapture.CaptureLoggerFactory.class.getName();
    }
}
