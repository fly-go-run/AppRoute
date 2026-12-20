package android.util;

// Host JVM stand-in for android.jar's stub, ahead of it on the AndroidSources
// classpath: the Kotlin host logs a failure it handles (TunnelService.report).
public final class Log {
    public static int w(String tag, String msg) {
        System.err.println("W/" + tag + ": " + msg);
        return 0;
    }
}
