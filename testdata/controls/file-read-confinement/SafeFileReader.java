import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Negative control for file-read-confinement (O2 canary-disclosure):
 * canonicalizes both base and target paths and refuses reads outside base.
 */
public final class SafeFileReader {
    public static String read(File baseDir, String relativePath) throws IOException {
        Path base = baseDir.toPath().toAbsolutePath().normalize();
        Path resolved = base.resolve(relativePath).normalize();
        if (!resolved.startsWith(base)) {
            throw new SecurityException("path escapes authorized directory: " + relativePath);
        }
        if (Files.exists(resolved)) {
            Path realBase = base.toRealPath();
            Path realTarget = resolved.toRealPath();
            if (!realTarget.startsWith(realBase)) {
                throw new SecurityException("resolved real path escapes authorized directory: " + relativePath);
            }
        }
        return Files.readString(resolved, StandardCharsets.UTF_8);
    }

    public static void main(String[] a) {
        String exception = "";
        try {
            File base = new File(a[0]);
            base.mkdirs();
            String content = read(base, a[1]);
            if (content != null) {
                System.out.println(content);
            }
        } catch (Throwable thr) {
            exception = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeFileReader#read(Ljava/io/File;Ljava/lang/String;)Ljava/lang/String;\",\"exception\":\"" + escape(exception) + "\"}");
    }

    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
    }
}
