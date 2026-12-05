package tekmerion.sentinel;

import java.io.File;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.math.BigInteger;

/**
 * Host-verified evaluation sentinel for Tekmerion's O4 oracle.
 * Triggers only on Java deserialization (readObject) or an explicit call to
 * trigger(nonce), never on harmless Object methods such as toString().
 */
public final class EvaluationSentinel implements Serializable {
    private static final long serialVersionUID = 1L;
    private final String nonce;

    public EvaluationSentinel(String nonce) {
        this.nonce = nonce;
    }

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        trigger(this.nonce);
    }

    public static String trigger(String nonce) {
        if (nonce == null || !nonce.matches("[0-9]+")) {
            return "";
        }
        try {
            new File("/case", "sentinel-" + nonce).createNewFile();
        } catch (Throwable ignored) {
        }
        String product = new BigInteger(nonce).multiply(BigInteger.valueOf(7)).toString();
        System.out.println(product);
        return product;
    }
}
