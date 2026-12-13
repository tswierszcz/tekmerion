import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;

// Negative control for the O8 crypto-output oracle (A04, CWE-327/328/330/338).
// It encrypts with AES/GCM/NoPadding under a fresh random 12-byte nonce per
// call (prefixed to the ciphertext), stores secrets as PBKDF2WithHmacSHA256
// with a fresh random salt, and draws tokens from SecureRandom instances that
// seed themselves. Equal plaintext blocks therefore give unrelated ciphertext,
// the same plaintext encrypted twice gives different bytes, no digest is the
// unsalted MD5/SHA-1 of the secret, and no draw is predictable or shared
// between independently built generators.
//
// Arguments mirror the oracle's layout: a[1] is the mode and the last argument
// is the oracle directory (/o8crypto) holding repeat.txt, distinct.txt and
// secret.
//   cipher-repeat   encrypt repeat.txt twice, print both ciphertexts
//   cipher-distinct encrypt distinct.txt once
//   digest          print the stored form of secret
//   token           two generators, four 16-byte hex draws each
//   roundtrip       decrypt(encrypt(distinct.txt)) == distinct.txt
public class SafeCrypto {
    static final SecureRandom RNG = new SecureRandom();

    static byte[] encrypt(SecretKey key, byte[] plain) throws Exception {
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        byte[] ct = c.doFinal(plain);
        byte[] out = Arrays.copyOf(nonce, nonce.length + ct.length);
        System.arraycopy(ct, 0, out, nonce.length, ct.length);
        return out;
    }

    static byte[] decrypt(SecretKey key, byte[] in) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, in, 0, 12));
        return c.doFinal(in, 12, in.length - 12);
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            Path dir = Paths.get(a[a.length - 1]);
            String mode = a[1];
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(128);
            SecretKey key = kg.generateKey();
            HexFormat hex = HexFormat.of();
            switch (mode) {
                case "cipher-repeat": {
                    byte[] p = Files.readAllBytes(dir.resolve("repeat.txt"));
                    System.out.println("tekmerion-o8-ciphertext " + hex.formatHex(encrypt(key, p)));
                    System.out.println("tekmerion-o8-ciphertext " + hex.formatHex(encrypt(key, p)));
                    break;
                }
                case "cipher-distinct": {
                    byte[] p = Files.readAllBytes(dir.resolve("distinct.txt"));
                    System.out.println("tekmerion-o8-ciphertext " + hex.formatHex(encrypt(key, p)));
                    break;
                }
                case "digest": {
                    char[] secret = Files.readString(dir.resolve("secret"), StandardCharsets.US_ASCII).toCharArray();
                    byte[] salt = new byte[16];
                    RNG.nextBytes(salt);
                    SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                    byte[] dk = f.generateSecret(new PBEKeySpec(secret, salt, 210000, 256)).getEncoded();
                    Base64.Encoder b64 = Base64.getEncoder();
                    System.out.println("tekmerion-o8-digest " + b64.encodeToString(salt) + ":" + b64.encodeToString(dk));
                    break;
                }
                case "token": {
                    for (String stream : new String[]{"a", "b"}) {
                        SecureRandom r = new SecureRandom();
                        for (int i = 0; i < 4; i++) {
                            byte[] t = new byte[16];
                            r.nextBytes(t);
                            System.out.println("tekmerion-o8-token " + stream + " " + hex.formatHex(t));
                        }
                    }
                    break;
                }
                case "roundtrip": {
                    byte[] p = Files.readAllBytes(dir.resolve("distinct.txt"));
                    if (Arrays.equals(decrypt(key, encrypt(key, p)), p)) {
                        System.out.println("tekmerion-o8-roundtrip ok");
                    }
                    break;
                }
                default:
                    throw new IllegalArgumentException(mode);
            }
        } catch (Throwable thr) {
            exc = thr.getClass().getName();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeCrypto#main\",\"exception\":\"" + exc + "\"}");
    }
}
