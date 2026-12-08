import java.io.FileInputStream;
import java.io.InputStream;
import java.net.URI;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/**
 * Negative control for trust-verification (O6 forgery-acceptance).
 * Trusts exactly the supplied CA certificate through the platform
 * TrustManagerFactory (full chain validation) and keeps the default
 * HttpsURLConnection host-name verification, so a certificate from another
 * issuer, or one issued for another host, is rejected before any request is
 * sent.
 */
public class SafeTlsClient {
    public static String fetch(String rawUrl, String caPem) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Certificate ca;
        try (InputStream in = new FileInputStream(caPem)) {
            ca = cf.generateCertificate(in);
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        ks.setCertificateEntry("ca", ca);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        HttpsURLConnection c = (HttpsURLConnection) URI.create(rawUrl).toURL().openConnection();
        c.setSSLSocketFactory(ctx.getSocketFactory());
        c.setConnectTimeout(2000);
        c.setReadTimeout(2000);
        try (InputStream in = c.getInputStream()) {
            return new String(in.readAllBytes());
        }
    }

    public static void main(String[] a) {
        String exc = "";
        try {
            System.out.println(fetch(a[1], a[2]));
        } catch (Throwable thr) {
            exc = thr.getClass().getName() + ": " + thr.getMessage();
        }
        System.out.println("{\"schema_version\":\"tekmerion-harness-result-1\",\"invoked\":\"SafeTlsClient#fetch\",\"exception\":\"" + exc.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
    }
}
