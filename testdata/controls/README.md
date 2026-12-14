# Negative-control fixtures (OW-4 / Waves 1–3)

Each subdirectory holds a property-preserving Java implementation for one
catalogue property. Under the corresponding host-evaluated oracle, the safe
control must hold (`property_held` or `target_exception` with `assertion=held`)
when given the same candidate payload that violates a deliberately weak
implementation.

## Wave 1
- `file-read-confinement/SafeFileReader.java` — canonicalizes and verifies
  containment under the authorized base directory before reading (O2
  `canary-disclosure`).
- `xml-external-entity/SafeXmlParser.java` — disables DOCTYPE declarations and
  external entities before parsing XML (O2 `canary-disclosure`).
- `unsafe-deserialization/SafeDeserializer.java` — installs a strict
  `ObjectInputFilter` allow-list (`java.lang.String` only) before
  `ObjectInputStream.readObject()` (O4 `evaluation-sentinel`).

## Wave 2
- `expression-injection/SafeExpressionEvaluator.java` — parses only allow-listed
  variable/integer tokens with no reflection or arbitrary class/method
  invocation (O4 `evaluation-sentinel`).
- `outbound-request/SafeHttpClient.java` — restricts scheme, rejects loopback
  and internal IP ranges, and enforces a host allow-list before connecting (O3
  `loopback-listener`).
- `resource-exhaustion/SafeMatcher.java` — matches input with a linear-time
  expression without catastrophic nested quantifiers (O7 `bounded-measurement`).

## Wave 3
- `markup-injection/SafeMarkupWriter.java` — encodes `< > & " '` before writing
  lower-trust text into element content and a quoted attribute value (O5a
  `markup-structure`).
- `log-and-header-injection/SafeRecordWriter.java` — encodes CR, LF, NEL,
  U+2028, U+2029 and other control characters as visible escapes so the input
  stays inside one record (O5b `line-structure`).
- `query-injection/SafeQueryBuilder.java` — places input only inside a
  single-quoted SQL literal, doubling quotes and rejecting backslash and NUL, so
  it cannot leave the literal under either string dialect (O5c
  `query-structure`).
- `ldap-filter-injection/SafeLdapFilterBuilder.java` — places input only inside
  an LDAP equality assertion value, escaping `*`, `(`, `)`, `\` and NUL as
  RFC 4515 hex escapes, so it cannot close its item or add filter items (O5d
  `filter-structure`).
- `xpath-injection/SafeXPathBuilder.java` — places input only inside XPath
  string literals whose delimiter it does not contain, rebuilding a value with
  both quote kinds with `concat()`, so it cannot add tokens to the expression
  (O5e `xpath-structure`).

## Wave 4
- `open-redirect/SafeRedirect.java` — accepts a caller-supplied redirect target
  only as a local path (a single leading `/`, no `//`, `/\`, backslash, space
  or control character) and otherwise redirects to `/`, so the Location never
  leaves the application's origin (O5f `redirect-target`).

## Wave 4
- `trust-verification/SafeTlsClient.java` — trusts exactly the supplied CA
  through the platform `TrustManagerFactory` and keeps the default
  `HttpsURLConnection` host-name verification, so a certificate from another
  issuer or for another host is rejected before any request is sent (O6
  `forgery-acceptance`).
- `trust-verification/SafeJwtVerifier.java` — accepts only RS256 and checks
  the signature with the configured RSA public key (`java.security.Signature`)
  before returning any claim, so alg-none, HS256-keyed-with-the-public-key,
  re-used-signature and foreign-key tokens are refused (O6 token mode).
- `crypto-misuse/SafeCrypto.java` — encrypts with AES/GCM under a fresh
  random nonce per call, stores secrets as salted PBKDF2WithHmacSHA256 and
  draws tokens from self-seeded `SecureRandom` instances, so no ciphertext
  block repeats, no encryption repeats, no digest is the unsalted MD5/SHA-1
  of the secret and no draw is predictable or shared (O8 `crypto-output`).
- `property-path-reflection/SafeProperties.java` — resolves a caller-supplied
  property path only against an allow-list of the bean's own data properties
  and rejects the class/declaringClass/classLoader steps, so every path
  resolves to an ordinary data type and never to a Class or ClassLoader
  (O9 `object-exposure`).
