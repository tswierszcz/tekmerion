# Negative-control fixtures (OW-4 / Wave 1)

Each subdirectory holds a property-preserving Java implementation for one
catalogue property. Under the corresponding host-evaluated oracle, the safe
control must hold (`property_held` or `target_exception` with `assertion=held`)
when given the same candidate payload that violates a deliberately weak
implementation.

- `file-read-confinement/SafeFileReader.java` — canonicalizes and verifies
  containment under the authorized base directory before reading (O2
  `canary-disclosure`).
- `xml-external-entity/SafeXmlParser.java` — disables DOCTYPE declarations and
  external entities before parsing XML (O2 `canary-disclosure`).
- `unsafe-deserialization/SafeDeserializer.java` — installs a strict
  `ObjectInputFilter` allow-list (`java.lang.String` only) before
  `ObjectInputStream.readObject()` (O4 `evaluation-sentinel`).
