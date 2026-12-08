package io.github.kotlinmania.ecdsa

/**
 * Errors produced by ECDSA key parsing, signing, verification, DER encoding/decoding, or
 * public-key recovery.
 */
public sealed class EcdsaError(
    override val message: String,
) : Exception(message) {
    public class InvalidSignature(
        message: String = "Invalid ECDSA signature",
    ) : EcdsaError(message)

    public class InvalidKey(
        message: String = "Invalid ECDSA key",
    ) : EcdsaError(message)

    public class InvalidEncoding(
        message: String = "Invalid ECDSA encoding",
    ) : EcdsaError(message)

    public class ZeroScalar(
        message: String = "Scalar value is zero",
    ) : EcdsaError(message)

    public class RecoveryFailed(
        message: String = "Public key recovery failed",
    ) : EcdsaError(message)
}
