package io.github.kotlinmania.ecdsa

import io.github.kotlinmania.primeorder.PrimeCurveParams
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar

/**
 * Curve parameters extended with ECDSA signing/verification policies and default digest metadata.
 */
public interface EcdsaCurveParams<F : PrimeFieldElement<F>, S : PrimeScalar<S>> : PrimeCurveParams<F, S> {
    /** Whether ECDSA signatures for this curve must normalize `s` to the lower half of the order (e.g. secp256k1). */
    public val normalizeS: Boolean

    /** Digest block size in bytes (used for RFC 6979 HMAC-DRBG). */
    public val digestBlockSize: Int

    /** Digest output size in bytes (used for RFC 6979 HMAC-DRBG). */
    public val digestOutputSize: Int

    /** Digest algorithm name (e.g., `"Sha256"`, `"Sha384"`, `"Sha512"`). */
    public val digestAlgName: String

    /** Compute default message digest for [data]. */
    public fun defaultDigest(data: ByteArray): ByteArray

    /** Convert an affine base-field x-coordinate `R.x` directly into `r = x_R mod n` (without bitstring right-shift). */
    public fun scalarFromFieldElement(x: F): S = scalarFromBytesReduced(x.toBytes())
}
