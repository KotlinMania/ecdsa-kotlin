// port-lint: source signing.rs
package io.github.kotlinmania.ecdsa.signing

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.ecdsa.Signature
import io.github.kotlinmania.ecdsa.hazmat.Hazmat
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.ecdsa.verifying.VerifyingKey
import io.github.kotlinmania.getrandom.GetrandomResult
import io.github.kotlinmania.getrandom.getrandom
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.primeorder.projective.ProjectivePoint

/**
 * ECDSA secret signing key generic over [EcdsaCurveParams].
 */
public class SigningKey<F : PrimeFieldElement<F>, S : PrimeScalar<S>> private constructor(
    public val curve: EcdsaCurveParams<F, S>,
    private val secretScalar: S,
    private val cachedVerifyingKey: VerifyingKey<F, S>,
) {
    /** Return the secret scalar. */
    public fun asScalar(): S = secretScalar

    /** Return the corresponding public [VerifyingKey]. */
    public fun verifyingKey(): VerifyingKey<F, S> = cachedVerifyingKey

    /** Serialize the private scalar as fixed-size big-endian bytes (`curve.scalarByteSize`). */
    public fun toBytes(): ByteArray = secretScalar.toBytes()

    /** Sign raw message [msg] using the curve's default digest and RFC 6979 deterministic nonces. */
    public fun sign(msg: ByteArray): Signature<F, S> =
        signPrehash(curve.defaultDigest(msg))

    /** Sign raw message [msg] and return both [Signature] and [RecoveryId]. */
    public fun signRecoverable(msg: ByteArray): Pair<Signature<F, S>, RecoveryId> =
        signPrehashRecoverable(curve.defaultDigest(msg))

    /** Deterministically sign message prehash [prehash] with RFC 6979. */
    public fun signPrehash(prehash: ByteArray): Signature<F, S> =
        signPrehashRecoverable(prehash).first

    /** Deterministically sign message prehash [prehash] with RFC 6979, returning `(Signature, RecoveryId)`. */
    public fun signPrehashRecoverable(
        prehash: ByteArray,
        additionalData: ByteArray = ByteArray(0),
    ): Pair<Signature<F, S>, RecoveryId> =
        Hazmat.signPrehashedRfc6979(curve, secretScalar, prehash, additionalData)

    /** Deterministically sign [prehash] with RFC 6979 using an explicit hash function descriptor. */
    public fun signPrehashWithDigest(
        prehash: ByteArray,
        blockSize: Int,
        outputSize: Int,
        algName: String,
        digestFn: (ByteArray) -> ByteArray,
        additionalData: ByteArray = ByteArray(0),
    ): Signature<F, S> =
        Hazmat
            .signPrehashedRfc6979(
                curve = curve,
                d = secretScalar,
                z = prehash,
                additionalData = additionalData,
                blockSize = blockSize,
                outputSize = outputSize,
                algName = algName,
                digestFn = digestFn,
            ).first

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SigningKey<*, *>) return false
        return constantTimeEq(toBytes(), other.toBytes())
    }

    override fun hashCode(): Int = toBytes().contentHashCode()

    override fun toString(): String = "SigningKey(curve=${curve.digestAlgName})"

    public companion object {
        /** Generate a random [SigningKey] using `getrandom-kotlin`. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> random(
            curve: EcdsaCurveParams<F, S>,
        ): SigningKey<F, S> {
            val buf = ByteArray(curve.scalarByteSize)
            while (true) {
                when (val rngRes = getrandom(buf)) {
                    is GetrandomResult.Ok -> Unit
                    is GetrandomResult.Failure -> throw EcdsaError.InvalidKey("getrandom failed: ${rngRes.error}")
                }
                val scalar = curve.scalarFromBytes(buf)
                if (scalar != null && !scalar.isZero()) {
                    return fromScalar(curve, scalar)
                }
            }
        }

        /** Parse a [SigningKey] from big-endian scalar bytes (`curve.scalarByteSize`). */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromBytes(
            curve: EcdsaCurveParams<F, S>,
            bytes: ByteArray,
        ): SigningKey<F, S> {
            val scalar =
                curve.scalarFromBytes(bytes)
                    ?: throw EcdsaError.InvalidKey("Secret key scalar out of range")
            return fromScalar(curve, scalar)
        }

        /** Create a [SigningKey] from a non-zero scalar [scalar]. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromScalar(
            curve: EcdsaCurveParams<F, S>,
            scalar: S,
        ): SigningKey<F, S> {
            if (scalar.isZero()) {
                throw EcdsaError.ZeroScalar("Secret key scalar must be non-zero")
            }
            val pubAffine = (ProjectivePoint.generator(curve) * scalar).toAffine()
            val vk = VerifyingKey.fromAffine(pubAffine)
            return SigningKey(curve, scalar, vk)
        }
    }
}
