// port-lint: source verifying.rs
package io.github.kotlinmania.ecdsa.verifying

import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.ecdsa.Signature
import io.github.kotlinmania.ecdsa.hazmat.Hazmat
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.primeorder.affine.AffinePoint

/**
 * ECDSA public verifying key generic over [EcdsaCurveParams].
 */
public class VerifyingKey<F : PrimeFieldElement<F>, S : PrimeScalar<S>> private constructor(
    public val curve: EcdsaCurveParams<F, S>,
    private val point: AffinePoint<F, S>,
) {
    /** Return the inner affine curve point. */
    public fun asAffine(): AffinePoint<F, S> = point

    /** Serialize as SEC1 encoded bytes (compressed or uncompressed). */
    public fun toSec1Bytes(compress: Boolean = false): ByteArray = point.toSec1Bytes(compress)

    /** Verify [signature] over raw [msg] hashed with `curve.defaultDigest`. */
    public fun verify(
        msg: ByteArray,
        signature: Signature<F, S>,
    ) {
        verifyPrehash(curve.defaultDigest(msg), signature)
    }

    /** Verify [signature] over message prehash [prehash]. */
    public fun verifyPrehash(
        prehash: ByteArray,
        signature: Signature<F, S>,
    ) {
        Hazmat.verifyPrehashed(curve, point.toProjective(), prehash, signature)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VerifyingKey<*, *>) return false
        return point == other.point
    }

    override fun hashCode(): Int = point.hashCode()

    override fun toString(): String = "VerifyingKey(curve=${curve.digestAlgName}, point=$point)"

    public companion object {
        /** Create a [VerifyingKey] from a non-identity [AffinePoint]. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromAffine(
            affine: AffinePoint<F, S>,
        ): VerifyingKey<F, S> {
            if (affine.isIdentity()) {
                throw EcdsaError.InvalidKey("VerifyingKey point cannot be identity")
            }
            @Suppress("UNCHECKED_CAST")
            val curve =
                affine.params as? EcdsaCurveParams<F, S>
                    ?: throw EcdsaError.InvalidKey("AffinePoint params must implement EcdsaCurveParams")
            return VerifyingKey(curve, affine)
        }

        /** Parse a [VerifyingKey] from compressed or uncompressed SEC1 bytes. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromSec1Bytes(
            curve: EcdsaCurveParams<F, S>,
            bytes: ByteArray,
        ): VerifyingKey<F, S> {
            val pt =
                AffinePoint.fromSec1Bytes(curve, bytes)
                    ?: throw EcdsaError.InvalidKey("Invalid SEC1 verifying key encoding")
            return fromAffine(pt)
        }

        /** Recover a [VerifyingKey] from raw [msg] (hashed with curve's default digest), [signature], and [recoveryId]. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> recoverFromMsg(
            curve: EcdsaCurveParams<F, S>,
            msg: ByteArray,
            signature: Signature<F, S>,
            recoveryId: RecoveryId,
        ): VerifyingKey<F, S> = recoverFromPrehash(curve, curve.defaultDigest(msg), signature, recoveryId)

        /** Recover a [VerifyingKey] from [prehash], [signature], and [recoveryId]. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> recoverFromPrehash(
            curve: EcdsaCurveParams<F, S>,
            prehash: ByteArray,
            signature: Signature<F, S>,
            recoveryId: RecoveryId,
        ): VerifyingKey<F, S> {
            val pt = RecoveryId.recoverPoint(curve, prehash, signature, recoveryId)
            return VerifyingKey(curve, pt)
        }
    }
}
