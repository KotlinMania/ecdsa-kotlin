// port-lint: source recovery.rs
package io.github.kotlinmania.ecdsa.recovery

import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.ecdsa.Signature
import io.github.kotlinmania.ecdsa.hazmat.Hazmat
import io.github.kotlinmania.ecdsa.verifying.VerifyingKey
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.primeorder.affine.AffinePoint
import io.github.kotlinmania.primeorder.projective.ProjectivePoint

/**
 * Recovery IDs (`0..=3`) encoding whether `R.y` is odd (bit 0) and whether `R.x` overflowed
 * curve order `n` (bit 1).
 */
public data class RecoveryId(
    private val value: UByte,
) {
    init {
        if (value > MAX) {
            throw EcdsaError.InvalidEncoding("RecoveryId must be in 0..3, got $value")
        }
    }

    public fun isXReduced(): Boolean = (value.toInt() and 0b10) != 0

    public fun isYOdd(): Boolean = (value.toInt() and 0b01) != 0

    public fun toByte(): UByte = value

    public companion object {
        public val MAX: UByte = 3u.toUByte()

        public fun new(
            isYOdd: Boolean,
            isXReduced: Boolean,
        ): RecoveryId = RecoveryId((((if (isXReduced) 1 else 0) shl 1) or (if (isYOdd) 1 else 0)).toUByte())

        public fun fromByte(byte: UByte): RecoveryId? =
            if (byte <= MAX) RecoveryId(byte) else null

        /** Determine the matching [RecoveryId] by verifying and testing candidates `0..3`. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> trialRecoveryFromPrehash(
            verifyingKey: VerifyingKey<F, S>,
            prehash: ByteArray,
            signature: Signature<F, S>,
        ): RecoveryId {
            verifyingKey.verifyPrehash(prehash, signature)
            val expectedPoint = verifyingKey.asAffine()
            for (id in 0..3) {
                val recId = RecoveryId(id.toUByte())
                val candidate = tryRecoverPoint(verifyingKey.curve, prehash, signature, recId)
                if (candidate == expectedPoint) {
                    return recId
                }
            }
            throw EcdsaError.RecoveryFailed("No valid recovery ID found")
        }

        internal fun addBeUnsigned(
            a: ByteArray,
            b: ByteArray,
        ): ByteArray? {
            val len = maxOf(a.size, b.size)
            val out = ByteArray(len)
            var carry = 0
            for (i in 0 until len) {
                val av = if (i < a.size) a[a.size - 1 - i].toInt() and 0xFF else 0
                val bv = if (i < b.size) b[b.size - 1 - i].toInt() and 0xFF else 0
                val sum = av + bv + carry
                out[len - 1 - i] = (sum and 0xFF).toByte()
                carry = sum ushr 8
            }
            return if (carry != 0) null else out
        }

        internal fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> reconstructRxBytes(
            curve: EcdsaCurveParams<F, S>,
            r: S,
            recoveryId: RecoveryId,
        ): ByteArray? {
            val rBytes = r.toBytes()
            if (!recoveryId.isXReduced()) return rBytes
            return addBeUnsigned(rBytes, curve.orderBytes)
        }

        internal fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> tryRecoverPoint(
            curve: EcdsaCurveParams<F, S>,
            prehash: ByteArray,
            signature: Signature<F, S>,
            recoveryId: RecoveryId,
        ): AffinePoint<F, S>? {
            val (r, s) = signature.splitScalars()
            val z = Hazmat.digestBytesToScalar(curve, prehash)
            val rxBytes = reconstructRxBytes(curve, r, recoveryId) ?: return null
            val rPoint = AffinePoint.decompress(curve, rxBytes, recoveryId.isYOdd())?.toProjective() ?: return null
            val rInv = r.invert() ?: return null
            val u1 = -(rInv * z)
            val u2 = rInv * s
            val pk =
                ProjectivePoint.lincomb(
                    curve,
                    listOf(
                        ProjectivePoint.generator(curve) to u1,
                        rPoint to u2,
                    ),
                )
            val affine = pk.toAffine()
            return if (affine.isIdentity()) null else affine
        }

        internal fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> recoverPoint(
            curve: EcdsaCurveParams<F, S>,
            prehash: ByteArray,
            signature: Signature<F, S>,
            recoveryId: RecoveryId,
        ): AffinePoint<F, S> =
            tryRecoverPoint(curve, prehash, signature, recoveryId)
                ?: throw EcdsaError.RecoveryFailed("Public key recovery failed")
    }
}
