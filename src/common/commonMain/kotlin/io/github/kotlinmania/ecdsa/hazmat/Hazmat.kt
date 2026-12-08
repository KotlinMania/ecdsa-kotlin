// port-lint: source hazmat.rs
package io.github.kotlinmania.ecdsa.hazmat

import io.github.kotlinmania.ecdsa.EcdsaCurveParams
import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.ecdsa.Signature
import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.primeorder.projective.ProjectivePoint
import io.github.kotlinmania.rfc6979.KGenerator

/**
 * Low-level ECDSA primitives (FIPS 186-4 / RFC 6979).
 */
public object Hazmat {
    /**
     * Sign a prehashed message digest [z] using secret scalar [d] and ephemeral scalar [k].
     */
    public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> signPrehashed(
        curve: EcdsaCurveParams<F, S>,
        d: S,
        k: S,
        z: ByteArray,
    ): Pair<Signature<F, S>, RecoveryId> =
        trySignPrehashed(curve, d, k, z)
            ?: throw EcdsaError.ZeroScalar("ECDSA signing generated a zero r or s component")

    internal fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> trySignPrehashed(
        curve: EcdsaCurveParams<F, S>,
        d: S,
        k: S,
        z: ByteArray,
    ): Pair<Signature<F, S>, RecoveryId>? {
        if (d.isZero() || k.isZero()) {
            throw EcdsaError.ZeroScalar("Signing and ephemeral scalars must be non-zero")
        }
        val zScalar = digestBytesToScalar(curve, z)
        val kInv = k.invert() ?: return null

        val pointR = (ProjectivePoint.generator(curve) * k).toAffine()
        val r = curve.scalarFromFieldElement(pointR.x)
        if (r.isZero()) return null
        val s = kInv * (zScalar + (r * d))
        if (s.isZero()) return null

        var sig = Signature.fromScalars(curve, r, s)
        val xIsReduced = !r.toBytes().contentEquals(pointR.x.toBytes())
        var recIdByte = ((if (xIsReduced) 1 else 0) shl 1) or (if (pointR.y.isOdd()) 1 else 0)

        if (curve.normalizeS && s.isHigh()) {
            sig = sig.normalizeS() ?: sig
            recIdByte = recIdByte xor 1
        }
        return sig to RecoveryId(recIdByte.toUByte())
    }

    /**
     * Deterministically sign prehashed message digest [z] using RFC 6979 nonce generation.
     */
    public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> signPrehashedRfc6979(
        curve: EcdsaCurveParams<F, S>,
        d: S,
        z: ByteArray,
        additionalData: ByteArray = ByteArray(0),
        blockSize: Int = curve.digestBlockSize,
        outputSize: Int = curve.digestOutputSize,
        algName: String = curve.digestAlgName,
        digestFn: (ByteArray) -> ByteArray = curve::defaultDigest,
    ): Pair<Signature<F, S>, RecoveryId> {
        if (d.isZero()) throw EcdsaError.ZeroScalar("Secret scalar d must be non-zero")
        val kgen =
            KGenerator.new(
                blockSize = blockSize,
                outputSize = outputSize,
                algName = algName,
                digestFn = digestFn,
                x = d.toBytes(),
                h = z,
                data = additionalData,
                qBytes = curve.orderBytes,
            )
        val kBytes = ByteArray(curve.scalarByteSize)
        while (true) {
            kgen.fillNextK(kBytes)
            val k = curve.scalarFromBytes(kBytes)
            if (k != null && !k.isZero()) {
                val res = trySignPrehashed(curve, d, k, z)
                if (res != null) return res
            }
        }
    }

    /**
     * Verify [signature] over prehashed digest [z] against public key point [q].
     */
    public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> verifyPrehashed(
        curve: EcdsaCurveParams<F, S>,
        q: ProjectivePoint<F, S>,
        z: ByteArray,
        signature: Signature<F, S>,
    ) {
        if (q.isIdentity()) {
            throw EcdsaError.InvalidKey("Public key cannot be point at infinity")
        }
        val (r, s) = signature.splitScalars()
        if (r.isZero() || s.isZero()) {
            throw EcdsaError.InvalidSignature("Signature components must be non-zero")
        }
        if (curve.normalizeS && s.isHigh()) {
            throw EcdsaError.InvalidSignature("Signature s must be normalized (low-S)")
        }
        val zScalar = digestBytesToScalar(curve, z)
        val sInv = s.invert() ?: throw EcdsaError.InvalidSignature("Signature s is not invertible")
        val u1 = zScalar * sInv
        val u2 = r * sInv

        val combined =
            ProjectivePoint.lincomb(
                curve,
                listOf(
                    ProjectivePoint.generator(curve) to u1,
                    q to u2,
                ),
            )
        if (combined.isIdentity()) {
            throw EcdsaError.InvalidSignature("Verification point is at infinity")
        }
        val rx = curve.scalarFromFieldElement(combined.toAffine().x)
        if (rx != r) {
            throw EcdsaError.InvalidSignature("ECDSA signature verification failed")
        }
    }

    /**
     * Convert a digest byte array [bytes] to a scalar in `[0, n - 1]` per FIPS 186-4 §6.4:
     * keep leftmost `orderBitLength` bits when wider than the curve order, otherwise interpret
     * as a big-endian unsigned integer, then reduce modulo `n`.
     */
    public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> digestBytesToScalar(
        curve: EcdsaCurveParams<F, S>,
        bytes: ByteArray,
    ): S {
        if (bytes.isEmpty()) return curve.scalarZero
        val nBits = curve.orderBitLength
        val blen = bytes.size * 8
        val normalized =
            if (blen > nBits) {
                val nBytes = (nBits + 7) / 8
                val sliced = if (bytes.size > nBytes) bytes.copyOfRange(0, nBytes) else bytes
                val excessBits = (sliced.size * 8) - nBits
                if (excessBits > 0) shiftRightBe(sliced, excessBits) else sliced
            } else {
                bytes
            }
        return curve.scalarFromBytesReduced(normalized)
    }

    private fun shiftRightBe(
        input: ByteArray,
        shift: Int,
    ): ByteArray {
        val out = ByteArray(input.size)
        var carry = 0
        for (i in input.indices) {
            val b = input[i].toInt() and 0xFF
            out[i] = ((b ushr shift) or carry).toByte()
            carry = (b shl (8 - shift)) and 0xFF
        }
        return out
    }
}
