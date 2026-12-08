package io.github.kotlinmania.ecdsa

import io.github.kotlinmania.constanttimeeq.constantTimeEq
import io.github.kotlinmania.ecdsa.der.DerSignatureCodec
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar

/**
 * Fixed-size IEEE P1363 ECDSA signature `(r, s)` generic over curve scalar types.
 */
public class Signature<F : PrimeFieldElement<F>, S : PrimeScalar<S>> private constructor(
    public val curve: EcdsaCurveParams<F, S>,
    public val r: S,
    public val s: S,
) {
    /** Return `(r, s)` as big-endian byte arrays. */
    public fun splitBytes(): Pair<ByteArray, ByteArray> = r.toBytes() to s.toBytes()

    /** Return `(r, s)` scalar components. */
    public fun splitScalars(): Pair<S, S> = r to s

    /** Serialize as fixed-size `r || s` big-endian bytes (`2 * scalarByteSize`). */
    public fun toBytes(): ByteArray = r.toBytes() + s.toBytes()

    /** Serialize as an ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`. */
    public fun toDer(): ByteArray = DerSignatureCodec.encode(r.toBytes(), s.toBytes())

    /** Return normalized low-S signature if `s` is high, or `null` if already normalized. */
    public fun normalizeS(): Signature<F, S>? =
        if (s.isHigh()) {
            Signature(curve, r, -s)
        } else {
            null
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Signature<*, *>) return false
        return constantTimeEq(r.toBytes(), other.r.toBytes()) &&
            constantTimeEq(s.toBytes(), other.s.toBytes())
    }

    override fun hashCode(): Int {
        var result = r.toBytes().contentHashCode()
        result = 31 * result + s.toBytes().contentHashCode()
        return result
    }

    override fun toString(): String = "Signature(size=${toBytes().size})"

    public companion object {
        /** Create a [Signature] from scalar components, rejecting zero scalars. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromScalars(
            curve: EcdsaCurveParams<F, S>,
            r: S,
            s: S,
        ): Signature<F, S> {
            if (r.isZero() || s.isZero()) {
                throw EcdsaError.InvalidSignature("Signature components r and s must be non-zero")
            }
            return Signature(curve, r, s)
        }

        /** Parse a fixed-size IEEE P1363 `r || s` signature. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromBytes(
            curve: EcdsaCurveParams<F, S>,
            bytes: ByteArray,
        ): Signature<F, S> {
            val half = curve.scalarByteSize
            if (bytes.size != half * 2) {
                throw EcdsaError.InvalidSignature("Expected ${half * 2} signature bytes, got ${bytes.size}")
            }
            val r =
                curve.scalarFromBytes(bytes.copyOfRange(0, half))
                    ?: throw EcdsaError.InvalidSignature("Signature r out of scalar range")
            val s =
                curve.scalarFromBytes(bytes.copyOfRange(half, half * 2))
                    ?: throw EcdsaError.InvalidSignature("Signature s out of scalar range")
            return fromScalars(curve, r, s)
        }

        /** Parse fixed-size `r || s` byte components. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromSlice(
            curve: EcdsaCurveParams<F, S>,
            rBytes: ByteArray,
            sBytes: ByteArray,
        ): Signature<F, S> {
            val r =
                curve.scalarFromBytes(rBytes)
                    ?: throw EcdsaError.InvalidSignature("Signature r out of scalar range")
            val s =
                curve.scalarFromBytes(sBytes)
                    ?: throw EcdsaError.InvalidSignature("Signature s out of scalar range")
            return fromScalars(curve, r, s)
        }

        /** Parse an ASN.1 DER `ECDSA-Sig-Value` signature. */
        public fun <F : PrimeFieldElement<F>, S : PrimeScalar<S>> fromDer(
            curve: EcdsaCurveParams<F, S>,
            derBytes: ByteArray,
        ): Signature<F, S> {
            val (rRaw, sRaw) = DerSignatureCodec.decode(derBytes, curve.scalarByteSize)
            val rPadded = leftPad(rRaw, curve.scalarByteSize)
            val sPadded = leftPad(sRaw, curve.scalarByteSize)
            return fromSlice(curve, rPadded, sPadded)
        }

        private fun leftPad(
            src: ByteArray,
            width: Int,
        ): ByteArray {
            if (src.size == width) return src
            if (src.size > width) throw EcdsaError.InvalidEncoding("Scalar component exceeds curve width")
            val out = ByteArray(width)
            src.copyInto(out, destinationOffset = width - src.size)
            return out
        }
    }
}
