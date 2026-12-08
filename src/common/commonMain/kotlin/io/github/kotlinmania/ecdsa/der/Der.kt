// port-lint: source der.rs
package io.github.kotlinmania.ecdsa.der

import io.github.kotlinmania.asn1.parser.parseSingleBytes
import io.github.kotlinmania.asn1.types.BigUint
import io.github.kotlinmania.asn1.types.Sequence
import io.github.kotlinmania.asn1.types.SequenceWriter
import io.github.kotlinmania.asn1.writer.writeSingleBytes
import io.github.kotlinmania.ecdsa.EcdsaError
import io.github.kotlinmania.rustlang.core.result.Result

/**
 * ASN.1 DER encoder and decoder for RFC 5912 `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
 */
public object DerSignatureCodec {
    /**
     * Encode positive big-endian scalar components [rBytes] and [sBytes] as minimal DER SEQUENCE.
     */
    public fun encode(
        rBytes: ByteArray,
        sBytes: ByteArray,
    ): ByteArray {
        val rInt = toDerUnsignedBytes(rBytes)
        val sInt = toDerUnsignedBytes(sBytes)
        val rAsn1 =
            BigUint.new(List(rInt.size) { i -> rInt[i].toUByte() })
                ?: throw EcdsaError.InvalidEncoding("Invalid DER INTEGER for r")
        val sAsn1 =
            BigUint.new(List(sInt.size) { i -> sInt[i].toUByte() })
                ?: throw EcdsaError.InvalidEncoding("Invalid DER INTEGER for s")

        val seqWriter =
            SequenceWriter { w ->
                when (val rRes = w.writeElement(rAsn1, BigUint)) {
                    is Result.Ok -> w.writeElement(sAsn1, BigUint)
                    is Result.Err -> rRes
                }
            }
        return when (val outRes = writeSingleBytes(seqWriter, SequenceWriter)) {
            is Result.Ok -> outRes.okValue()
            is Result.Err -> throw EcdsaError.InvalidEncoding("Failed to encode DER ECDSA signature")
        }
    }

    /**
     * Decode DER `ECDSA-Sig-Value` and return `(r, s)` trimmed big-endian magnitudes (at most [maxScalarBytes]).
     */
    public fun decode(
        derBytes: ByteArray,
        maxScalarBytes: Int,
    ): Pair<ByteArray, ByteArray> {
        val seq =
            when (val seqRes = parseSingleBytes(derBytes, Sequence)) {
                is Result.Ok -> seqRes.okValue()
                is Result.Err -> throw EcdsaError.InvalidEncoding("Malformed DER ECDSA signature")
            }
        val parsed =
            seq.parse { inner ->
                val rInt =
                    when (val rRes = inner.readElement(BigUint)) {
                        is Result.Ok -> rRes.okValue()
                        is Result.Err -> return@parse Result.Err(rRes.errValue())
                    }
                val sInt =
                    when (val sRes = inner.readElement(BigUint)) {
                        is Result.Ok -> sRes.okValue()
                        is Result.Err -> return@parse Result.Err(sRes.errValue())
                    }
                Result.Ok(trimLeadingZero(rInt.asBytes()) to trimLeadingZero(sInt.asBytes()))
            }
        return when (parsed) {
            is Result.Ok -> {
                val (r, s) = parsed.okValue()
                if (r.isEmpty() || s.isEmpty() || r.size > maxScalarBytes || s.size > maxScalarBytes) {
                    throw EcdsaError.InvalidSignature("DER ECDSA scalar magnitude invalid")
                }
                r to s
            }
            is Result.Err -> throw EcdsaError.InvalidEncoding("Malformed DER ECDSA signature")
        }
    }

    private fun toDerUnsignedBytes(bytes: ByteArray): ByteArray {
        var firstNonZero = 0
        while (firstNonZero < bytes.size && bytes[firstNonZero].toInt() == 0) {
            firstNonZero++
        }
        if (firstNonZero == bytes.size) {
            return byteArrayOf(0x00)
        }
        val slice = bytes.copyOfRange(firstNonZero, bytes.size)
        return if ((slice[0].toInt() and 0x80) != 0) {
            byteArrayOf(0x00) + slice
        } else {
            slice
        }
    }

    private fun trimLeadingZero(bytes: List<UByte>): ByteArray {
        if (bytes.isEmpty()) return ByteArray(0)
        val start = if (bytes[0] == 0u.toUByte()) 1 else 0
        val out = ByteArray(bytes.size - start)
        for (i in out.indices) {
            out[i] = bytes[start + i].toByte()
        }
        return out
    }
}
