package io.github.kotlinmania.ecdsa

import io.github.kotlinmania.ecdsa.recovery.RecoveryId
import io.github.kotlinmania.ecdsa.signing.SigningKey
import io.github.kotlinmania.ecdsa.verifying.VerifyingKey
import io.github.kotlinmania.primeorder.EquationKind
import io.github.kotlinmania.primeorder.PrimeFieldElement
import io.github.kotlinmania.primeorder.PrimeScalar
import io.github.kotlinmania.sha2.Sha256
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

private class TestField(
    val p: Int,
    raw: Int,
) : PrimeFieldElement<TestField> {
    val v: Int = ((raw % p) + p) % p

    private fun wrap(x: Int) = TestField(p, x)

    private fun powMod(
        base: Int,
        exp: Int,
    ): Int {
        var r = 1
        var b = base % p
        var e = exp
        while (e > 0) {
            if ((e and 1) == 1) r = (r * b) % p
            b = (b * b) % p
            e = e ushr 1
        }
        return r
    }

    override fun add(other: TestField): TestField = wrap(v + other.v)

    override fun sub(other: TestField): TestField = wrap(v - other.v)

    override fun mul(other: TestField): TestField = wrap(v * other.v)

    override fun square(): TestField = wrap(v * v)

    override fun negate(): TestField = wrap(-v)

    override fun invert(): TestField? = if (v == 0) null else wrap(powMod(v, p - 2))

    override fun sqrt(): TestField? {
        val root = powMod(v, (p + 1) / 4)
        return if ((root * root) % p == v) wrap(root) else null
    }

    override fun isZero(): Boolean = v == 0

    override fun isOdd(): Boolean = (v and 1) == 1

    override fun toBytes(): ByteArray = byteArrayOf(v.toByte())

    override fun selfElement(): TestField = this

    override fun equals(other: Any?): Boolean = other is TestField && p == other.p && v == other.v

    override fun hashCode(): Int = 31 * p + v
}

private class TestScalar(
    val n: Int,
    raw: Int,
) : PrimeScalar<TestScalar> {
    val v: Int = ((raw % n) + n) % n

    private fun wrap(x: Int) = TestScalar(n, x)

    private fun powMod(
        base: Int,
        exp: Int,
    ): Int {
        var r = 1
        var b = base % n
        var e = exp
        while (e > 0) {
            if ((e and 1) == 1) r = (r * b) % n
            b = (b * b) % n
            e = e ushr 1
        }
        return r
    }

    override fun add(other: TestScalar): TestScalar = wrap(v + other.v)

    override fun sub(other: TestScalar): TestScalar = wrap(v - other.v)

    override fun mul(other: TestScalar): TestScalar = wrap(v * other.v)

    override fun negate(): TestScalar = wrap(-v)

    override fun invert(): TestScalar? = if (v == 0) null else wrap(powMod(v, n - 2))

    override fun isZero(): Boolean = v == 0

    override fun isHigh(): Boolean = v > (n - 1) / 2

    override fun toBytes(): ByteArray = byteArrayOf(v.toByte())

    override fun bit(index: Int): Int = if (index in 0 until 8) (v ushr index) and 1 else 0

    override fun equals(other: Any?): Boolean = other is TestScalar && n == other.n && v == other.v

    override fun hashCode(): Int = 31 * n + v
}

private class SmallEcdsaCurve(
    override val normalizeS: Boolean = false,
) : EcdsaCurveParams<TestField, TestScalar> {
    private val p = 107
    private val n = 103
    override val fieldZero = TestField(p, 0)
    override val fieldOne = TestField(p, 1)
    override val scalarZero = TestScalar(n, 0)
    override val scalarOne = TestScalar(n, 1)
    override val equationA = TestField(p, 5)
    override val equationB = TestField(p, 2)
    override val equationB3 = TestField(p, 6)
    override val generatorX = TestField(p, 3)
    override val generatorY = TestField(p, 30)
    override val fieldByteSize = 1
    override val scalarByteSize = 1
    override val orderBitLength = 7
    override val orderBytes = byteArrayOf(n.toByte())
    override val equationKind = EquationKind.GENERIC
    override val digestBlockSize = 64
    override val digestOutputSize = 32
    override val digestAlgName = "Sha256"

    override fun defaultDigest(data: ByteArray): ByteArray = Sha256.digest(data)

    override fun fieldFromBytes(bytes: ByteArray): TestField? {
        if (bytes.size != 1) return null
        val x = bytes[0].toInt() and 0xFF
        return if (x < p) TestField(p, x) else null
    }

    override fun fieldFromU64(value: ULong): TestField = TestField(p, value.toInt())

    override fun scalarFromBytes(bytes: ByteArray): TestScalar? {
        if (bytes.size != 1) return null
        val s = bytes[0].toInt() and 0xFF
        return if (s < n) TestScalar(n, s) else null
    }

    override fun scalarFromBytesReduced(bytes: ByteArray): TestScalar {
        var acc = 0
        for (byte in bytes) {
            acc = ((acc shl 8) or (byte.toInt() and 0xFF)) % n
        }
        return TestScalar(n, acc)
    }
}

public class EcdsaTests {
    @Test
    public fun testDeterministicSignVerifyDerAndRecovery() {
        val curve = SmallEcdsaCurve(normalizeS = false)
        val sk = SigningKey.fromBytes(curve, byteArrayOf(17))
        val vk = sk.verifyingKey()
        val msg = "hello kotlinmania ecdsa".encodeToByteArray()

        val (sig1, recId1) = sk.signRecoverable(msg)
        val sig2 = sk.sign(msg)
        assertEquals(sig1, sig2)

        vk.verify(msg, sig1)
        assertFailsWith<EcdsaError.InvalidSignature> {
            vk.verify("tampered".encodeToByteArray(), sig1)
        }

        // DER roundtrip
        val der = sig1.toDer()
        val parsedDer = Signature.fromDer(curve, der)
        assertEquals(sig1, parsedDer)
        vk.verify(msg, parsedDer)

        // Trailing garbage in DER rejected
        assertFailsWith<EcdsaError.InvalidEncoding> {
            Signature.fromDer(curve, der + byteArrayOf(0x00))
        }

        // SEC1 verifying key roundtrip
        val vkFromCompressed = VerifyingKey.fromSec1Bytes(curve, vk.toSec1Bytes(compress = true))
        val vkFromUncompressed = VerifyingKey.fromSec1Bytes(curve, vk.toSec1Bytes(compress = false))
        assertEquals(vk, vkFromCompressed)
        assertEquals(vk, vkFromUncompressed)

        // Public key recovery
        val recovered = VerifyingKey.recoverFromMsg(curve, msg, sig1, recId1)
        assertEquals(vk, recovered)
        val foundRecId = RecoveryId.trialRecoveryFromPrehash(vk, curve.defaultDigest(msg), sig1)
        assertEquals(recId1, foundRecId)
    }

    @Test
    public fun testLowSNormalizationPolicy() {
        val curve = SmallEcdsaCurve(normalizeS = true)
        val sk = SigningKey.fromBytes(curve, byteArrayOf(42))
        val vk = sk.verifyingKey()
        for (i in 1..20) {
            val msg = "message-$i".encodeToByteArray()
            val (sig, recId) = sk.signRecoverable(msg)
            assertTrue(!sig.s.isHigh(), "Signature s should be low-S for normalizeS=true")
            vk.verify(msg, sig)
            assertEquals(vk, VerifyingKey.recoverFromMsg(curve, msg, sig, recId))

            val flipped = Signature.fromScalars(curve, sig.r, -sig.s)
            if (flipped.s.isHigh()) {
                assertFailsWith<EcdsaError.InvalidSignature> {
                    vk.verify(msg, flipped)
                }
            }
        }
    }

    @Test
    public fun testRejectsZeroScalarsAndMalformedDer() {
        val curve = SmallEcdsaCurve()
        assertFailsWith<EcdsaError.ZeroScalar> {
            SigningKey.fromBytes(curve, byteArrayOf(0))
        }
        assertFailsWith<EcdsaError.InvalidSignature> {
            Signature.fromBytes(curve, byteArrayOf(0, 1))
        }
        assertFailsWith<EcdsaError.InvalidSignature> {
            Signature.fromBytes(curve, byteArrayOf(1, 0))
        }
        // Non-minimal DER integer padding rejected by asn1-kotlin
        val nonMinimalDer = byteArrayOf(0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02)
        assertFailsWith<EcdsaError.InvalidEncoding> {
            Signature.fromDer(curve, nonMinimalDer)
        }
        val der = Signature.fromBytes(curve, byteArrayOf(5, 9)).toDer()
        assertContentEquals(byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x09), der)
    }
}
