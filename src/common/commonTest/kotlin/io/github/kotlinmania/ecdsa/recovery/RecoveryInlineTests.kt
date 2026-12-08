// port-lint: tests recovery.rs
package io.github.kotlinmania.ecdsa.recovery

import io.github.kotlinmania.ecdsa.EcdsaError
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

public class RecoveryInlineTests {
    @Test
    public fun new() {
        assertEquals(0u.toUByte(), RecoveryId.new(isYOdd = false, isXReduced = false).toByte())
        assertEquals(1u.toUByte(), RecoveryId.new(isYOdd = true, isXReduced = false).toByte())
        assertEquals(2u.toUByte(), RecoveryId.new(isYOdd = false, isXReduced = true).toByte())
        assertEquals(3u.toUByte(), RecoveryId.new(isYOdd = true, isXReduced = true).toByte())
    }

    @Test
    public fun fromByte() {
        for (n in 0u..3u) {
            assertEquals(n.toUByte(), RecoveryId.fromByte(n.toUByte())?.toByte())
        }
        for (n in 4u..255u) {
            assertNull(RecoveryId.fromByte(n.toUByte()))
        }
        assertFailsWith<EcdsaError.InvalidEncoding> {
            RecoveryId(4u.toUByte())
        }
    }

    @Test
    public fun isXReduced() {
        assertFalse(RecoveryId(0u.toUByte()).isXReduced())
        assertFalse(RecoveryId(1u.toUByte()).isXReduced())
        assertTrue(RecoveryId(2u.toUByte()).isXReduced())
        assertTrue(RecoveryId(3u.toUByte()).isXReduced())
    }

    @Test
    public fun isYOdd() {
        assertFalse(RecoveryId(0u.toUByte()).isYOdd())
        assertTrue(RecoveryId(1u.toUByte()).isYOdd())
        assertFalse(RecoveryId(2u.toUByte()).isYOdd())
        assertTrue(RecoveryId(3u.toUByte()).isYOdd())
    }
}
