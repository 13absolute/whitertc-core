package com.whitertc.server.webrtc.testing.harness

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

infix fun <T> T.shouldBe(expected: T) {
    assertEquals(expected, this)
}

infix fun <T> T.shouldNotBe(unexpected: T) {
    assertNotEquals(unexpected, this)
}

fun Boolean.shouldBeTrue() {
    assertTrue(this)
}

fun Boolean.shouldBeFalse() {
    assertFalse(this)
}

fun <T> Collection<T>.shouldNotBeEmpty() {
    assertTrue(this.isNotEmpty(), "Collection should not be empty")
}

fun <T> Collection<T>.shouldBeEmpty() {
    assertTrue(this.isEmpty(), "Collection should be empty, but has ${this.size} elements")
}

fun Double.shouldBeBetween(low: Double, high: Double, tolerance: Double = 0.0) {
    assertTrue(
        this >= (low - tolerance) && this <= (high + tolerance),
        "Expected $this to be between $low and $high (tolerance $tolerance)"
    )
}

infix fun <T : Comparable<T>> T.shouldBeGreaterThan(other: T) {
    assertTrue(this > other, "Expected $this to be greater than $other")
}

infix fun <T : Comparable<T>> T.shouldBeLessThan(other: T) {
    assertTrue(this < other, "Expected $this to be less than $other")
}

infix fun <T : Comparable<T>> T.shouldBeGreaterThanOrEqual(other: T) {
    assertTrue(this >= other, "Expected $this to be greater than or equal to $other")
}

infix fun <T : Comparable<T>> T.shouldBeLessThanOrEqual(other: T) {
    assertTrue(this <= other, "Expected $this to be less than or equal to $other")
}

infix fun <T> Collection<T>.shouldContain(element: T) {
    assertTrue(this.contains(element), "Collection does not contain $element")
}

fun <T> Collection<T>.shouldContainAll(vararg elements: T) {
    assertTrue(this.containsAll(elements.toList()), "Collection does not contain all elements: ${elements.toList()}")
}

infix fun <T> Collection<T>.shouldContainAll(elements: Collection<T>) {
    assertTrue(this.containsAll(elements), "Collection does not contain all elements: $elements")
}

infix fun <T> T.shouldBeIn(collection: Collection<T>) {
    assertTrue(collection.contains(this), "$this is not in $collection")
}

@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class DisplayName(val value: String)

inline fun <reified T : Throwable> shouldThrow(block: () -> Unit): T {
    try {
        block()
        throw AssertionError("Expected exception of type ${T::class.simpleName} but nothing was thrown")
    } catch (e: Throwable) {
        if (e is T) return e
        throw AssertionError("Expected exception of type ${T::class.simpleName} but got ${e::class.simpleName}", e)
    }
}
