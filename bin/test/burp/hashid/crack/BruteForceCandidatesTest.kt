package burp.hashid.crack

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class BruteForceCandidatesTest {

    @Test
    fun `counts candidates for a single length`() {
        val candidates = BruteForceCandidates("ab", 2, 2)
        assertEquals(4L, candidates.totalCount) // aa, ab, ba, bb
    }

    @Test
    fun `counts candidates across a length range`() {
        val candidates = BruteForceCandidates("ab", 1, 2)
        assertEquals(2L + 4L, candidates.totalCount) // a, b, aa, ab, ba, bb
    }

    @Test
    fun `generates candidates shortest length first, in lexicographic order within a length`() {
        val candidates = BruteForceCandidates("ab", 1, 2)
        val all = (0 until candidates.totalCount).map { candidates.candidateAt(it) }
        assertEquals(listOf("a", "b", "aa", "ab", "ba", "bb"), all)
    }

    @Test
    fun `digit charset enumerates in numeric order`() {
        val candidates = BruteForceCandidates("0123456789", 2, 2)
        assertEquals("00", candidates.candidateAt(0))
        assertEquals("01", candidates.candidateAt(1))
        assertEquals("99", candidates.candidateAt(99))
        assertEquals(100L, candidates.totalCount)
    }

    @Test
    fun `candidateAt throws past the end of the space`() {
        val candidates = BruteForceCandidates("ab", 1, 1)
        assertThrows(IndexOutOfBoundsException::class.java) { candidates.candidateAt(2) }
    }

    @Test
    fun `rejects an empty charset`() {
        assertThrows(IllegalArgumentException::class.java) { BruteForceCandidates("", 1, 4) }
    }

    @Test
    fun `rejects maxLength below minLength`() {
        assertThrows(IllegalArgumentException::class.java) { BruteForceCandidates("ab", 4, 1) }
    }

    @Test
    fun `an absurdly large charset and length overflows rather than hanging`() {
        assertThrows(ArithmeticException::class.java) { BruteForceCandidates((0x20..0x7e).joinToString("") { it.toChar().toString() }, 20, 20).totalCount }
    }

    @Test
    fun `splitIndexRanges covers the whole space with no overlap`(): Unit {
        val ranges = BruteForceCandidates.splitIndexRanges(1000L, 7)
        assertEquals(0L, ranges.first().first)
        assertEquals(999L, ranges.last().last)
        for (i in 1 until ranges.size) assertEquals(ranges[i - 1].last + 1, ranges[i].first)
    }

    @Test
    fun `splitIndexRanges never produces more ranges than requested`() {
        val ranges = BruteForceCandidates.splitIndexRanges(3L, 8)
        assertEquals(3, ranges.size)
    }
}
