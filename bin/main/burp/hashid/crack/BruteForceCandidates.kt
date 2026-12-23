package burp.hashid.crack

/**
 * Every string over [charset] with length in [minLength]..[maxLength], shortest first - the same
 * ordering Burp Intruder's own "Brute forcer" payload type uses. There's no public Montoya API to
 * call into that payload type directly (it only lets an extension *supply* payloads to Intruder,
 * not consume Intruder's own generators), so this reimplements the same idea as a candidate source
 * for the local crackers: candidates are generated on demand from a linear index (a mixed-radix
 * number), so a huge space can be split into index ranges across threads without ever being
 * materialized as a list or a file.
 */
class BruteForceCandidates(charsetText: String, val minLength: Int, val maxLength: Int) {

    val charset: List<Char> = charsetText.toList().distinct()

    init {
        require(charset.isNotEmpty()) { "Charset must not be empty" }
        require(minLength >= 1) { "Minimum length must be at least 1" }
        require(maxLength >= minLength) { "Maximum length must be at least the minimum length" }
    }

    /** Total candidates across every length in range. Throws [ArithmeticException] if that overflows a Long. */
    val totalCount: Long by lazy {
        (minLength..maxLength).fold(0L) { sum, length -> Math.addExact(sum, countForLength(length)) }
    }

    fun describe(): String = "\"${String(charset.toCharArray())}\", $minLength-$maxLength chars, ${"%,d".format(totalCount)} candidates"

    /** The 0-based [globalIndex]-th candidate across the whole min..max length space, shortest lengths first. */
    fun candidateAt(globalIndex: Long): String {
        var remaining = globalIndex
        for (length in minLength..maxLength) {
            val count = countForLength(length)
            if (remaining < count) return stringForIndex(remaining, length)
            remaining -= count
        }
        throw IndexOutOfBoundsException("index $globalIndex is out of range (total=$totalCount)")
    }

    private fun countForLength(length: Int): Long {
        var count = 1L
        repeat(length) { count = Math.multiplyExact(count, charset.size.toLong()) }
        return count
    }

    private fun stringForIndex(index: Long, length: Int): String {
        var n = index
        val base = charset.size
        val chars = CharArray(length)
        for (i in length - 1 downTo 0) {
            chars[i] = charset[(n % base).toInt()]
            n /= base
        }
        return String(chars)
    }

    companion object {
        /** Splits `[0, total)` into contiguous, roughly-equal ranges - no line alignment to worry about, unlike a file. */
        fun splitIndexRanges(total: Long, desiredChunks: Int): List<LongRange> {
            if (desiredChunks <= 1 || total <= 0) return listOf(0L until total)
            val chunkSize = (total + desiredChunks - 1) / desiredChunks
            return (0 until desiredChunks).mapNotNull { i ->
                val start = i * chunkSize
                val end = minOf(start + chunkSize, total)
                if (start < end) start until end else null
            }
        }
    }
}
