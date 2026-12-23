package burp.hashid.crack

import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile

/**
 * Line-aligned file chunking shared by every parallel wordlist scanner (hash cracking, JWT secret
 * cracking, ...). Pulled out of [LocalWordlistCracker] verbatim: the chunk-boundary and bounded-read
 * logic here was the source of a hard-to-reproduce hang (see [BoundedCountingInputStream]'s doc), so
 * it is reused rather than re-implemented per cracker.
 */
internal object WordlistChunking {

    fun splitIntoLineAlignedChunks(file: File, desiredChunks: Int): List<LongRange> {
        val length = file.length()
        if (desiredChunks <= 1 || length <= 0) return listOf(0L until length)
        val rawBoundaries = (1 until desiredChunks).map { i -> length * i / desiredChunks }
        val aligned = rawBoundaries.map { alignToNextLineStart(file, it) }.filter { it in 1 until length }.distinct().sorted()
        val starts = listOf(0L) + aligned
        val ends = aligned + listOf(length)
        return starts.zip(ends).mapNotNull { (s, e) -> if (s < e) s until e else null }
    }

    private fun alignToNextLineStart(file: File, rawOffset: Long): Long {
        RandomAccessFile(file, "r").use { raf ->
            raf.seek(rawOffset)
            var pos = rawOffset
            while (true) {
                val b = raf.read()
                if (b == -1) return file.length()
                pos++
                if (b == '\n'.code) return pos
            }
        }
    }

    class CountingInputStream(private val delegate: InputStream) : InputStream() {
        var bytesRead: Long = 0
            private set

        override fun read(): Int {
            val b = delegate.read()
            if (b != -1) bytesRead++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = delegate.read(b, off, len)
            if (n > 0) bytesRead += n
            return n
        }

        override fun close() = delegate.close()
    }

    /**
     * A [BufferedReader] reads ahead in ~8KB blocks regardless of line length, so a plain byte
     * counter used as a loop-continuation condition races ahead of the lines actually returned by
     * readLine() and a chunk's scan stops after only its first buffer's worth of lines. This stream
     * instead presents a clean, correct EOF exactly at the chunk's byte boundary.
     */
    class BoundedCountingInputStream(private val delegate: InputStream, private val limit: Long) : InputStream() {
        var bytesRead: Long = 0
            private set

        override fun read(): Int {
            if (Thread.currentThread().isInterrupted) return -1
            if (bytesRead >= limit) return -1
            val b = delegate.read()
            if (b != -1) bytesRead++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (Thread.currentThread().isInterrupted) return -1
            val allowed = (limit - bytesRead).coerceAtMost(len.toLong())
            if (allowed <= 0) return -1
            val n = delegate.read(b, off, allowed.toInt())
            if (n > 0) bytesRead += n
            return n
        }

        override fun close() = delegate.close()
    }
}
