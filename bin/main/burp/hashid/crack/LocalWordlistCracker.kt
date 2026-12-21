package burp.hashid.crack

import org.bouncycastle.crypto.digests.MD4Digest
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicLongArray

enum class CrackAlgorithm(val label: String) {
    MD5("MD5"),
    SHA1("SHA-1"),
    SHA224("SHA-224"),
    SHA256("SHA-256"),
    SHA384("SHA-384"),
    SHA512("SHA-512"),
    SHA3_256("SHA3-256"),
    NTLM("NTLM"),
    ;

    companion object {
        fun candidatesForHexLength(hexLen: Int): List<CrackAlgorithm> = when (hexLen) {
            32 -> listOf(MD5, NTLM)
            40 -> listOf(SHA1)
            56 -> listOf(SHA224)
            64 -> listOf(SHA256, SHA3_256)
            96 -> listOf(SHA384)
            128 -> listOf(SHA512)
            else -> emptyList()
        }

        fun fromDetectedAlgorithmName(name: String): CrackAlgorithm? =
            values().firstOrNull { it.label.equals(name, ignoreCase = true) }
    }
}

data class CrackResult(
    val algorithm: CrackAlgorithm,
    val plaintext: String,
    val wordlistSource: String,
    val linesScanned: Long,
)

data class CrackProgress(
    val wordsScanned: Long,
    val bytesScanned: Long,
    val totalBytes: Long,
    val elapsedMillis: Long,
    val threadCount: Int,
)

/** Local dictionary attack with no network access. */
object LocalWordlistCracker {

    private const val PARALLEL_MIN_FILE_BYTES = 4L * 1024 * 1024

    fun crack(
        targetHex: String,
        algorithms: List<CrackAlgorithm>,
        wordlistFiles: List<File>,
        maxLines: Long = Long.MAX_VALUE,
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
        salt: SaltConfiguration? = null,
    ): CrackResult? {
        val target = targetHex.trim().lowercase()
        val effectiveAlgorithms = algorithms.filter { salt == null || it != CrackAlgorithm.NTLM }
        if (effectiveAlgorithms.isEmpty()) return null
        val startTime = System.currentTimeMillis()
        val digests = effectiveAlgorithms.associateWith { createDigest(it) }

        for (file in wordlistFiles) {
            if (!file.isFile) continue
            val totalBytes = file.length()
            var scanned = 0L
            var lastReportedBytes = 0L
            val counting = CountingInputStream(file.inputStream())
            BufferedReader(InputStreamReader(counting, StandardCharsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null && scanned < maxLines) {
                    if (scanned % 1_000 == 0L &&
                        (Thread.currentThread().isInterrupted || isCancelled?.invoke() == true)
                    ) return null
                    val word = line
                    for (algo in effectiveAlgorithms) {
                        if (bytesToHex(digestWith(digests.getValue(algo), word, algo, salt)) == target) {
                            return CrackResult(algo, word, file.absolutePath, scanned + 1)
                        }
                    }
                    scanned++
                    if (onProgress != null && counting.bytesRead - lastReportedBytes >= 1_000_000) {
                        lastReportedBytes = counting.bytesRead
                        onProgress(CrackProgress(scanned, counting.bytesRead, totalBytes, System.currentTimeMillis() - startTime, 1))
                    }
                    line = reader.readLine()
                }
            }
        }
        return null
    }

    /** Splits large wordlists into line-aligned ranges. The first match stops all workers. */
    fun crackParallel(
        targetHex: String,
        algorithms: List<CrackAlgorithm>,
        wordlistFile: File,
        threadCount: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 8),
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
        salt: SaltConfiguration? = null,
    ): CrackResult? {
        if (!wordlistFile.isFile) return null
        val effectiveAlgorithms = algorithms.filter { salt == null || it != CrackAlgorithm.NTLM }
        val totalBytes = wordlistFile.length()
        if (threadCount <= 1 || totalBytes < PARALLEL_MIN_FILE_BYTES || effectiveAlgorithms.isEmpty()) {
            return crack(
                targetHex, effectiveAlgorithms, listOf(wordlistFile),
                onProgress = onProgress, isCancelled = isCancelled, salt = salt,
            )
        }

        val target = targetHex.trim().lowercase()
        val chunks = splitIntoLineAlignedChunks(wordlistFile, threadCount)
        if (chunks.size <= 1) {
            return crack(
                targetHex, effectiveAlgorithms, listOf(wordlistFile),
                onProgress = onProgress, isCancelled = isCancelled, salt = salt,
            )
        }

        val startTime = System.currentTimeMillis()
        val chunkBytesScanned = AtomicLongArray(chunks.size)
        val wordsScannedTotal = AtomicLong(0)
        val stopAll = AtomicBoolean(false)
        val lastProgressNanos = AtomicLong(0)

        fun reportProgress(force: Boolean = false) {
            if (onProgress == null) return
            val now = System.nanoTime()
            if (!force) {
                val previous = lastProgressNanos.get()
                if (now - previous < TimeUnit.MILLISECONDS.toNanos(150)) return
                if (!lastProgressNanos.compareAndSet(previous, now)) return
            } else {
                lastProgressNanos.set(now)
            }
            var sum = 0L
            for (i in 0 until chunkBytesScanned.length()) sum += chunkBytesScanned.get(i)
            onProgress(CrackProgress(wordsScannedTotal.get(), sum, totalBytes, System.currentTimeMillis() - startTime, chunks.size))
        }

        val executor = Executors.newFixedThreadPool(chunks.size)
        val futures = mutableListOf<Future<CrackResult?>>()
        try {
            val completionService = ExecutorCompletionService<CrackResult?>(executor)
            chunks.forEachIndexed { index, range ->
                futures += completionService.submit(
                    Callable<CrackResult?> {
                        scanChunk(
                            wordlistFile,
                            range,
                            index,
                            chunks.size,
                            target,
                            effectiveAlgorithms,
                            salt,
                            chunkBytesScanned,
                            wordsScannedTotal,
                            stopAll,
                            isCancelled,
                            { reportProgress() },
                        )
                    },
                )
            }

            var remaining = futures.size
            while (remaining > 0) {
                if (Thread.currentThread().isInterrupted || isCancelled?.invoke() == true) {
                    stopAll.set(true)
                    futures.forEach { it.cancel(true) }
                    return null
                }

                // Poll so cancellation is still observed while workers are running.
                val completed = completionService.poll(100, TimeUnit.MILLISECONDS) ?: continue
                remaining--
                val chunkResult = try {
                    completed.get()
                } catch (_: CancellationException) {
                    null
                }
                if (chunkResult != null) {
                    stopAll.set(true)
                    futures.forEach { if (it !== completed) it.cancel(true) }
                    return chunkResult
                }
            }
            reportProgress(force = true)
            return null
        } finally {
            stopAll.set(true)
            futures.forEach { it.cancel(true) }
            executor.shutdownNow()
        }
    }

    private fun scanChunk(
        file: File,
        range: LongRange,
        chunkIndex: Int,
        totalChunks: Int,
        target: String,
        algorithms: List<CrackAlgorithm>,
        salt: SaltConfiguration?,
        chunkBytesScanned: AtomicLongArray,
        wordsScannedTotal: AtomicLong,
        stopAll: AtomicBoolean,
        isCancelled: (() -> Boolean)?,
        reportProgress: () -> Unit,
    ): CrackResult? {
        val chunkLength = range.last - range.first + 1
        if (chunkLength <= 0) return null

        val raw = FileInputStream(file)
        var toSkip = range.first
        while (toSkip > 0) {
            if (Thread.currentThread().isInterrupted || stopAll.get() || isCancelled?.invoke() == true) {
                raw.close()
                return null
            }
            val skipped = raw.skip(toSkip)
            if (skipped <= 0) break
            toSkip -= skipped
        }
        // BufferedReader reads ahead, so the stream itself must stop at the chunk boundary.
        val counting = BoundedCountingInputStream(raw, chunkLength)
        val source = "${file.absolutePath} [chunk ${chunkIndex + 1}/$totalChunks, starting at byte ${range.first}]"
        val digests = algorithms.associateWith { createDigest(it) }

        var localWords = 0L
        var lastReportedLocal = 0L
        BufferedReader(InputStreamReader(counting, StandardCharsets.UTF_8)).use { reader ->
            var line = reader.readLine()
            while (line != null) {
                if (localWords % 256 == 0L &&
                    (Thread.currentThread().isInterrupted || stopAll.get() || isCancelled?.invoke() == true)
                ) {
                    return null
                }
                val word = line
                for (algo in algorithms) {
                    if (bytesToHex(digestWith(digests.getValue(algo), word, algo, salt)) == target) {
                        chunkBytesScanned.set(chunkIndex, counting.bytesRead)
                        return CrackResult(algo, word, source, localWords + 1)
                    }
                }
                localWords++
                wordsScannedTotal.incrementAndGet()
                if (counting.bytesRead - lastReportedLocal >= 250_000) {
                    lastReportedLocal = counting.bytesRead
                    chunkBytesScanned.set(chunkIndex, counting.bytesRead)
                    reportProgress()
                }
                line = reader.readLine()
            }
        }
        chunkBytesScanned.set(chunkIndex, chunkLength)
        reportProgress()
        return null
    }

    private fun splitIntoLineAlignedChunks(file: File, desiredChunks: Int): List<LongRange> {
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

    private class CountingInputStream(private val delegate: InputStream) : InputStream() {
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

    private class BoundedCountingInputStream(private val delegate: InputStream, private val limit: Long) : InputStream() {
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

    fun digestHex(word: String, algorithm: CrackAlgorithm, salt: SaltConfiguration? = null): String =
        bytesToHex(digestWith(createDigest(algorithm), word, algorithm, salt))

    /**
     * One JCA [MessageDigest.getInstance] (or MD4Digest) call per algorithm, reused for every word in a chunk.
     * Looking an algorithm up fresh per word serializes millions of calls/sec per thread through the JCA
     * provider registry, which under 8 parallel threads on a large wordlist dominates wall-clock time badly
     * enough to look like a hang, and salted runs always hit this path (NTLM, which doesn't, skips it).
     */
    private fun createDigest(algorithm: CrackAlgorithm): Any =
        if (algorithm == CrackAlgorithm.NTLM) MD4Digest() else MessageDigest.getInstance(algorithm.label)

    private fun digestWith(digest: Any, word: String, algorithm: CrackAlgorithm, salt: SaltConfiguration?): ByteArray {
        if (algorithm == CrackAlgorithm.NTLM) {
            require(salt == null) { "NTLM does not have a standard salted form" }
            val md4 = digest as MD4Digest
            md4.reset()
            val utf16le = word.toByteArray(StandardCharsets.UTF_16LE)
            md4.update(utf16le, 0, utf16le.size)
            val out = ByteArray(md4.digestSize)
            md4.doFinal(out, 0)
            return out
        }
        val md = digest as MessageDigest
        md.reset()
        return salt?.digest(md, word) ?: md.digest(word.toByteArray(StandardCharsets.UTF_8))
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format("%02x", b))
        return sb.toString()
    }
}
