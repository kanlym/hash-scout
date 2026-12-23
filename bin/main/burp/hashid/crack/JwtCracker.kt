package burp.hashid.crack

import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicLongArray
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class JwtAlgorithm(val label: String, val macAlgorithm: String) {
    HS256("HS256", "HmacSHA256"),
    HS384("HS384", "HmacSHA384"),
    HS512("HS512", "HmacSHA512"),
    ;

    companion object {
        fun fromHeaderAlg(alg: String?): JwtAlgorithm? = values().firstOrNull { it.label.equals(alg, ignoreCase = true) }
    }
}

data class JwtCrackResult(
    val algorithm: JwtAlgorithm,
    val secret: String,
    val wordlistSource: String,
    val linesScanned: Long,
)

/**
 * Brute-forces the HMAC secret of a signed JWT against a wordlist: same dictionary-attack shape as
 * [LocalWordlistCracker], but the key is the candidate and the message is fixed (`header.payload`),
 * instead of the message being the candidate (optionally salted) and the key fixed.
 */
object JwtCracker {

    private const val PARALLEL_MIN_FILE_BYTES = 4L * 1024 * 1024

    fun crack(
        signingInput: String,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        wordlistFile: File,
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
    ): JwtCrackResult? {
        if (!wordlistFile.isFile || algorithms.isEmpty()) return null
        val message = signingInput.toByteArray(StandardCharsets.US_ASCII)
        val startTime = System.currentTimeMillis()
        val macs = algorithms.associateWith { Mac.getInstance(it.macAlgorithm) }
        val totalBytes = wordlistFile.length()

        var scanned = 0L
        var lastReportedBytes = 0L
        val counting = WordlistChunking.CountingInputStream(wordlistFile.inputStream())
        BufferedReader(InputStreamReader(counting, StandardCharsets.UTF_8)).use { reader ->
            var line = reader.readLine()
            while (line != null) {
                if (scanned % 1_000 == 0L &&
                    (Thread.currentThread().isInterrupted || isCancelled?.invoke() == true)
                ) return null
                val word = line
                for (algo in algorithms) {
                    if (hmac(macs.getValue(algo), word, message).contentEquals(signature)) {
                        return JwtCrackResult(algo, word, wordlistFile.absolutePath, scanned + 1)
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
        return null
    }

    fun crackParallel(
        signingInput: String,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        wordlistFile: File,
        threadCount: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 8),
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
    ): JwtCrackResult? {
        if (!wordlistFile.isFile || algorithms.isEmpty()) return null
        val totalBytes = wordlistFile.length()
        if (threadCount <= 1 || totalBytes < PARALLEL_MIN_FILE_BYTES) {
            return crack(signingInput, signature, algorithms, wordlistFile, onProgress, isCancelled)
        }

        val chunks = WordlistChunking.splitIntoLineAlignedChunks(wordlistFile, threadCount)
        if (chunks.size <= 1) {
            return crack(signingInput, signature, algorithms, wordlistFile, onProgress, isCancelled)
        }

        val message = signingInput.toByteArray(StandardCharsets.US_ASCII)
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
        val futures = mutableListOf<Future<JwtCrackResult?>>()
        try {
            val completionService = ExecutorCompletionService<JwtCrackResult?>(executor)
            chunks.forEachIndexed { index, range ->
                futures += completionService.submit(
                    Callable<JwtCrackResult?> {
                        scanChunk(
                            wordlistFile, range, index, chunks.size, message, signature, algorithms,
                            chunkBytesScanned, wordsScannedTotal, stopAll, isCancelled, { reportProgress() },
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

    /** Same HMAC brute force as [crack], but candidates come from [BruteForceCandidates] instead of a file. */
    fun crackBruteForce(
        signingInput: String,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        candidates: BruteForceCandidates,
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
    ): JwtCrackResult? {
        if (algorithms.isEmpty()) return null
        val message = signingInput.toByteArray(StandardCharsets.US_ASCII)
        val startTime = System.currentTimeMillis()
        val macs = algorithms.associateWith { Mac.getInstance(it.macAlgorithm) }
        val total = candidates.totalCount
        val source = "brute force (${candidates.describe()})"

        var scanned = 0L
        var lastReported = 0L
        while (scanned < total) {
            if (scanned % 1_000 == 0L && (Thread.currentThread().isInterrupted || isCancelled?.invoke() == true)) return null
            val word = candidates.candidateAt(scanned)
            for (algo in algorithms) {
                if (hmac(macs.getValue(algo), word, message).contentEquals(signature)) {
                    return JwtCrackResult(algo, word, source, scanned + 1)
                }
            }
            scanned++
            if (onProgress != null && scanned - lastReported >= 100_000) {
                lastReported = scanned
                onProgress(CrackProgress(scanned, scanned, total, System.currentTimeMillis() - startTime, 1))
            }
        }
        return null
    }

    /** Splits the candidate-index space into contiguous ranges; otherwise identical to [crackParallel]. */
    fun crackBruteForceParallel(
        signingInput: String,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        candidates: BruteForceCandidates,
        threadCount: Int = Runtime.getRuntime().availableProcessors().coerceIn(1, 8),
        onProgress: ((CrackProgress) -> Unit)? = null,
        isCancelled: (() -> Boolean)? = null,
    ): JwtCrackResult? {
        if (algorithms.isEmpty()) return null
        val total = candidates.totalCount
        if (threadCount <= 1 || total < 1_000_000L) {
            return crackBruteForce(signingInput, signature, algorithms, candidates, onProgress, isCancelled)
        }

        val chunks = BruteForceCandidates.splitIndexRanges(total, threadCount)
        if (chunks.size <= 1) {
            return crackBruteForce(signingInput, signature, algorithms, candidates, onProgress, isCancelled)
        }

        val message = signingInput.toByteArray(StandardCharsets.US_ASCII)
        val startTime = System.currentTimeMillis()
        val chunkScanned = AtomicLongArray(chunks.size)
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
            for (i in 0 until chunkScanned.length()) sum += chunkScanned.get(i)
            onProgress(CrackProgress(wordsScannedTotal.get(), sum, total, System.currentTimeMillis() - startTime, chunks.size))
        }

        val executor = Executors.newFixedThreadPool(chunks.size)
        val futures = mutableListOf<Future<JwtCrackResult?>>()
        try {
            val completionService = ExecutorCompletionService<JwtCrackResult?>(executor)
            chunks.forEachIndexed { index, range ->
                futures += completionService.submit(
                    Callable<JwtCrackResult?> {
                        scanBruteForceChunk(
                            candidates, range, message, signature, algorithms,
                            chunkScanned, index, wordsScannedTotal, stopAll, isCancelled, { reportProgress() },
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

    private fun scanBruteForceChunk(
        candidates: BruteForceCandidates,
        range: LongRange,
        message: ByteArray,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        chunkScanned: AtomicLongArray,
        chunkIndex: Int,
        wordsScannedTotal: AtomicLong,
        stopAll: AtomicBoolean,
        isCancelled: (() -> Boolean)?,
        reportProgress: () -> Unit,
    ): JwtCrackResult? {
        val macs = algorithms.associateWith { Mac.getInstance(it.macAlgorithm) }
        val source = "brute force (${candidates.describe()}) [index ${range.first} until ${range.last + 1}]"
        var local = 0L
        for (index in range.first..range.last) {
            if (local % 256 == 0L && (Thread.currentThread().isInterrupted || stopAll.get() || isCancelled?.invoke() == true)) {
                return null
            }
            val word = candidates.candidateAt(index)
            for (algo in algorithms) {
                if (hmac(macs.getValue(algo), word, message).contentEquals(signature)) {
                    chunkScanned.set(chunkIndex, local + 1)
                    return JwtCrackResult(algo, word, source, local + 1)
                }
            }
            local++
            wordsScannedTotal.incrementAndGet()
            if (local % 50_000 == 0L) {
                chunkScanned.set(chunkIndex, local)
                reportProgress()
            }
        }
        chunkScanned.set(chunkIndex, local)
        reportProgress()
        return null
    }

    private fun scanChunk(
        file: File,
        range: LongRange,
        chunkIndex: Int,
        totalChunks: Int,
        message: ByteArray,
        signature: ByteArray,
        algorithms: List<JwtAlgorithm>,
        chunkBytesScanned: AtomicLongArray,
        wordsScannedTotal: AtomicLong,
        stopAll: AtomicBoolean,
        isCancelled: (() -> Boolean)?,
        reportProgress: () -> Unit,
    ): JwtCrackResult? {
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
        val counting = WordlistChunking.BoundedCountingInputStream(raw, chunkLength)
        val source = "${file.absolutePath} [chunk ${chunkIndex + 1}/$totalChunks, starting at byte ${range.first}]"
        val macs = algorithms.associateWith { Mac.getInstance(it.macAlgorithm) }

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
                    if (hmac(macs.getValue(algo), word, message).contentEquals(signature)) {
                        chunkBytesScanned.set(chunkIndex, counting.bytesRead)
                        return JwtCrackResult(algo, word, source, localWords + 1)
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

    /** One [Mac.getInstance] per algorithm, reused for every word — see [LocalWordlistCracker]'s digestHex doc. */
    private fun hmac(mac: Mac, candidateSecret: String, message: ByteArray): ByteArray {
        mac.init(SecretKeySpec(candidateSecret.toByteArray(StandardCharsets.UTF_8), mac.algorithm))
        return mac.doFinal(message)
    }

    fun base64UrlNoPad(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
}
