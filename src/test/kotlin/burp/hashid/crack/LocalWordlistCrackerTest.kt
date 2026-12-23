package burp.hashid.crack

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.Test
import java.io.File
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger

class LocalWordlistCrackerTest {

    private fun wordlist(dir: Path, vararg words: String): File {
        val file = dir.resolve("wordlist.txt").toFile()
        file.writeText(words.joinToString("\n"))
        return file
    }

    @Test
    fun `digestHex matches known md5 test vector`() {
        assertEquals("5f4dcc3b5aa765d61d8327deb882cf99", LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5))
    }

    @Test
    fun `digestHex matches known sha1 test vector`() {
        assertEquals(
            "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
            LocalWordlistCracker.digestHex("password", CrackAlgorithm.SHA1),
        )
    }

    @Test
    fun `digestHex matches known ntlm test vector`() {
        assertEquals(
            "8846f7eaee8fb117ad06bdd830b7586c",
            LocalWordlistCracker.digestHex("password", CrackAlgorithm.NTLM),
        )
    }

    @Test
    fun `cracks an md5 hash against a local wordlist`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty", "password", "letmein")
        val target = LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5)

        val result = LocalWordlistCracker.crack(target, listOf(CrackAlgorithm.MD5, CrackAlgorithm.NTLM), listOf(file))

        assertNotNull(result)
        assertEquals(CrackAlgorithm.MD5, result!!.algorithm)
        assertEquals("password", result.plaintext)
        assertEquals(3L, result.linesScanned)
    }

    @Test
    fun `cracks an ntlm hash against a local wordlist`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty", "hunter2")
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.NTLM)

        val result = LocalWordlistCracker.crack(target, CrackAlgorithm.candidatesForHexLength(32), listOf(file))

        assertNotNull(result)
        assertEquals(CrackAlgorithm.NTLM, result!!.algorithm)
        assertEquals("hunter2", result.plaintext)
    }

    @Test
    fun `cracks an md5 hash with a text salt before the candidate`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "password", "letmein")
        val salt = SaltConfiguration("tenant-42", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.UTF8)
        val target = LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5, salt)

        val result = LocalWordlistCracker.crack(
            target,
            listOf(CrackAlgorithm.MD5, CrackAlgorithm.NTLM),
            listOf(file),
            salt = salt,
        )

        assertNotNull(result)
        assertEquals(CrackAlgorithm.MD5, result!!.algorithm)
        assertEquals("password", result.plaintext)
    }

    @Test
    fun `cracks a sha256 hash with the salt after the candidate`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "hunter2")
        val salt = SaltConfiguration("pepper", SaltOrder.PASSWORD_THEN_SALT, SaltEncoding.UTF8)
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.SHA256, salt)

        val result = LocalWordlistCracker.crack(
            target,
            listOf(CrackAlgorithm.SHA256),
            listOf(file),
            salt = salt,
        )

        assertNotNull(result)
        assertEquals("hunter2", result!!.plaintext)
    }

    @Test
    fun `hex and UTF-8 salt encodings produce the same bytes when equivalent`() {
        val textSalt = SaltConfiguration("salt", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.UTF8)
        val hexSalt = SaltConfiguration("73616c74", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.HEX)

        assertEquals(
            LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5, textSalt),
            LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5, hexSalt),
        )
    }

    @Test
    fun `NTLM rejects a salt because it has no standard salted form`() {
        val salt = SaltConfiguration("salt", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.UTF8)
        assertThrows(IllegalArgumentException::class.java) {
            LocalWordlistCracker.digestHex("password", CrackAlgorithm.NTLM, salt)
        }
    }

    @Test
    fun `is case-insensitive when comparing the target digest`(@TempDir dir: Path) {
        val file = wordlist(dir, "password")
        val target = LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5).uppercase()

        val result = LocalWordlistCracker.crack(target, listOf(CrackAlgorithm.MD5), listOf(file))

        assertNotNull(result)
        assertEquals("password", result!!.plaintext)
    }

    @Test
    fun `returns null when no word matches`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty")
        val target = LocalWordlistCracker.digestHex("not-in-the-list", CrackAlgorithm.MD5)

        val result = LocalWordlistCracker.crack(target, listOf(CrackAlgorithm.MD5), listOf(file))

        assertNull(result)
    }

    @Test
    fun `candidatesForHexLength maps ambiguous 32-char digests to md5 and ntlm`() {
        val candidates = CrackAlgorithm.candidatesForHexLength(32)
        assertEquals(setOf(CrackAlgorithm.MD5, CrackAlgorithm.NTLM), candidates.toSet())
    }

    /** Builds a wordlist past the parallel-path's minimum file size, with the target word
     *  planted at [plantAtWord] so tests can check it's found regardless of which chunk
     *  (start, middle, end) it lands in. */
    private fun bigWordlist(dir: Path, target: String, plantAtWord: Long, totalWords: Long): File {
        val file = dir.resolve("big-wordlist.txt").toFile()
        file.bufferedWriter().use { out ->
            for (i in 0 until totalWords) {
                out.write(if (i == plantAtWord) target else "filler-word-$i")
                out.write("\n")
            }
        }
        check(file.length() > 4L * 1024 * 1024) { "test wordlist too small to exercise the parallel path: ${file.length()} bytes" }
        return file
    }

    @Test
    fun `crackParallel finds a match near the start of a large wordlist`(@TempDir dir: Path) {
        val file = bigWordlist(dir, "hunter2", plantAtWord = 10, totalWords = 400_000)
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.MD5)

        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(10)) {
            LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 4)
        }

        assertNotNull(result)
        assertEquals("hunter2", result!!.plaintext)
    }

    @Test
    fun `crackParallel finds a match near the end of a large wordlist`(@TempDir dir: Path) {
        val file = bigWordlist(dir, "hunter2", plantAtWord = 399_990, totalWords = 400_000)
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.MD5)

        val result = LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 4)

        assertNotNull(result)
        assertEquals("hunter2", result!!.plaintext)
    }

    @Test
    fun `crackParallel finds a match straddling a likely chunk boundary`(@TempDir dir: Path) {
        val totalWords = 400_000L
        val file = bigWordlist(dir, "hunter2", plantAtWord = totalWords / 4, totalWords = totalWords)
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.MD5)

        val result = LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 4)

        assertNotNull(result)
        assertEquals("hunter2", result!!.plaintext)
    }

    @Test
    fun `crackParallel returns null when no word matches`(@TempDir dir: Path) {
        val file = bigWordlist(dir, "unused-marker", plantAtWord = -1, totalWords = 400_000)
        val target = LocalWordlistCracker.digestHex("not-in-the-list", CrackAlgorithm.MD5)

        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(10)) {
            LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 4)
        }

        assertNull(result)
    }

    @Test
    fun `crackParallel reports progress and respects cancellation`(@TempDir dir: Path) {
        val file = bigWordlist(dir, "unused-marker", plantAtWord = -1, totalWords = 400_000)
        val target = LocalWordlistCracker.digestHex("not-in-the-list", CrackAlgorithm.MD5)

        val progressReports = AtomicInteger(0)
        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(10)) {
            LocalWordlistCracker.crackParallel(
                target,
                listOf(CrackAlgorithm.MD5),
                file,
                threadCount = 4,
                onProgress = { progressReports.incrementAndGet() },
                isCancelled = { progressReports.get() > 0 },
            )
        }

        assertNull(result)
        assert(progressReports.get() > 0) { "expected at least one progress report before cancellation" }
    }

    @Test
    fun `crackParallel with a salt stays responsive to cancellation on a large wordlist`(@TempDir dir: Path) {
        // Regression test: digestHex used to call MessageDigest.getInstance() per word, which under
        // several parallel threads on a large wordlist caused enough JCA contention to look like a hang,
        // and salted runs always hit this MessageDigest path (NTLM's direct MD4Digest never did).
        val file = bigWordlist(dir, "unused-marker", plantAtWord = -1, totalWords = 2_000_000)
        val salt = SaltConfiguration("tenant-42", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.UTF8)
        val target = LocalWordlistCracker.digestHex("not-in-the-list", CrackAlgorithm.MD5, salt)

        val progressReports = AtomicInteger(0)
        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(15)) {
            LocalWordlistCracker.crackParallel(
                target,
                listOf(CrackAlgorithm.MD5),
                file,
                threadCount = 8,
                onProgress = { progressReports.incrementAndGet() },
                isCancelled = { progressReports.get() > 0 },
                salt = salt,
            )
        }

        assertNull(result)
        assert(progressReports.get() > 0) { "expected at least one progress report before cancellation" }
    }

    @Test
    fun `crackParallel with a salt scans a large wordlist to completion quickly`(@TempDir dir: Path) {
        val file = bigWordlist(dir, "hunter2", plantAtWord = 1_999_990, totalWords = 2_000_000)
        val salt = SaltConfiguration("tenant-42", SaltOrder.SALT_THEN_PASSWORD, SaltEncoding.UTF8)
        val target = LocalWordlistCracker.digestHex("hunter2", CrackAlgorithm.MD5, salt)

        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(15)) {
            LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 8, salt = salt)
        }

        assertNotNull(result)
        assertEquals("hunter2", result!!.plaintext)
    }

    @Test
    fun `crackParallel falls back to single file when threadCount is 1`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty", "password")
        val target = LocalWordlistCracker.digestHex("password", CrackAlgorithm.MD5)

        val result = LocalWordlistCracker.crackParallel(target, listOf(CrackAlgorithm.MD5), file, threadCount = 1)

        assertNotNull(result)
        assertEquals("password", result!!.plaintext)
    }

    // --- Brute force --------------------------------------------------------

    @Test
    fun `crackBruteForce finds a short known password`() {
        val target = LocalWordlistCracker.digestHex("hi", CrackAlgorithm.MD5)
        val candidates = BruteForceCandidates("abcdefghijklmnopqrstuvwxyz", 1, 2)

        val result = LocalWordlistCracker.crackBruteForce(target, listOf(CrackAlgorithm.MD5), candidates)

        assertNotNull(result)
        assertEquals("hi", result!!.plaintext)
    }

    @Test
    fun `crackBruteForce returns null when the password is outside the length range`() {
        val target = LocalWordlistCracker.digestHex("toolong", CrackAlgorithm.MD5)
        val candidates = BruteForceCandidates("abcdefghijklmnopqrstuvwxyz", 1, 3)

        val result = LocalWordlistCracker.crackBruteForce(target, listOf(CrackAlgorithm.MD5), candidates)

        assertNull(result)
    }

    @Test
    fun `crackBruteForceParallel finds a password near the end of a large space quickly`() {
        // digits 0-9, length 1-6: 1,111,110 candidates - "999998" is near the very end.
        val target = LocalWordlistCracker.digestHex("999998", CrackAlgorithm.MD5)
        val candidates = BruteForceCandidates("0123456789", 1, 6)

        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(15)) {
            LocalWordlistCracker.crackBruteForceParallel(target, listOf(CrackAlgorithm.MD5), candidates, threadCount = 8)
        }

        assertNotNull(result)
        assertEquals("999998", result!!.plaintext)
    }

    @Test
    fun `crackBruteForceParallel stays responsive to cancellation over a large space`() {
        val target = LocalWordlistCracker.digestHex("not-in-the-space", CrackAlgorithm.MD5)
        val candidates = BruteForceCandidates("0123456789", 1, 7)
        val progressReports = AtomicInteger(0)

        val result = assertTimeoutPreemptively<CrackResult?>(Duration.ofSeconds(15)) {
            LocalWordlistCracker.crackBruteForceParallel(
                target, listOf(CrackAlgorithm.MD5), candidates, threadCount = 8,
                onProgress = { progressReports.incrementAndGet() },
                isCancelled = { progressReports.get() > 2 },
            )
        }

        assertNull(result)
        assert(progressReports.get() > 0) { "expected at least one progress report before cancellation" }
    }
}
