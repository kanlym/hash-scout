package burp.hashid.crack

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Path
import java.time.Duration
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class JwtCrackerTest {

    // header={"alg":"HS256","typ":"JWT"}, payload={"sub":"1234567890","name":"John Doe","iat":1516239022}
    private val signingInput = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    private val knownSecret = "your-256-bit-secret"
    private val signature = hmac(JwtAlgorithm.HS256, knownSecret, signingInput)

    private fun hmac(algorithm: JwtAlgorithm, secret: String, message: String): ByteArray {
        val mac = Mac.getInstance(algorithm.macAlgorithm)
        mac.init(SecretKeySpec(secret.toByteArray(), algorithm.macAlgorithm))
        return mac.doFinal(message.toByteArray())
    }

    private fun wordlist(dir: Path, vararg words: String): File {
        val file = dir.resolve("wordlist.txt").toFile()
        file.writeText(words.joinToString("\n"))
        return file
    }

    @Test
    fun `cracks a known HS256 secret against a local wordlist`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty", knownSecret, "letmein")

        val result = JwtCracker.crack(signingInput, signature, listOf(JwtAlgorithm.HS256), file)

        assertNotNull(result)
        assertEquals(JwtAlgorithm.HS256, result!!.algorithm)
        assertEquals(knownSecret, result.secret)
        assertEquals(3L, result.linesScanned)
    }

    @Test
    fun `returns null when the secret is not in the wordlist`(@TempDir dir: Path) {
        val file = wordlist(dir, "123456", "qwerty", "letmein")
        val result = JwtCracker.crack(signingInput, signature, listOf(JwtAlgorithm.HS256), file)
        assertNull(result)
    }

    @Test
    fun `does not match under the wrong declared algorithm`(@TempDir dir: Path) {
        val file = wordlist(dir, knownSecret)
        val result = JwtCracker.crack(signingInput, signature, listOf(JwtAlgorithm.HS384), file)
        assertNull(result)
    }

    @Test
    fun `crackParallel finds a secret planted near the end of a large wordlist quickly`(@TempDir dir: Path) {
        val file = dir.resolve("big-wordlist.txt").toFile()
        file.bufferedWriter().use { writer ->
            repeat(500_000) { writer.write("decoy-password-$it\n") }
            writer.write("$knownSecret\n")
            repeat(500) { writer.write("more-decoys-$it\n") }
        }

        assertTimeoutPreemptively(Duration.ofSeconds(15)) {
            val result = JwtCracker.crackParallel(signingInput, signature, listOf(JwtAlgorithm.HS256), file, threadCount = 4)
            assertNotNull(result)
            assertEquals(knownSecret, result!!.secret)
        }
    }

    @Test
    fun `crackParallel stays responsive to cancellation on a large wordlist`(@TempDir dir: Path) {
        val file = dir.resolve("big-wordlist.txt").toFile()
        file.bufferedWriter().use { writer ->
            repeat(2_000_000) { writer.write("decoy-password-$it\n") }
        }

        assertTimeoutPreemptively(Duration.ofSeconds(15)) {
            var reports = 0
            val result = JwtCracker.crackParallel(
                signingInput, signature, listOf(JwtAlgorithm.HS256), file, threadCount = 8,
                onProgress = { reports++ },
                isCancelled = { reports > 0 },
            )
            assertNull(result)
        }
    }

    // --- Brute force --------------------------------------------------------

    @Test
    fun `crackBruteForce finds a short known secret`() {
        val secret = "ab"
        val sig = hmac(JwtAlgorithm.HS256, secret, signingInput)
        val candidates = BruteForceCandidates("abcdefghijklmnopqrstuvwxyz", 1, 2)

        val result = JwtCracker.crackBruteForce(signingInput, sig, listOf(JwtAlgorithm.HS256), candidates)

        assertNotNull(result)
        assertEquals(secret, result!!.secret)
    }

    @Test
    fun `crackBruteForceParallel finds a secret near the end of a large space quickly`() {
        val secret = "999998"
        val sig = hmac(JwtAlgorithm.HS256, secret, signingInput)
        val candidates = BruteForceCandidates("0123456789", 1, 6)

        val result = assertTimeoutPreemptively<JwtCrackResult?>(Duration.ofSeconds(15)) {
            JwtCracker.crackBruteForceParallel(signingInput, sig, listOf(JwtAlgorithm.HS256), candidates, threadCount = 8)
        }

        assertNotNull(result)
        assertEquals(secret, result!!.secret)
    }
}
