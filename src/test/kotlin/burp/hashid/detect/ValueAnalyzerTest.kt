package burp.hashid.detect

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.Base64

class ValueAnalyzerTest {

    // --- Base64 -----------------------------------------------------------

    @Test
    fun `decodes plain base64 text`() {
        val encoded = Base64.getEncoder().encodeToString("hello world".toByteArray())
        val result = ValueAnalyzer.analyze(encoded)
        assertNotNull(result.base64)
        assertEquals("hello world", result.base64!!.decodedAsText)
    }

    @Test
    fun `decodes url-safe base64 without padding`() {
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString("some? data/here+".toByteArray())
        val result = ValueAnalyzer.analyze(encoded)
        assertNotNull(result.base64)
        assertEquals("some? data/here+", result.base64!!.decodedAsText)
    }

    @Test
    fun `recursively decodes double-base64-encoded text`() {
        val innerPlain = "the secret value"
        val onceEncoded = Base64.getEncoder().encodeToString(innerPlain.toByteArray())
        val twiceEncoded = Base64.getEncoder().encodeToString(onceEncoded.toByteArray())

        val result = ValueAnalyzer.analyze(twiceEncoded)
        assertNotNull(result.base64)
        val nested = result.base64!!.nested
        assertNotNull(nested.base64)
        assertEquals(innerPlain, nested.base64!!.decodedAsText)
    }

    @Test
    fun `pure lowercase hex digest is not treated as base64`() {
        val md5 = "5f4dcc3b5aa765d61d8327deb882cf99"
        val result = ValueAnalyzer.analyze(md5)
        assertNull(result.base64)
        assertTrue(result.hashCandidates.isNotEmpty())
    }

    @Test
    fun `short strings are not flagged as base64`() {
        val result = ValueAnalyzer.analyze("abc")
        assertNull(result.base64)
    }

    // --- Serialized formats -------------------------------------------------

    @Test
    fun `detects java serialization magic bytes via base64`() {
        val javaMagic = byteArrayOf(0xAC.toByte(), 0xED.toByte(), 0x00, 0x05, 0x73, 0x72, 0x00)
        val encoded = Base64.getEncoder().encodeToString(javaMagic)
        val result = ValueAnalyzer.analyze(encoded)
        assertEquals(SerializedFormat.JAVA, result.base64?.nested?.serialized?.format)
    }

    @Test
    fun `detects java serialization magic bytes via hex`() {
        val javaMagic = "aced000573720011"
        val result = ValueAnalyzer.analyze(javaMagic)
        assertEquals(SerializedFormat.JAVA, result.serialized?.format)
    }

    @Test
    fun `detects dotnet binaryformatter header`() {
        val header = byteArrayOf(
            0x00, 0x01, 0x00, 0x00, 0x00,
            0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(),
            0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        )
        val encoded = Base64.getEncoder().encodeToString(header)
        val result = ValueAnalyzer.analyze(encoded)
        assertEquals(SerializedFormat.DOTNET_BINARY_FORMATTER, result.base64?.nested?.serialized?.format)
        assertEquals(Confidence.HIGH, result.base64?.nested?.serialized?.confidence)
    }

    @Test
    fun `detects python pickle protocol 4 header`() {
        val pickle = byteArrayOf(0x80.toByte(), 0x04, 0x95.toByte(), 0x00, 0x00, 0x2e)
        val encoded = Base64.getEncoder().encodeToString(pickle)
        val result = ValueAnalyzer.analyze(encoded)
        assertEquals(SerializedFormat.PYTHON_PICKLE, result.base64?.nested?.serialized?.format)
        assertEquals(Confidence.HIGH, result.base64?.nested?.serialized?.confidence)
    }

    @Test
    fun `detects php serialized array header`() {
        val php = """a:2:{i:0;s:3:"foo";i:1;s:3:"bar";}"""
        val result = ValueAnalyzer.analyze(php)
        assertEquals(SerializedFormat.PHP_SERIALIZE, result.serialized?.format)
        assertEquals(Confidence.HIGH, result.serialized?.confidence)
    }

    @Test
    fun `detects php serialized object header`() {
        val php = """O:8:"stdClass":1:{s:3:"foo";s:3:"bar";}"""
        val result = ValueAnalyzer.analyze(php)
        assertEquals(SerializedFormat.PHP_SERIALIZE, result.serialized?.format)
        assertEquals(Confidence.HIGH, result.serialized?.confidence)
    }

    @Test
    fun `detects php serialized scalar string as low confidence`() {
        val php = "s:5:\"hello\";"
        val result = ValueAnalyzer.analyze(php)
        assertEquals(SerializedFormat.PHP_SERIALIZE, result.serialized?.format)
        assertEquals(Confidence.LOW, result.serialized?.confidence)
    }

    // --- Raw hash digests -----------------------------------------------

    @Test
    fun `32 hex chars yields md5 and ntlm as ambiguous candidates`() {
        val candidates = ValueAnalyzer.detectHashDigest("5f4dcc3b5aa765d61d8327deb882cf99")
        val names = candidates.map { it.algorithm }
        assertTrue(names.contains("MD5"))
        assertTrue(names.contains("NTLM"))
    }

    @Test
    fun `40 hex chars yields sha1 candidate`() {
        val candidates = ValueAnalyzer.detectHashDigest("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8")
        assertTrue(candidates.any { it.algorithm == "SHA-1" })
    }

    @Test
    fun `64 hex chars yields sha256 candidate`() {
        val candidates = ValueAnalyzer.detectHashDigest("a".repeat(64))
        assertTrue(candidates.any { it.algorithm == "SHA-256" })
    }

    @Test
    fun `128 hex chars yields sha512 candidate`() {
        val candidates = ValueAnalyzer.detectHashDigest("a".repeat(128))
        assertTrue(candidates.any { it.algorithm == "SHA-512" })
    }

    @Test
    fun `odd length hex string yields no hash candidates`() {
        val candidates = ValueAnalyzer.detectHashDigest("abc")
        assertTrue(candidates.isEmpty())
    }

    @Test
    fun `recognizes bcrypt hash`() {
        val bcrypt = "\$2b\$12\$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
        val candidates = ValueAnalyzer.detectHashDigest(bcrypt)
        assertEquals(1, candidates.size)
        assertEquals("bcrypt", candidates[0].algorithm)
        assertEquals(Confidence.HIGH, candidates[0].confidence)
    }

    @Test
    fun `recognizes argon2id hash`() {
        val argon2 = "\$argon2id\$v=19\$m=65536,t=3,p=4\$c29tZXNhbHQ\$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
        val candidates = ValueAnalyzer.detectHashDigest(argon2)
        assertEquals("argon2", candidates[0].algorithm)
    }

    @Test
    fun `recognizes md5crypt hash`() {
        val candidates = ValueAnalyzer.detectHashDigest("\$1\$abcdefgh\$abcdefghijklmnopqrstuv")
        assertEquals("md5crypt", candidates[0].algorithm)
    }

    @Test
    fun `crypt prefix without a complete hash is not accepted`() {
        assertTrue(ValueAnalyzer.detectHashDigest("\$1\$not-a-complete-hash").isEmpty())
        assertTrue(ValueAnalyzer.detectHashDigest("\$argon2id\$not-a-complete-hash").isEmpty())
    }

    @Test
    fun `rejects analysis input above the safety limit`() {
        assertThrows(IllegalArgumentException::class.java) {
            ValueAnalyzer.analyze("A".repeat(ValueAnalyzer.MAX_INPUT_CHARS + 1))
        }
    }

    @Test
    fun `empty input yields nothing interesting`() {
        val result = ValueAnalyzer.analyze("   ")
        assertFalse(result.isInteresting)
    }

    // --- Composite "code:hash" values, incl. through base64 ---------------

    @Test
    fun `recognizes a hash field inside a colon-delimited composite`() {
        val composite = "alice:5f4dcc3b5aa765d61d8327deb882cf99"
        val result = ValueAnalyzer.analyze(composite)
        assertNotNull(result.composite)
        assertEquals(":", result.composite!!.delimiter)
        assertEquals(2, result.composite!!.parts.size)
        assertTrue(result.composite!!.parts[0].hashCandidates.isEmpty())
        assertTrue(result.composite!!.parts[1].hashCandidates.any { it.algorithm == "MD5" })
    }

    @Test
    fun `does not split a value that is already a whole-string hash match`() {
        val bcrypt = "\$2b\$12\$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"
        val result = ValueAnalyzer.analyze(bcrypt)
        assertNull(result.composite)
    }

    @Test
    fun `extracts the hash field out of a base64-encoded code colon hash value`() {
        val plaintextHash = "5f4dcc3b5aa765d61d8327deb882cf99"
        val decoded = "alice:$plaintextHash"
        val encoded = Base64.getEncoder().encodeToString(decoded.toByteArray())

        val result = ValueAnalyzer.analyze(encoded)
        val extracted = ValueAnalyzer.extractHashCandidates(result)

        assertEquals(1, extracted.size)
        assertEquals(plaintextHash, extracted[0].value)
        assertTrue(extracted[0].candidates.any { it.algorithm == "MD5" })
        assertTrue(extracted[0].source.contains("base64-decoded"))
        assertTrue(extracted[0].source.contains("split on ':'"))
    }

    @Test
    fun `extractCompositeParts exposes decoded fields as possible salt sources`() {
        val digest = "5f4dcc3b5aa765d61d8327deb882cf99"
        val encoded = Base64.getEncoder().encodeToString("tenant-42:$digest".toByteArray())

        val parts = ValueAnalyzer.extractCompositeParts(ValueAnalyzer.analyze(encoded))

        assertEquals(listOf("tenant-42", digest), parts.map { it.value })
        assertTrue(parts.all { it.source.contains("base64-decoded") })
        assertTrue(parts.all { it.source.contains("split on ':'") })
    }

    @Test
    fun `extractHashCandidates returns the value itself when it is directly a hash`() {
        val result = ValueAnalyzer.analyze("5f4dcc3b5aa765d61d8327deb882cf99")
        val extracted = ValueAnalyzer.extractHashCandidates(result)
        assertEquals(1, extracted.size)
        assertEquals("5f4dcc3b5aa765d61d8327deb882cf99", extracted[0].value)
    }

    @Test
    fun `extractHashCandidates is empty for ordinary text`() {
        val result = ValueAnalyzer.analyze("just some ordinary sentence here")
        assertTrue(ValueAnalyzer.extractHashCandidates(result).isEmpty())
    }

    // --- JWT ----------------------------------------------------------------

    // The classic jwt.io example token, signed HS256 with secret "your-256-bit-secret".
    private val sampleJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ" +
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    @Test
    fun `detects a JWT and decodes its header and payload`() {
        val result = ValueAnalyzer.analyze(sampleJwt)
        assertNotNull(result.jwt)
        assertEquals("HS256", result.jwt!!.algorithm)
        assertTrue(result.jwt!!.headerJson.contains("JWT"))
        assertTrue(result.jwt!!.payloadJson.contains("John Doe"))
        assertFalse(result.jwt!!.signatureIsEmpty)
        assertEquals(sampleJwt.substringBeforeLast('.'), result.jwt!!.signingInput)
    }

    @Test
    fun `a JWT is not also reported as a hash candidate or composite`() {
        val result = ValueAnalyzer.analyze(sampleJwt)
        assertTrue(result.hashCandidates.isEmpty())
        assertNull(result.composite)
    }

    @Test
    fun `extractJwts finds the JWT with the expected source label`() {
        val result = ValueAnalyzer.analyze(sampleJwt)
        val extracted = ValueAnalyzer.extractJwts(result, "selected value")
        assertEquals(1, extracted.size)
        assertEquals("selected value", extracted[0].source)
    }

    @Test
    fun `an unsigned alg-none token is detected but has no signature`() {
        val header = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"alg":"none"}""".toByteArray())
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString("""{"sub":"admin"}""".toByteArray())
        val result = ValueAnalyzer.analyze("$header.$payload.")
        assertNotNull(result.jwt)
        assertEquals("none", result.jwt!!.algorithm)
        assertTrue(result.jwt!!.signatureIsEmpty)
    }

    @Test
    fun `a dot-delimited string whose first segment is not JSON is not mistaken for a JWT`() {
        val result = ValueAnalyzer.analyze("not.json.here")
        assertNull(result.jwt)
    }

    @Test
    fun `an ordinary four-field composite value is unaffected by JWT detection`() {
        val result = ValueAnalyzer.analyze("a:b:c:d")
        assertNull(result.jwt)
    }
}
