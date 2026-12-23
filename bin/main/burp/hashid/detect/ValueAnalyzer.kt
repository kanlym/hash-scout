package burp.hashid.detect

import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Base64

enum class Confidence { HIGH, MEDIUM, LOW }

data class HashCandidate(
    val algorithm: String,
    val confidence: Confidence,
    val note: String = "",
)

enum class SerializedFormat(val label: String) {
    JAVA(".ser"),
    DOTNET_BINARY_FORMATTER(".NET BinaryFormatter"),
    PYTHON_PICKLE("Python pickle"),
    PHP_SERIALIZE("PHP serialize()"),
}

data class SerializedFinding(
    val format: SerializedFormat,
    val confidence: Confidence,
    val detail: String,
)

data class Base64Finding(
    val decodedBytes: ByteArray,
    val decodedAsText: String?,
    val nested: AnalysisResult,
)

data class CompositePart(val text: String, val hashCandidates: List<HashCandidate>)

data class CompositeFinding(val delimiter: String, val parts: List<CompositePart>)

/**
 * A decoded JSON Web Token. [algorithm] is the header's raw "alg" value (e.g. "HS256", "RS256",
 * "none") so the UI can decide what's actionable: HS256/384/512 are crackable via wordlist (the
 * signature is an HMAC of [signingInput] under a shared secret); "none" means the token is
 * unsigned outright; anything else (RS/ES/PS...) is asymmetric and not crackable this way.
 */
data class JwtFinding(
    val algorithm: String?,
    val headerJson: String,
    val payloadJson: String,
    val signingInput: String,
    val signatureBytes: ByteArray,
    val signatureIsEmpty: Boolean,
)

data class AnalysisResult(
    val input: String,
    val base64: Base64Finding? = null,
    val serialized: SerializedFinding? = null,
    val hashCandidates: List<HashCandidate> = emptyList(),
    val composite: CompositeFinding? = null,
    val jwt: JwtFinding? = null,
) {
    val isInteresting: Boolean
        get() = base64 != null || serialized != null || hashCandidates.isNotEmpty() || composite != null || jwt != null
}

data class ExtractedHash(val value: String, val candidates: List<HashCandidate>, val source: String)

data class ExtractedPart(val value: String, val source: String)

data class ExtractedJwt(val finding: JwtFinding, val source: String)

/** Classifies selected text without depending on Burp APIs. */
object ValueAnalyzer {

    const val MAX_INPUT_CHARS = 256 * 1024
    private const val MAX_RECURSION_DEPTH = 5
    private const val MIN_BASE64_LENGTH = 8

    private val PURE_HEX = Regex("^[0-9a-fA-F]+$")

    // Leading-token patterns for PHP's serialize() wire format.
    private val PHP_CONTAINER_HEADER = Regex("""^[aO]:\d+:""")
    private val PHP_SCALAR_TOKEN = Regex("""^(s:\d+:"|i:-?\d+;|d:-?[\d.]+(E-?\d+)?;|b:[01];|N;$)""")

    // '$' comes last so complete crypt-style hashes are matched before composite splitting.
    private val COMPOSITE_DELIMITERS = listOf(":", "$", "|", ";", "\t", " ")

    private val CRYPT_PREFIXES: List<Triple<Regex, String, Confidence>> = listOf(
        Triple(Regex("""^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"""), "bcrypt", Confidence.HIGH),
        Triple(
            Regex("""^\${'$'}argon2(?:id|i|d)\${'$'}(?:v=\d+\${'$'})?m=\d+,t=\d+,p=\d+\${'$'}[A-Za-z0-9+/]+={0,2}\${'$'}[A-Za-z0-9+/]+={0,2}$"""),
            "argon2", Confidence.HIGH,
        ),
        Triple(Regex("""^\$7\$[./A-Za-z0-9]{11,}\$[./A-Za-z0-9]{16,}$"""), "scrypt (crypt \$7\$ form)", Confidence.HIGH),
        Triple(Regex("""^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$"""), "md5crypt", Confidence.HIGH),
        Triple(Regex("""^\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$"""), "sha256crypt", Confidence.HIGH),
        Triple(Regex("""^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$"""), "sha512crypt", Confidence.HIGH),
        Triple(Regex("""^\*[0-9A-Fa-f]{40}$"""), "MySQL 4.1+ PASSWORD()", Confidence.HIGH),
    )

    fun analyze(input: String, depth: Int = 0): AnalysisResult {
        require(input.length <= MAX_INPUT_CHARS) {
            "Value is too large to analyze (${input.length} characters; limit is $MAX_INPUT_CHARS)"
        }
        val trimmed = input.trim()
        if (trimmed.isEmpty() || depth > MAX_RECURSION_DEPTH) return AnalysisResult(input)

        detectJwt(trimmed)?.let { return AnalysisResult(input, jwt = it) }

        val hashCandidates = detectHashDigest(trimmed)
        val composite = if (hashCandidates.isEmpty()) detectComposite(trimmed) else null
        val serializedFromText = detectSerializedInText(trimmed)
        val serializedFromHex = if (serializedFromText == null) detectSerializedInHexText(trimmed) else null
        val serialized = serializedFromText ?: serializedFromHex

        var base64Finding: Base64Finding? = null
        if (depth < MAX_RECURSION_DEPTH && shouldTryBase64(trimmed)) {
            val decoded = tryDecodeBase64(trimmed)
            if (decoded != null && decoded.isNotEmpty()) {
                val asText = decodeAsPrintableTextOrNull(decoded)
                val nested = analyzeDecodedBytes(decoded, asText, depth + 1)
                if (nested.isInteresting || asText != null) {
                    base64Finding = Base64Finding(decoded, asText, nested)
                }
            }
        }

        return AnalysisResult(input, base64Finding, serialized, hashCandidates, composite)
    }

    private fun analyzeDecodedBytes(bytes: ByteArray, asText: String?, depth: Int): AnalysisResult {
        val serializedFromBytes = detectSerializedInBytes(bytes)
        if (asText != null) {
            val textResult = analyze(asText, depth)
            return if (serializedFromBytes != null && textResult.serialized == null) {
                textResult.copy(serialized = serializedFromBytes)
            } else {
                textResult
            }
        }
        val hexRepr = bytesToHex(bytes)
        val hashCandidates = if (serializedFromBytes == null) candidatesForByteLength(bytes.size) else emptyList()
        return AnalysisResult(input = hexRepr, serialized = serializedFromBytes, hashCandidates = hashCandidates)
    }

    // --- Composite "code:hash"-style values -----------------------------

    private fun detectComposite(s: String): CompositeFinding? {
        for (delimiter in COMPOSITE_DELIMITERS) {
            if (!s.contains(delimiter)) continue
            val rawParts = s.split(delimiter)
            if (rawParts.size < 2 || rawParts.size > 8) continue
            if (rawParts.any { it.isBlank() }) continue

            val parts = rawParts.map { CompositePart(it, detectHashDigest(it.trim())) }
            if (parts.any { it.hashCandidates.isNotEmpty() }) {
                return CompositeFinding(delimiter, parts)
            }
        }
        return null
    }

    // --- Collecting crackable values out of a result tree ----------------

    fun extractHashCandidates(result: AnalysisResult, source: String = ""): List<ExtractedHash> {
        val out = mutableListOf<ExtractedHash>()

        result.composite?.let { composite ->
            for ((index, part) in composite.parts.withIndex()) {
                if (part.hashCandidates.isNotEmpty()) {
                    out += ExtractedHash(
                        part.text.trim(), part.hashCandidates,
                        chain(source, "split on '${displayDelimiter(composite.delimiter)}' (field ${index + 1}/${composite.parts.size})"),
                    )
                }
            }
        }

        if (result.hashCandidates.isNotEmpty() && result.input.isNotBlank()) {
            out += ExtractedHash(result.input.trim(), result.hashCandidates, source.ifEmpty { "raw input" })
        }

        result.base64?.let { b64 ->
            out += extractHashCandidates(b64.nested, chain(source, "base64-decoded"))
        }

        return out
    }

    fun extractCompositeParts(result: AnalysisResult, source: String = ""): List<ExtractedPart> {
        val out = mutableListOf<ExtractedPart>()
        result.composite?.let { composite ->
            for ((index, part) in composite.parts.withIndex()) {
                out += ExtractedPart(
                    part.text.trim(),
                    chain(source, "split on '${displayDelimiter(composite.delimiter)}' (field ${index + 1}/${composite.parts.size})"),
                )
            }
        }
        result.base64?.let { b64 ->
            out += extractCompositeParts(b64.nested, chain(source, "base64-decoded"))
        }
        return out
    }

    fun extractJwts(result: AnalysisResult, source: String = ""): List<ExtractedJwt> {
        val out = mutableListOf<ExtractedJwt>()
        result.jwt?.let { out += ExtractedJwt(it, source.ifEmpty { "raw input" }) }
        result.base64?.let { b64 -> out += extractJwts(b64.nested, chain(source, "base64-decoded")) }
        return out
    }

    private fun chain(base: String, segment: String): String = if (base.isEmpty()) segment else "$base -> $segment"

    private fun displayDelimiter(d: String): String = if (d == " ") "<space>" else if (d == "\t") "<tab>" else d

    // --- Base64 -------------------------------------------------------

    private fun shouldTryBase64(s: String): Boolean {
        if (s.length < MIN_BASE64_LENGTH) return false
        // Pure hex is far more likely to be a digest or blob than Base64.
        if (PURE_HEX.matches(s) && s.length % 2 == 0) return false
        val body = s.trimEnd('=')
        return body.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '-' || it == '_' }
    }

    private fun tryDecodeBase64(s: String): ByteArray? {
        val decoders = listOf(Base64.getDecoder(), Base64.getUrlDecoder(), Base64.getMimeDecoder())
        for (decoder in decoders) {
            try {
                val padded = padBase64(s)
                return decoder.decode(padded)
            } catch (_: IllegalArgumentException) {
                // try next decoder variant
            }
        }
        return null
    }

    private fun padBase64(s: String): String {
        val remainder = s.length % 4
        return if (remainder == 0) s else s + "=".repeat(4 - remainder)
    }

    private fun decodeAsPrintableTextOrNull(bytes: ByteArray): String? {
        val text = try {
            StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: Exception) {
            return null
        }
        val printable = text.all { it == '\n' || it == '\r' || it == '\t' || !it.isISOControl() }
        return if (printable) text else null
    }

    // --- JSON Web Tokens --------------------------------------------------

    private val JWT_SEGMENT = Regex("^[A-Za-z0-9_-]+$")

    /**
     * Requires the header to decode as JSON with an "alg" key and the payload to decode as JSON,
     * which keeps this from firing on unrelated dot-delimited text while still catching every real
     * JWT (including the unsigned "alg":"none" case, where the signature segment is empty).
     */
    private fun detectJwt(s: String): JwtFinding? {
        val parts = s.split(".")
        if (parts.size != 3) return null
        val (headerB64, payloadB64, signatureB64) = parts
        if (headerB64.isEmpty() || payloadB64.isEmpty()) return null
        if (!JWT_SEGMENT.matches(headerB64) || !JWT_SEGMENT.matches(payloadB64)) return null
        if (signatureB64.isNotEmpty() && !JWT_SEGMENT.matches(signatureB64)) return null

        val headerText = base64UrlDecodeOrNull(headerB64)?.let { decodeAsPrintableTextOrNull(it) } ?: return null
        val payloadText = base64UrlDecodeOrNull(payloadB64)?.let { decodeAsPrintableTextOrNull(it) } ?: return null

        val headerJson = try {
            JSONObject(headerText)
        } catch (_: Exception) {
            return null
        }
        if (!headerJson.has("alg")) return null
        val payloadJson = try {
            JSONObject(payloadText)
        } catch (_: Exception) {
            return null
        }

        val signatureBytes = if (signatureB64.isEmpty()) ByteArray(0) else (base64UrlDecodeOrNull(signatureB64) ?: ByteArray(0))
        return JwtFinding(
            algorithm = headerJson.optString("alg", "").ifEmpty { null },
            headerJson = headerJson.toString(2),
            payloadJson = payloadJson.toString(2),
            signingInput = "$headerB64.$payloadB64",
            signatureBytes = signatureBytes,
            signatureIsEmpty = signatureB64.isEmpty(),
        )
    }

    private fun base64UrlDecodeOrNull(s: String): ByteArray? = try {
        Base64.getUrlDecoder().decode(padBase64(s))
    } catch (_: IllegalArgumentException) {
        null
    }

    // --- Serialized object formats -------------------------------------

    private fun detectSerializedInBytes(bytes: ByteArray): SerializedFinding? {
        if (bytes.size >= 4 &&
            bytes[0] == 0xAC.toByte() && bytes[1] == 0xED.toByte() &&
            bytes[2] == 0x00.toByte() && bytes[3] == 0x05.toByte()
        ) {
            return SerializedFinding(SerializedFormat.JAVA, Confidence.HIGH, "Java serialization magic bytes (ACED0005)")
        }

        if (bytes.size >= 17 &&
            bytes[0] == 0x00.toByte() &&
            bytes.copyOfRange(1, 5).contentEquals(byteArrayOf(0x01, 0x00, 0x00, 0x00)) &&
            bytes.copyOfRange(5, 9).contentEquals(byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())) &&
            bytes.copyOfRange(9, 13).contentEquals(byteArrayOf(0x01, 0x00, 0x00, 0x00))
        ) {
            return SerializedFinding(
                SerializedFormat.DOTNET_BINARY_FORMATTER, Confidence.HIGH,
                ".NET BinaryFormatter SerializationHeaderRecord",
            )
        } else if (bytes.size >= 5 && bytes[0] == 0x00.toByte() && bytes[1] == 0x01.toByte() &&
            bytes[2] == 0x00.toByte() && bytes[3] == 0x00.toByte() && bytes[4] == 0x00.toByte()
        ) {
            return SerializedFinding(
                SerializedFormat.DOTNET_BINARY_FORMATTER, Confidence.MEDIUM,
                "Looks like a .NET BinaryFormatter header (partial match)",
            )
        }

        if (bytes.size >= 2 && bytes[0] == 0x80.toByte() && bytes[1] in 0..5) {
            val endsWithStop = bytes.isNotEmpty() && bytes.last() == '.'.code.toByte()
            val confidence = if (endsWithStop) Confidence.HIGH else Confidence.MEDIUM
            return SerializedFinding(
                SerializedFormat.PYTHON_PICKLE, confidence,
                "Pickle protocol ${bytes[1]} opcode (0x80 0x${"%02x".format(bytes[1])})",
            )
        }

        return null
    }

    /** Pure-hex strings are occasionally used to carry a serialized blob verbatim. */
    private fun detectSerializedInHexText(s: String): SerializedFinding? {
        if (!PURE_HEX.matches(s) || s.length % 2 != 0 || s.length < 8) return null
        val bytes = hexToBytes(s) ?: return null
        return detectSerializedInBytes(bytes)
    }

    private fun detectSerializedInText(s: String): SerializedFinding? {
        if (PHP_CONTAINER_HEADER.containsMatchIn(s)) {
            return SerializedFinding(SerializedFormat.PHP_SERIALIZE, Confidence.HIGH, "PHP array/object header")
        }
        if (PHP_SCALAR_TOKEN.containsMatchIn(s)) {
            return SerializedFinding(SerializedFormat.PHP_SERIALIZE, Confidence.LOW, "PHP scalar serialize() token")
        }
        return null
    }

    // --- Raw hash digests ------------------------------------------------

    fun detectHashDigest(s: String): List<HashCandidate> {
        for ((regex, name, confidence) in CRYPT_PREFIXES) {
            if (regex.containsMatchIn(s)) {
                return listOf(HashCandidate(name, confidence, "matched \"$name\" format marker"))
            }
        }
        if (PURE_HEX.matches(s)) {
            return candidatesForHexLength(s.length)
        }
        return emptyList()
    }

    private fun candidatesForHexLength(hexLen: Int): List<HashCandidate> = when (hexLen) {
        16 -> listOf(HashCandidate("MySQL OLD_PASSWORD()", Confidence.LOW, "8-byte digest; could also be a generic 64-bit value"))
        32 -> listOf(
            HashCandidate("MD5", Confidence.MEDIUM),
            HashCandidate("NTLM", Confidence.MEDIUM, "Windows NTLM hash = MD4(UTF-16LE(password))"),
            HashCandidate("MD4", Confidence.LOW),
            HashCandidate("RIPEMD-128", Confidence.LOW),
        )
        40 -> listOf(
            HashCandidate("SHA-1", Confidence.MEDIUM),
            HashCandidate("RIPEMD-160", Confidence.LOW),
        )
        56 -> listOf(
            HashCandidate("SHA-224", Confidence.MEDIUM),
            HashCandidate("SHA3-224", Confidence.LOW),
        )
        64 -> listOf(
            HashCandidate("SHA-256", Confidence.MEDIUM),
            HashCandidate("SHA3-256", Confidence.LOW),
            HashCandidate("BLAKE2s-256", Confidence.LOW),
        )
        96 -> listOf(
            HashCandidate("SHA-384", Confidence.MEDIUM),
            HashCandidate("SHA3-384", Confidence.LOW),
        )
        128 -> listOf(
            HashCandidate("SHA-512", Confidence.MEDIUM),
            HashCandidate("SHA3-512", Confidence.LOW),
            HashCandidate("Whirlpool", Confidence.LOW),
        )
        else -> emptyList()
    }

    private fun candidatesForByteLength(byteLen: Int): List<HashCandidate> = candidatesForHexLength(byteLen * 2)

    private fun bytesToHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    private fun hexToBytes(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        return try {
            ByteArray(s.length / 2) { i -> ((Character.digit(s[i * 2], 16) shl 4) + Character.digit(s[i * 2 + 1], 16)).toByte() }
        } catch (_: Exception) {
            null
        }
    }
}
