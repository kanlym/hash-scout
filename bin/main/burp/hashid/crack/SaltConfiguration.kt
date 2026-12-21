package burp.hashid.crack

import java.nio.charset.StandardCharsets
import java.security.MessageDigest

enum class SaltOrder(val label: String) {
    SALT_THEN_PASSWORD("salt + candidate"),
    PASSWORD_THEN_SALT("candidate + salt"),
    ;

    override fun toString(): String = label
}

enum class SaltEncoding(val label: String) {
    UTF8("UTF-8 text"),
    HEX("Hex bytes"),
    ;

    override fun toString(): String = label
}

/** Explicit recipe for the bytes hashed during a salted dictionary attack. */
data class SaltConfiguration(
    val value: String,
    val order: SaltOrder,
    val encoding: SaltEncoding,
) {
    companion object {
        private val HEX_PATTERN = Regex("^[0-9a-fA-F]+$")
    }

    private val decodedSalt: ByteArray

    init {
        require(value.isNotEmpty()) { "Salt cannot be empty" }
        if (encoding == SaltEncoding.HEX) {
            require(value.length % 2 == 0 && HEX_PATTERN.matches(value)) {
                "Hex salt must contain an even number of hexadecimal characters"
            }
        }
        decodedSalt = when (encoding) {
            SaltEncoding.UTF8 -> value.toByteArray(StandardCharsets.UTF_8)
            SaltEncoding.HEX -> ByteArray(value.length / 2) { index ->
                value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
            }
        }
    }

    fun saltBytes(): ByteArray = decodedSalt.copyOf()

    fun digest(digest: MessageDigest, candidate: String): ByteArray {
        val password = candidate.toByteArray(StandardCharsets.UTF_8)
        return when (order) {
            SaltOrder.SALT_THEN_PASSWORD -> {
                digest.update(decodedSalt)
                digest.digest(password)
            }
            SaltOrder.PASSWORD_THEN_SALT -> {
                digest.update(password)
                digest.digest(decodedSalt)
            }
        }
    }
}
