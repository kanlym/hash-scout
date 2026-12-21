package burp.hashid.lookup

/** Opt-in lookup against a provider with a documented API. */
interface HashLookupProvider {
    val name: String
    val sourceUrl: String

    fun isConfigured(): Boolean

    fun lookup(hashHex: String, algorithmHint: String?): LookupResult
}

sealed class LookupResult {
    data class Found(val plaintext: String, val source: String) : LookupResult()
    data class NotFound(val source: String) : LookupResult()
    data class Error(val message: String) : LookupResult()
}
