package burp.hashid.lookup

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.RequestOptions
import burp.api.montoya.http.message.requests.HttpRequest
import org.json.JSONObject

/** md5decrypt.net lookup through Burp's HTTP stack, disabled until an API key is set. */
class Md5DecryptNetProvider(private val api: MontoyaApi, private val apiKey: String) : HashLookupProvider {

    companion object {
        private val LOOKUP_HEX_LENGTHS = setOf(16, 32, 40, 56, 64, 96, 128)
        private val HEX = Regex("^[0-9a-fA-F]+$")
        private const val MAX_RESPONSE_CHARS = 64 * 1024

        fun isValidLookupHash(value: String): Boolean =
            value.length in LOOKUP_HEX_LENGTHS && HEX.matches(value)
    }

    override val name = "md5decrypt.net"
    override val sourceUrl = "https://md5decrypt.net/en/Api"

    override fun isConfigured(): Boolean = apiKey.isNotBlank()

    override fun lookup(hashHex: String, algorithmHint: String?): LookupResult {
        if (!isConfigured()) return LookupResult.Error("No md5decrypt.net API key configured")
        if (!isValidLookupHash(hashHex)) {
            return LookupResult.Error("Online lookup only accepts a recognized hexadecimal digest")
        }

        val body = JSONObject()
            .put("action", "lookup")
            .put("hashes", listOf(hashHex))
            .toString()

        val request = HttpRequest.httpRequestFromUrl("https://api.md5decrypt.net/")
            .withMethod("POST")
            .withAddedHeader("Authorization", "Bearer $apiKey")
            .withAddedHeader("Content-Type", "application/json")
            .withBody(body)

        return try {
            // This is our own outbound call to a known public API, not intercepted traffic, so unlike
            // Burp's usual pentesting posture, invalid upstream certs here should fail rather than pass.
            val requestResponse = api.http().sendRequest(request, RequestOptions.requestOptions().withUpstreamTLSVerification())
            if (!requestResponse.hasResponse()) {
                LookupResult.Error("No response received from ${request.httpService().host()}")
            } else {
                val response = requestResponse.response()
                parseResponse(response.statusCode().toInt(), response.bodyToString(), hashHex)
            }
        } catch (e: Exception) {
            LookupResult.Error("Request failed: ${e.message}")
        }
    }

    private fun parseResponse(status: Int, body: String, expectedHash: String): LookupResult {
        if (status == 401 || status == 403) return LookupResult.Error("API key rejected (HTTP $status)")
        if (status == 429) return LookupResult.Error("Quota exhausted (HTTP 429)")
        if (status != 200) return LookupResult.Error("HTTP $status: ${body.take(500)}")
        if (body.length > MAX_RESPONSE_CHARS) return LookupResult.Error("Provider response was unexpectedly large")

        return try {
            val json = JSONObject(body)
            if (!json.optBoolean("success", false)) {
                return LookupResult.Error("API reported failure: $body")
            }
            val results = json.optJSONArray("results")
            val first = results?.optJSONObject(0)
            if (first != null && first.optBoolean("found", false)) {
                val returnedHash = first.optString("hash")
                if (!returnedHash.equals(expectedHash, ignoreCase = true)) {
                    LookupResult.Error("Provider returned a result for a different hash")
                } else {
                    LookupResult.Found(first.getString("plaintext"), sourceUrl)
                }
            } else {
                LookupResult.NotFound(sourceUrl)
            }
        } catch (e: Exception) {
            LookupResult.Error("Could not parse response: ${e.message}")
        }
    }
}
