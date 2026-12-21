package burp.hashid.settings

import burp.api.montoya.MontoyaApi

object ExtensionSettings {
    private const val MD5DECRYPT_API_KEY = "md5decrypt_net_api_key"
    private const val WORDLIST_PATH = "wordlist_path"
    @Volatile private var sessionApiKey: String? = null

    fun getMd5DecryptApiKey(api: MontoyaApi): String? =
        sessionApiKey ?: api.persistence().extensionData().getString(MD5DECRYPT_API_KEY)?.takeIf { it.isNotBlank() }

    fun hasMd5DecryptApiKey(api: MontoyaApi): Boolean = getMd5DecryptApiKey(api) != null

    fun setMd5DecryptApiKey(api: MontoyaApi, key: String, persistInProject: Boolean) {
        sessionApiKey = key
        if (persistInProject) {
            api.persistence().extensionData().setString(MD5DECRYPT_API_KEY, key)
        } else {
            api.persistence().extensionData().deleteString(MD5DECRYPT_API_KEY)
        }
    }

    fun isApiKeyPersisted(api: MontoyaApi): Boolean =
        api.persistence().extensionData().getString(MD5DECRYPT_API_KEY)?.isNotBlank() == true

    fun clearMd5DecryptApiKey(api: MontoyaApi) {
        sessionApiKey = null
        api.persistence().extensionData().deleteString(MD5DECRYPT_API_KEY)
    }

    fun clearSessionSecrets() {
        sessionApiKey = null
    }

    fun getWordlistPath(api: MontoyaApi): String? =
        api.persistence().extensionData().getString(WORDLIST_PATH)?.takeIf { it.isNotBlank() }

    fun setWordlistPath(api: MontoyaApi, path: String) {
        api.persistence().extensionData().setString(WORDLIST_PATH, path)
    }
}
