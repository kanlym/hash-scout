package burp.hashid.wordlist

import java.io.File

/** Finds a manually downloaded CrackStation wordlist. */
object CrackStationWordlist {

    const val LISTING_PAGE_URL = "https://crackstation.net/crackstation-wordlist-password-cracking-dictionary.htm"

    private const val HUMAN_ONLY_FILENAME = "crackstation-human-only.txt"

    private fun candidatePaths(): List<File> {
        val home = System.getProperty("user.home")
        return listOf(
            File(home, "Pentest/Lists/CrackStation/$HUMAN_ONLY_FILENAME"),
            File(home, "Pentest/Lists/$HUMAN_ONLY_FILENAME"),
            File(home, "Downloads/$HUMAN_ONLY_FILENAME"),
        )
    }

    fun findLocalWordlist(): File? = candidatePaths().firstOrNull { it.isFile }
}
