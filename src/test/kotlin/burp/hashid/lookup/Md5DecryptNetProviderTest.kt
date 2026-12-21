package burp.hashid.lookup

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class Md5DecryptNetProviderTest {

    @Test
    fun `accepts recognized hexadecimal digest lengths`() {
        assertTrue(Md5DecryptNetProvider.isValidLookupHash("5f4dcc3b5aa765d61d8327deb882cf99"))
        assertTrue(Md5DecryptNetProvider.isValidLookupHash("a".repeat(128)))
    }

    @Test
    fun `rejects arbitrary selected content and crypt strings`() {
        assertFalse(Md5DecryptNetProvider.isValidLookupHash("session=secret-cookie-value"))
        assertFalse(Md5DecryptNetProvider.isValidLookupHash("\$2b\$12\$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"))
        assertFalse(Md5DecryptNetProvider.isValidLookupHash("a".repeat(129)))
    }
}
