package burp.hashid.settings

import java.util.concurrent.CopyOnWriteArrayList

/**
 * Broadcasts "a setting changed" to every open [burp.hashid.ui.HashAnalysisPanel] instance.
 * Needed because settings now live in Burp's native Settings window (one panel, shared across
 * the whole extension) rather than a dialog opened by, and only known to, a single panel.
 */
object SettingsChangeBus {
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    /** Returns an unsubscribe function; call it when the subscribing panel is disposed. */
    fun subscribe(listener: () -> Unit): () -> Unit {
        listeners += listener
        return { listeners -= listener }
    }

    fun notifyChanged() {
        for (listener in listeners) listener()
    }
}
