package burp.hashid

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import burp.hashid.ui.HashAnalysisPanel
import burp.hashid.ui.HashCheckContextMenuProvider
import burp.hashid.ui.HashScoutSettingsPanel
import burp.hashid.ui.BackgroundTaskRegistry
import burp.hashid.settings.ExtensionSettings

/** Entry point Burp loads: identifies and (locally, offline-first) cracks hash-like values. */
class HashIdExtension : BurpExtension {

    companion object {
        const val EXTENSION_NAME = "Hash Scout — Identifier & Cracker"
        const val TAB_TITLE = "Hash Scout"

        val EXTENSION_VERSION: String =
            HashIdExtension::class.java.`package`.implementationVersion ?: "development"
    }

    override fun initialize(api: MontoyaApi) {
        api.logging().logToOutput("Loading $EXTENSION_NAME v$EXTENSION_VERSION")

        api.extension().setName(EXTENSION_NAME)
        val tasks = BackgroundTaskRegistry()
        api.userInterface().registerSuiteTab(TAB_TITLE, HashAnalysisPanel(api, tasks = tasks))
        api.userInterface().registerContextMenuItemsProvider(HashCheckContextMenuProvider(api, tasks))
        api.userInterface().registerSettingsPanel(HashScoutSettingsPanel(api))

        api.extension().registerUnloadingHandler {
            tasks.cancelAll()
            ExtensionSettings.clearSessionSecrets()
            api.logging().logToOutput("$EXTENSION_NAME v$EXTENSION_VERSION unloaded.")
        }
    }
}
