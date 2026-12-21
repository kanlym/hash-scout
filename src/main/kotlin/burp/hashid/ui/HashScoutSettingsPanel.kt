package burp.hashid.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.ui.settings.SettingsPanel
import burp.hashid.settings.ExtensionSettings
import burp.hashid.settings.SettingsChangeBus
import burp.hashid.wordlist.CrackStationWordlist
import java.awt.BorderLayout
import java.awt.Desktop
import java.awt.FlowLayout
import java.awt.GridLayout
import java.io.File
import java.net.URI
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComponent
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPasswordField

class HashScoutSettingsPanel(private val api: MontoyaApi) : SettingsPanel {

    private val wordlistStatusLabel = JLabel()
    private val useWordlistButton = JButton("Use it")
    private val apiKeyField = JPasswordField(28)
    private val apiKeyStatusLabel = JLabel()
    private val persistApiKey = JCheckBox("Store key in this Burp project (project files are not encrypted)")

    private val content: JComponent = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createEmptyBorder(10, 10, 10, 10)
        add(section("CrackStation wordlist", buildWordlistPanel()))
        add(Box.createVerticalStrut(10))
        add(section("md5decrypt.net online lookup", buildApiKeyPanel()))
        add(Box.createVerticalGlue())
    }

    init {
        refreshWordlistStatus()
        refreshApiKeyStatus()
    }

    override fun uiComponent(): JComponent = content

    override fun keywords(): Set<String> = setOf("hash scout", "hash", "crack", "wordlist", "md5decrypt", "salt")

    private fun section(title: String, body: JPanel): JPanel {
        val panel = JPanel(BorderLayout())
        panel.border = BorderFactory.createTitledBorder(title)
        panel.add(body, BorderLayout.CENTER)
        return panel
    }

    private fun buildWordlistPanel(): JPanel {
        val panel = JPanel()
        panel.layout = BoxLayout(panel, BoxLayout.Y_AXIS)

        val statusRow = JPanel(FlowLayout(FlowLayout.LEFT))
        statusRow.add(wordlistStatusLabel)
        panel.add(statusRow)

        val buttonRow = JPanel(FlowLayout(FlowLayout.LEFT))
        useWordlistButton.addActionListener {
            availableWordlist()?.let {
                ExtensionSettings.setWordlistPath(api, it.absolutePath)
                SettingsChangeBus.notifyChanged()
            }
        }
        buttonRow.add(useWordlistButton)
        buttonRow.add(
            JButton("Open download page in browser").apply {
                addActionListener { openInBrowser(CrackStationWordlist.LISTING_PAGE_URL) }
            },
        )
        buttonRow.add(
            JButton("Browse for a file I already have...").apply {
                addActionListener {
                    val chooser = JFileChooser(System.getProperty("user.home"))
                    chooser.fileSelectionMode = JFileChooser.FILES_ONLY
                    if (chooser.showOpenDialog(content) == JFileChooser.APPROVE_OPTION) {
                        ExtensionSettings.setWordlistPath(api, chooser.selectedFile.absolutePath)
                        refreshWordlistStatus()
                        SettingsChangeBus.notifyChanged()
                    }
                }
            },
        )
        panel.add(buttonRow)
        return panel
    }

    private fun refreshWordlistStatus() {
        val found = availableWordlist()
        useWordlistButton.isEnabled = found != null
        wordlistStatusLabel.text = if (found != null) {
            "Found: ${found.absolutePath}"
        } else {
            "Not found in the usual places - download it, then point \"Browse for a file\" at it."
        }
    }

    private fun buildApiKeyPanel(): JPanel {
        val panel = JPanel()
        panel.layout = BoxLayout(panel, BoxLayout.Y_AXIS)

        val statusRow = JPanel(FlowLayout(FlowLayout.LEFT))
        statusRow.add(apiKeyStatusLabel)
        panel.add(statusRow)

        val fieldRow = JPanel(GridLayout(1, 2, 4, 2))
        fieldRow.add(JLabel("API key:"))
        fieldRow.add(apiKeyField)
        panel.add(fieldRow)

        ExtensionSettings.getMd5DecryptApiKey(api)?.let { apiKeyField.text = it }
        persistApiKey.isSelected = ExtensionSettings.isApiKeyPersisted(api)
        panel.add(persistApiKey)

        val buttonRow = JPanel(FlowLayout(FlowLayout.LEFT))
        buttonRow.add(
            JButton("Save").apply {
                addActionListener {
                    val passwordChars = apiKeyField.password
                    val key = String(passwordChars).trim()
                    passwordChars.fill('\u0000')
                    if (key.isEmpty()) {
                        JOptionPane.showMessageDialog(content, "Enter a key first, or use Clear to remove it.")
                        return@addActionListener
                    }
                    ExtensionSettings.setMd5DecryptApiKey(api, key, persistApiKey.isSelected)
                    refreshApiKeyStatus()
                    SettingsChangeBus.notifyChanged()
                }
            },
        )
        buttonRow.add(
            JButton("Clear").apply {
                addActionListener {
                    ExtensionSettings.clearMd5DecryptApiKey(api)
                    apiKeyField.text = ""
                    persistApiKey.isSelected = false
                    refreshApiKeyStatus()
                    SettingsChangeBus.notifyChanged()
                }
            },
        )
        buttonRow.add(
            JButton("Get a key (md5decrypt.net)").apply {
                addActionListener { openInBrowser("https://md5decrypt.net/en/Api") }
            },
        )
        panel.add(buttonRow)

        val note = JLabel("Only a validated hexadecimal digest can be sent, after you confirm each lookup.")
        note.font = note.font.deriveFont(java.awt.Font.ITALIC)
        panel.add(note)

        return panel
    }

    private fun refreshApiKeyStatus() {
        apiKeyStatusLabel.text = if (ExtensionSettings.hasMd5DecryptApiKey(api)) {
            if (ExtensionSettings.isApiKeyPersisted(api)) {
                "Configured and stored in this Burp project."
            } else {
                "Configured for this extension session only."
            }
        } else {
            "Not configured - online lookup is hidden until a key is saved here."
        }
    }

    private fun availableWordlist() =
        ExtensionSettings.getWordlistPath(api)?.let { File(it) }?.takeIf { it.isFile }
            ?: CrackStationWordlist.findLocalWordlist()

    private fun openInBrowser(url: String) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI(url))
                return
            }
        } catch (_: Exception) {
            // fall through
        }
        JOptionPane.showMessageDialog(content, "Open this URL yourself: $url")
    }
}
