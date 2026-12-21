package burp.hashid.ui

import burp.api.montoya.MontoyaApi
import burp.hashid.settings.ExtensionSettings
import burp.hashid.wordlist.CrackStationWordlist
import java.awt.BorderLayout
import java.awt.Desktop
import java.awt.Dialog
import java.awt.FlowLayout
import java.awt.GridLayout
import java.awt.Window
import java.net.URI
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JDialog
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPasswordField

class SettingsDialog(
    owner: Window?,
    private val api: MontoyaApi,
    private val onWordlistChosen: (String) -> Unit,
    private val onApiKeyChanged: () -> Unit,
) : JDialog(owner, "Settings", Dialog.ModalityType.APPLICATION_MODAL) {

    private val wordlistStatusLabel = JLabel()
    private val useWordlistButton = JButton("Use it")
    private val apiKeyField = JPasswordField(28)
    private val apiKeyStatusLabel = JLabel()
    private val persistApiKey = JCheckBox("Store key in this Burp project (project files are not encrypted)")

    init {
        layout = BorderLayout(8, 8)
        val content = JPanel()
        content.layout = javax.swing.BoxLayout(content, javax.swing.BoxLayout.Y_AXIS)
        content.border = BorderFactory.createEmptyBorder(10, 10, 10, 10)

        content.add(section("CrackStation wordlist", buildWordlistPanel()))
        content.add(javax.swing.Box.createVerticalStrut(10))
        content.add(section("md5decrypt.net online lookup", buildApiKeyPanel()))

        add(content, BorderLayout.CENTER)

        val closeRow = JPanel(FlowLayout(FlowLayout.RIGHT))
        closeRow.add(JButton("Close").apply { addActionListener { dispose() } })
        add(closeRow, BorderLayout.SOUTH)

        refreshWordlistStatus()
        refreshApiKeyStatus()

        pack()
        setLocationRelativeTo(owner)
    }

    private fun section(title: String, body: JPanel): JPanel {
        val panel = JPanel(BorderLayout())
        panel.border = BorderFactory.createTitledBorder(title)
        panel.add(body, BorderLayout.CENTER)
        return panel
    }

    private fun buildWordlistPanel(): JPanel {
        val panel = JPanel()
        panel.layout = javax.swing.BoxLayout(panel, javax.swing.BoxLayout.Y_AXIS)

        val statusRow = JPanel(FlowLayout(FlowLayout.LEFT))
        statusRow.add(wordlistStatusLabel)
        panel.add(statusRow)

        val buttonRow = JPanel(FlowLayout(FlowLayout.LEFT))
        useWordlistButton.addActionListener {
            availableWordlist()?.let {
                ExtensionSettings.setWordlistPath(api, it.absolutePath)
                onWordlistChosen(it.absolutePath)
            }
            dispose()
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
                    if (chooser.showOpenDialog(this@SettingsDialog) == JFileChooser.APPROVE_OPTION) {
                        ExtensionSettings.setWordlistPath(api, chooser.selectedFile.absolutePath)
                        onWordlistChosen(chooser.selectedFile.absolutePath)
                        dispose()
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
        panel.layout = javax.swing.BoxLayout(panel, javax.swing.BoxLayout.Y_AXIS)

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
                        JOptionPane.showMessageDialog(this@SettingsDialog, "Enter a key first, or use Clear to remove it.")
                        return@addActionListener
                    }
                    ExtensionSettings.setMd5DecryptApiKey(api, key, persistApiKey.isSelected)
                    refreshApiKeyStatus()
                    onApiKeyChanged()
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
                    onApiKeyChanged()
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
        ExtensionSettings.getWordlistPath(api)?.let { java.io.File(it) }?.takeIf { it.isFile }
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
        JOptionPane.showMessageDialog(this, "Open this URL yourself: $url")
    }
}
