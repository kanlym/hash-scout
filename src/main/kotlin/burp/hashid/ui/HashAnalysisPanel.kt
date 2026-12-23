package burp.hashid.ui

import burp.api.montoya.MontoyaApi
import burp.hashid.crack.BruteForceCandidates
import burp.hashid.crack.CrackAlgorithm
import burp.hashid.crack.JwtAlgorithm
import burp.hashid.crack.JwtCracker
import burp.hashid.crack.JwtCrackResult
import burp.hashid.crack.LocalWordlistCracker
import burp.hashid.crack.SaltConfiguration
import burp.hashid.crack.SaltEncoding
import burp.hashid.crack.SaltOrder
import burp.hashid.detect.AnalysisFormatter
import burp.hashid.detect.AnalysisResult
import burp.hashid.detect.ExtractedHash
import burp.hashid.detect.ExtractedJwt
import burp.hashid.detect.ExtractedPart
import burp.hashid.detect.JwtFinding
import burp.hashid.detect.ValueAnalyzer
import burp.hashid.lookup.LookupResult
import burp.hashid.lookup.Md5DecryptNetProvider
import burp.hashid.settings.ExtensionSettings
import burp.hashid.settings.SettingsChangeBus
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.Font
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.io.File
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import javax.swing.BorderFactory
import javax.swing.Box
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JProgressBar
import javax.swing.JScrollPane
import javax.swing.JSpinner
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.SpinnerNumberModel
import javax.swing.SwingUtilities
import javax.swing.SwingWorker
import javax.swing.event.DocumentEvent
import javax.swing.event.DocumentListener

/** Shared by the suite tab and the context-menu dialog. */
class HashAnalysisPanel(
    private val api: MontoyaApi,
    initialValue: String = "",
    private val tasks: BackgroundTaskRegistry = BackgroundTaskRegistry(),
    private val rootSourceLabel: String = "",
) : JPanel(BorderLayout(8, 8)) {

    private val inputField = JTextField(initialValue)
    private val resultsArea = JTextArea(16, 70).apply {
        isEditable = false
        lineWrap = true
        wrapStyleWord = true
        font = Font(Font.MONOSPACED, Font.PLAIN, font.size)
    }
    private val hashChoiceCombo = JComboBox<Any>().apply {
        preferredSize = Dimension(460, preferredSize.height)
    }
    private val wordlistField = JTextField(defaultWordlistHint())
    private val browseButton = JButton("Browse...").apply { addActionListener { browseForWordlist() } }
    private val lookupButton = JButton("Crack Online").apply {
        addActionListener { runOnlineLookup() }
    }
    private val analyzeButton = JButton("Analyze").apply { addActionListener { runAnalysis() } }
    private val crackButton = JButton("Crack").apply { addActionListener { runCrack() } }
    private val haltButton = JButton("Halt").apply {
        isVisible = false
        addActionListener { haltCrack() }
    }
    private val crackProgressBar = JProgressBar(0, 100).apply {
        isVisible = false
        isStringPainted = true
    }
    private val progressStatsLabel = JLabel(" ").apply {
        font = font.deriveFont(java.awt.Font.PLAIN, font.size2D - 1f)
    }
    private val recoveredPasswordField = JTextField(32).apply { isEditable = false }
    private val copyPasswordButton = JButton("Copy password").apply {
        addActionListener { copyRecoveredPassword(showStatus = true) }
    }
    private val recoveredPasswordRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2)).apply {
        isVisible = false
        add(JLabel("Recovered password:"))
        add(recoveredPasswordField)
        add(copyPasswordButton)
    }
    private val extraOptionsButton = JButton("Extra options...")
    private val saltEnabledCheck = JCheckBox("Use a salt")
    private val saltSourceCombo = JComboBox<SaltSourceChoice>().apply {
        preferredSize = Dimension(280, preferredSize.height)
    }
    private val saltValueField = JTextField(26)
    private val saltOrderCombo = JComboBox(SaltOrder.values())
    private val saltEncodingCombo = JComboBox(SaltEncoding.values())
    private val saltPreviewLabel = JLabel("Salt disabled")
    private val saltOptionsPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createTitledBorder("Salted hash options")
    }
    private val bruteForceEnabledCheck = JCheckBox("Brute force instead of wordlist")
    private val bruteForcePresetCombo = JComboBox(
        arrayOf("Custom", "lowercase a-z", "UPPERCASE A-Z", "letters a-zA-Z", "digits 0-9", "letters + digits", "printable ASCII"),
    )
    private val bruteForceCharsetField = JTextField("abcdefghijklmnopqrstuvwxyz0123456789", 24)
    private val bruteForceMinLengthSpinner = JSpinner(SpinnerNumberModel(1, 1, 20, 1))
    private val bruteForceMaxLengthSpinner = JSpinner(SpinnerNumberModel(4, 1, 20, 1))
    private val bruteForceCountLabel = JLabel(" ")
    private val bruteForcePanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        border = BorderFactory.createTitledBorder("Brute force, like Intruder's own brute forcer payload")
    }
    private val extraOptionsPanel = JPanel().apply {
        layout = BoxLayout(this, BoxLayout.Y_AXIS)
        isVisible = false
    }
    private var extractedCompositeParts: List<ExtractedPart> = emptyList()
    private var manualSaltValue = ""
    private var lastSaltSourceWasManual = true
    private var updatingSaltControls = false
    private var currentCrackWorker: SwingWorker<*, *>? = null
    private var currentCrackCancellation: AtomicBoolean? = null
    private var currentAnalysisWorker: SwingWorker<*, *>? = null
    private val statusLabel = JLabel(" ")
    private val unsubscribeSettingsChanges = SettingsChangeBus.subscribe { onSettingsChanged() }

    init {
        border = BorderFactory.createEmptyBorder(8, 8, 8, 8)

        val topPanel = JPanel(BorderLayout(4, 4))
        topPanel.add(JLabel("Value:"), BorderLayout.WEST)
        topPanel.add(inputField, BorderLayout.CENTER)
        topPanel.add(analyzeButton, BorderLayout.EAST)
        add(topPanel, BorderLayout.NORTH)

        add(JScrollPane(resultsArea), BorderLayout.CENTER)

        val bottom = JPanel()
        bottom.layout = BoxLayout(bottom, BoxLayout.Y_AXIS)

        val choiceRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        choiceRow.add(JLabel("Hash to crack/look up:"))
        choiceRow.add(hashChoiceCombo)
        bottom.add(choiceRow)
        bottom.add(recoveredPasswordRow)

        val crackRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        crackRow.add(JLabel("Wordlist:"))
        wordlistField.preferredSize = Dimension(320, wordlistField.preferredSize.height)
        crackRow.add(wordlistField)
        crackRow.add(browseButton)
        crackRow.add(crackButton)
        crackRow.add(haltButton)
        crackRow.add(lookupButton)
        val settingsButton = JButton("Settings...").apply {
            addActionListener { api.userInterface().openSettingsWindow() }
        }
        crackRow.add(settingsButton)
        crackRow.add(extraOptionsButton)
        bottom.add(crackRow)

        val saltToggleRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        saltToggleRow.add(saltEnabledCheck)
        saltOptionsPanel.add(saltToggleRow)

        val saltValueRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        saltValueRow.add(JLabel("Salt source:"))
        saltValueRow.add(saltSourceCombo)
        saltValueRow.add(JLabel("Value:"))
        saltValueRow.add(saltValueField)
        saltOptionsPanel.add(saltValueRow)

        val saltRecipeRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        saltRecipeRow.add(JLabel("Order:"))
        saltRecipeRow.add(saltOrderCombo)
        saltRecipeRow.add(JLabel("Encoding:"))
        saltRecipeRow.add(saltEncodingCombo)
        saltRecipeRow.add(saltPreviewLabel)
        saltOptionsPanel.add(saltRecipeRow)
        extraOptionsPanel.add(saltOptionsPanel)

        val bruteForceToggleRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        bruteForceToggleRow.add(bruteForceEnabledCheck)
        bruteForcePanel.add(bruteForceToggleRow)

        val bruteForceCharsetRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        bruteForceCharsetRow.add(JLabel("Preset:"))
        bruteForceCharsetRow.add(bruteForcePresetCombo)
        bruteForceCharsetRow.add(JLabel("Charset:"))
        bruteForceCharsetField.preferredSize = Dimension(220, bruteForceCharsetField.preferredSize.height)
        bruteForceCharsetRow.add(bruteForceCharsetField)
        bruteForcePanel.add(bruteForceCharsetRow)

        val bruteForceLengthRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        bruteForceLengthRow.add(JLabel("Length:"))
        bruteForceLengthRow.add(bruteForceMinLengthSpinner)
        bruteForceLengthRow.add(JLabel("to"))
        bruteForceLengthRow.add(bruteForceMaxLengthSpinner)
        bruteForceLengthRow.add(bruteForceCountLabel)
        bruteForcePanel.add(bruteForceLengthRow)
        extraOptionsPanel.add(bruteForcePanel)

        bottom.add(extraOptionsPanel)

        val progressRow = JPanel(FlowLayout(FlowLayout.LEFT, 4, 2))
        crackProgressBar.preferredSize = Dimension(400, crackProgressBar.preferredSize.height)
        progressRow.add(crackProgressBar)
        progressRow.add(progressStatsLabel)
        bottom.add(progressRow)

        bottom.add(Box.createVerticalStrut(2))
        statusLabel.alignmentX = LEFT_ALIGNMENT
        bottom.add(statusLabel)

        add(bottom, BorderLayout.SOUTH)

        extraOptionsButton.addActionListener {
            extraOptionsPanel.isVisible = !extraOptionsPanel.isVisible
            extraOptionsButton.text = if (extraOptionsPanel.isVisible) "Hide extra options" else "Extra options..."
            revalidate()
        }
        saltEnabledCheck.addActionListener { updateSaltControls() }
        saltSourceCombo.addActionListener { handleSaltSourceChanged() }
        saltOrderCombo.addActionListener { updateSaltPreview() }
        saltEncodingCombo.addActionListener { updateSaltPreview() }
        saltValueField.document.addDocumentListener(object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = saltValueChanged()
            override fun removeUpdate(e: DocumentEvent?) = saltValueChanged()
            override fun changedUpdate(e: DocumentEvent?) = saltValueChanged()
        })
        bruteForceEnabledCheck.addActionListener { updateBruteForceControls() }
        bruteForcePresetCombo.addActionListener { applyBruteForcePreset() }
        bruteForceCharsetField.document.addDocumentListener(object : DocumentListener {
            override fun insertUpdate(e: DocumentEvent?) = updateBruteForceCount()
            override fun removeUpdate(e: DocumentEvent?) = updateBruteForceCount()
            override fun changedUpdate(e: DocumentEvent?) = updateBruteForceCount()
        })
        bruteForceMinLengthSpinner.addChangeListener { updateBruteForceCount() }
        bruteForceMaxLengthSpinner.addChangeListener { updateBruteForceCount() }

        rebuildSaltSources()
        updateSaltControls()
        updateBruteForceControls()
        hashChoiceCombo.addActionListener {
            refreshLookupButtonVisibility()
            rebuildSaltSources()
        }
        refreshLookupButtonVisibility()
        if (initialValue.isNotBlank()) runAnalysis()
    }

    private fun defaultWordlistHint(): String {
        return ExtensionSettings.getWordlistPath(api)?.takeIf { File(it).isFile } ?: ""
    }

    private fun currentValue(): String = inputField.text.trim()

    private class HashChoice(val extracted: ExtractedHash) {
        override fun toString(): String {
            val algos = extracted.candidates.joinToString("/") { it.algorithm }
            val value = extracted.value
            val shortValue = if (value.length > 48) value.take(45) + "..." else value
            return "$shortValue  [$algos]  via ${extracted.source}"
        }
    }

    private class JwtChoice(val extracted: ExtractedJwt) {
        override fun toString(): String = "JWT (${extracted.finding.algorithm ?: "?"})  via ${extracted.source}"
    }

    private class SaltSourceChoice(
        val label: String,
        val value: String? = null,
        val source: String? = null,
    ) {
        val isManual: Boolean get() = value == null
        override fun toString(): String = label
    }

    private fun runAnalysis() {
        val value = currentValue()
        clearRecoveredPassword()
        currentAnalysisWorker?.cancel(true)
        extractedCompositeParts = emptyList()
        hashChoiceCombo.removeAllItems()
        rebuildSaltSources()
        if (value.isEmpty()) {
            resultsArea.text = ""
            refreshLookupButtonVisibility()
            return
        }
        if (value.length > ValueAnalyzer.MAX_INPUT_CHARS) {
            resultsArea.text = "Selection is too large to analyze safely."
            setStatus("Limit: ${ValueAnalyzer.MAX_INPUT_CHARS} characters; received ${value.length}.")
            refreshLookupButtonVisibility()
            return
        }

        analyzeButton.isEnabled = false
        setStatus("Analyzing ${value.length} characters...")
        val worker = object : SwingWorker<AnalysisResult, Void>() {
            override fun doInBackground(): AnalysisResult = ValueAnalyzer.analyze(value)

            override fun done() {
                analyzeButton.isEnabled = true
                currentAnalysisWorker = null
                if (isCancelled) return
                try {
                    val result = get()
                    resultsArea.text = AnalysisFormatter.render(result)
                    extractedCompositeParts = ValueAnalyzer.extractCompositeParts(result, rootSourceLabel)
                    val extracted = ValueAnalyzer.extractHashCandidates(result, rootSourceLabel)
                    val extractedJwts = ValueAnalyzer.extractJwts(result, rootSourceLabel)
                    for (hash in extracted) hashChoiceCombo.addItem(HashChoice(hash))
                    for (jwt in extractedJwts) hashChoiceCombo.addItem(JwtChoice(jwt))
                    if (hashChoiceCombo.itemCount > 0) hashChoiceCombo.selectedIndex = 0
                    val foundCount = extracted.size + extractedJwts.size
                    setStatus(
                        "Analyzed ${value.length} characters" +
                            if (foundCount == 0) "." else "; found $foundCount candidate value(s).",
                    )
                    refreshLookupButtonVisibility()
                    rebuildSaltSources()
                } catch (_: CancellationException) {
                    // A newer analysis or extension unload replaced this one.
                } catch (e: ExecutionException) {
                    reportWorkerFailure("Analysis", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("Analysis", e)
                }
            }
        }
        currentAnalysisWorker = worker
        tasks.execute(worker)
    }

    private fun selectedHash(): ExtractedHash {
        val choice = hashChoiceCombo.selectedItem as? HashChoice
        return choice?.extracted ?: ExtractedHash(currentValue(), emptyList(), "raw input")
    }

    private fun selectedDetectedHash(): ExtractedHash? =
        (hashChoiceCombo.selectedItem as? HashChoice)?.extracted

    private fun selectedJwt(): ExtractedJwt? = (hashChoiceCombo.selectedItem as? JwtChoice)?.extracted

    private fun browseForWordlist() {
        val chooser = JFileChooser(wordlistField.text.ifBlank { System.getProperty("user.home") })
        chooser.fileSelectionMode = JFileChooser.FILES_ONLY
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            wordlistField.text = chooser.selectedFile.absolutePath
            ExtensionSettings.setWordlistPath(api, chooser.selectedFile.absolutePath)
        }
    }

    /** Called when the wordlist path or API key changes from Hash Scout's panel in Burp's native Settings window. */
    private fun onSettingsChanged() {
        if (wordlistField.text.isBlank()) {
            ExtensionSettings.getWordlistPath(api)?.takeIf { File(it).isFile }?.let { wordlistField.text = it }
        }
        refreshLookupButtonVisibility()
    }

    private fun refreshLookupButtonVisibility() {
        lookupButton.isVisible = ExtensionSettings.hasMd5DecryptApiKey(api)
        lookupButton.isEnabled = lookupButton.isVisible &&
            selectedDetectedHash()?.value?.let(Md5DecryptNetProvider::isValidLookupHash) == true
    }

    private fun saltValueChanged() {
        if (!updatingSaltControls && (saltSourceCombo.selectedItem as? SaltSourceChoice)?.isManual != false) {
            manualSaltValue = saltValueField.text
        }
        updateSaltPreview()
    }

    private fun rebuildSaltSources() {
        val previous = saltSourceCombo.selectedItem as? SaltSourceChoice
        if (previous?.isManual != false) manualSaltValue = saltValueField.text
        val selectedHashValue = selectedDetectedHash()?.value
        val choices = extractedCompositeParts
            .filter { it.value.isNotBlank() && it.value != selectedHashValue }
            .distinctBy { it.value to it.source }

        updatingSaltControls = true
        saltSourceCombo.removeAllItems()
        saltSourceCombo.addItem(SaltSourceChoice("Manual entry"))
        for (part in choices) {
            val shortValue = if (part.value.length > 32) part.value.take(29) + "..." else part.value
            saltSourceCombo.addItem(SaltSourceChoice("$shortValue  via ${part.source}", part.value, part.source))
        }
        val matchingIndex = if (previous?.isManual == false) {
            (1 until saltSourceCombo.itemCount).firstOrNull {
                val item = saltSourceCombo.getItemAt(it)
                item.value == previous.value && item.source == previous.source
            } ?: 0
        } else {
            0
        }
        saltSourceCombo.selectedIndex = matchingIndex
        val selected = saltSourceCombo.selectedItem as SaltSourceChoice
        saltValueField.text = selected.value ?: manualSaltValue
        saltValueField.isEditable = selected.isManual
        lastSaltSourceWasManual = selected.isManual
        updatingSaltControls = false
        updateSaltControls()
    }

    private fun handleSaltSourceChanged() {
        if (updatingSaltControls) return
        if (lastSaltSourceWasManual) manualSaltValue = saltValueField.text
        val selected = saltSourceCombo.selectedItem as? SaltSourceChoice ?: return
        updatingSaltControls = true
        saltValueField.text = selected.value ?: manualSaltValue
        saltValueField.isEditable = selected.isManual
        lastSaltSourceWasManual = selected.isManual
        updatingSaltControls = false
        updateSaltControls()
    }

    private fun updateSaltControls() {
        val enabled = saltEnabledCheck.isSelected
        saltSourceCombo.isEnabled = enabled
        saltValueField.isEnabled = enabled
        saltValueField.isEditable = enabled && ((saltSourceCombo.selectedItem as? SaltSourceChoice)?.isManual != false)
        saltOrderCombo.isEnabled = enabled
        saltEncodingCombo.isEnabled = enabled
        updateSaltPreview()
    }

    private fun updateSaltPreview() {
        if (!saltEnabledCheck.isSelected) {
            saltPreviewLabel.text = "Salt disabled"
            return
        }
        try {
            val salt = selectedSaltConfiguration()
            val saltBytes = salt?.saltBytes()?.joinToString(" ") { "%02x".format(it.toInt() and 0xff) }.orEmpty()
            val abbreviated = if (saltBytes.length > 47) saltBytes.take(47) + "..." else saltBytes
            saltPreviewLabel.text = when (salt?.order) {
                SaltOrder.SALT_THEN_PASSWORD -> "Bytes: [$abbreviated] + candidate"
                SaltOrder.PASSWORD_THEN_SALT -> "Bytes: candidate + [$abbreviated]"
                null -> "Salt disabled"
            }
        } catch (e: IllegalArgumentException) {
            saltPreviewLabel.text = e.message ?: "Invalid salt"
        }
    }

    private fun selectedSaltConfiguration(): SaltConfiguration? {
        if (!saltEnabledCheck.isSelected) return null
        return SaltConfiguration(
            value = saltValueField.text,
            order = saltOrderCombo.selectedItem as SaltOrder,
            encoding = saltEncodingCombo.selectedItem as SaltEncoding,
        )
    }

    private fun updateBruteForceControls() {
        val enabled = bruteForceEnabledCheck.isSelected
        bruteForcePresetCombo.isEnabled = enabled
        bruteForceCharsetField.isEnabled = enabled
        bruteForceMinLengthSpinner.isEnabled = enabled
        bruteForceMaxLengthSpinner.isEnabled = enabled
        wordlistField.isEnabled = !enabled
        browseButton.isEnabled = !enabled
        updateBruteForceCount()
    }

    private fun applyBruteForcePreset() {
        val preset = bruteForcePresetCombo.selectedItem as? String ?: return
        presetCharset(preset)?.let { bruteForceCharsetField.text = it }
    }

    private fun presetCharset(name: String): String? = when (name) {
        "lowercase a-z" -> "abcdefghijklmnopqrstuvwxyz"
        "UPPERCASE A-Z" -> "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "letters a-zA-Z" -> "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "digits 0-9" -> "0123456789"
        "letters + digits" -> "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        "printable ASCII" -> (0x20..0x7e).joinToString("") { it.toChar().toString() }
        else -> null
    }

    /** Shows the total candidate count up front, same as Intruder's own brute forcer payload preview. */
    private fun updateBruteForceCount() {
        if (!bruteForceEnabledCheck.isSelected) {
            bruteForceCountLabel.text = " "
            return
        }
        try {
            bruteForceCountLabel.text = "${"%,d".format(currentBruteForceCandidates().totalCount)} candidates"
        } catch (e: Exception) {
            bruteForceCountLabel.text = e.message ?: "Invalid brute-force settings"
        }
    }

    private fun currentBruteForceCandidates(): BruteForceCandidates = BruteForceCandidates(
        bruteForceCharsetField.text,
        bruteForceMinLengthSpinner.value as Int,
        bruteForceMaxLengthSpinner.value as Int,
    )

    private fun onCrackWorkerStarted(threadCount: Int) {
        crackButton.isEnabled = false
        haltButton.isVisible = true
        crackProgressBar.isVisible = true
        crackProgressBar.value = 0
        crackProgressBar.string = "0%"
        progressStatsLabel.text = "Starting ($threadCount thread(s))..."
    }

    private fun onCrackWorkerFinished() {
        crackButton.isEnabled = true
        haltButton.isVisible = false
        haltButton.isEnabled = true
        crackProgressBar.isVisible = false
        progressStatsLabel.text = " "
        currentCrackWorker = null
        currentCrackCancellation = null
    }

    /** Updates the progress bar and stats label for one report; returns the decile to pass in next time. */
    private fun renderCrackProgress(progress: burp.hashid.crack.CrackProgress, lastLoggedDecile: Int): Int {
        val percent = if (progress.totalBytes > 0) {
            (progress.bytesScanned * 100 / progress.totalBytes).toInt().coerceIn(0, 100)
        } else {
            0
        }
        crackProgressBar.value = percent
        crackProgressBar.string = "$percent%"

        val elapsedSec = progress.elapsedMillis / 1000.0
        val wordsPerSec = if (elapsedSec > 0) progress.wordsScanned / elapsedSec else 0.0
        val bytesPerSec = if (elapsedSec > 0) progress.bytesScanned / elapsedSec else 0.0
        val remainingBytes = (progress.totalBytes - progress.bytesScanned).coerceAtLeast(0)
        val etaSec = if (bytesPerSec > 0) remainingBytes / bytesPerSec else -1.0

        progressStatsLabel.text = buildString {
            append("%,d words scanned".format(progress.wordsScanned))
            append(" | %,.0f words/sec".format(wordsPerSec))
            append(" | ${progress.threadCount} thread(s)")
            append(" | elapsed %.0fs".format(elapsedSec))
            if (etaSec >= 0) append(" | ETA ~%.0fs".format(etaSec))
        }

        val decile = percent / 10
        if (decile != lastLoggedDecile) {
            appendResult("... $percent% scanned (%,d words, %,.0f words/sec)".format(progress.wordsScanned, wordsPerSec))
        }
        return decile
    }

    private fun runCrack() {
        selectedJwt()?.let { runCrackJwt(it); return }
        val target = selectedHash()
        val value = target.value
        val detectedAlgorithms = algorithmsFor(target)
        if (detectedAlgorithms.isEmpty()) {
            setStatus("No crackable algorithm recognized for \"${value.take(20)}\". Pick a detected hash from the dropdown, or paste a plain hex digest.")
            return
        }
        val salt = try {
            selectedSaltConfiguration()
        } catch (e: IllegalArgumentException) {
            setStatus("Salt configuration is invalid: ${e.message}")
            return
        }
        val algorithms = if (salt == null) detectedAlgorithms else detectedAlgorithms.filterNot { it == CrackAlgorithm.NTLM }
        if (algorithms.isEmpty()) {
            setStatus("Salted cracking is not available for NTLM; select an unsalted run or a digest algorithm such as MD5/SHA.")
            return
        }
        if (bruteForceEnabledCheck.isSelected) runCrackHashBruteForce(value, algorithms, salt) else runCrackHashWordlist(value, algorithms, salt)
    }

    private fun runCrackHashWordlist(value: String, algorithms: List<CrackAlgorithm>, salt: SaltConfiguration?) {
        val path = wordlistField.text.trim()
        val file = File(path)
        if (!file.isFile) {
            setStatus("Wordlist not found: $path (see Settings... to get one)")
            return
        }
        ExtensionSettings.setWordlistPath(api, file.absolutePath)
        wordlistField.text = file.absolutePath

        val threadCount = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        clearRecoveredPassword()
        val saltSummary = salt?.let { " with ${it.order.label} (${it.encoding.label})" }.orEmpty()
        setStatus("Cracking against ${file.name} (${algorithms.joinToString { it.label }})$saltSummary...")
        onCrackWorkerStarted(threadCount)
        appendResult("--- Cracking ${file.name} (${"%,d".format(file.length())} bytes) against ${algorithms.joinToString { it.label }}$saltSummary using $threadCount thread(s) ---")

        var lastLoggedDecile = -1
        val cancelRequested = AtomicBoolean(false)
        val worker = object : SwingWorker<burp.hashid.crack.CrackResult?, burp.hashid.crack.CrackProgress>() {
            override fun doInBackground() = LocalWordlistCracker.crackParallel(
                value, algorithms, file,
                threadCount = threadCount,
                onProgress = { progress -> publish(progress) },
                isCancelled = { cancelRequested.get() || isCancelled },
                salt = salt,
            )

            override fun process(chunks: MutableList<burp.hashid.crack.CrackProgress>) {
                if (cancelRequested.get()) return
                val progress = chunks.lastOrNull() ?: return
                lastLoggedDecile = renderCrackProgress(progress, lastLoggedDecile)
            }

            override fun done() {
                onCrackWorkerFinished()
                if (cancelRequested.get() || isCancelled) {
                    appendResult("--- Cracking halted by user (wordlist: $path) ---")
                    setStatus("Halted.")
                    return
                }
                try {
                    val result = get()
                    if (result != null) {
                        appendResult(
                            "CRACKED with ${result.algorithm.label}: \"${result.plaintext}\" " +
                                "(word #${result.linesScanned} of ${result.wordlistSource})",
                        )
                        showRecoveredPassword(result.plaintext)
                    } else {
                        appendResult("--- No match found in $path for algorithms: ${algorithms.joinToString { it.label }} ---")
                        setStatus("No match found.")
                    }
                } catch (_: CancellationException) {
                    setStatus("Halted.")
                } catch (e: ExecutionException) {
                    reportWorkerFailure("Local cracking", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("Local cracking", e)
                }
            }
        }
        currentCrackWorker = worker
        currentCrackCancellation = cancelRequested
        tasks.execute(worker)
    }

    private fun runCrackHashBruteForce(value: String, algorithms: List<CrackAlgorithm>, salt: SaltConfiguration?) {
        val candidates = try {
            currentBruteForceCandidates()
        } catch (e: Exception) {
            setStatus("Brute-force settings are invalid: ${e.message}")
            return
        }
        val threadCount = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        clearRecoveredPassword()
        val saltSummary = salt?.let { " with ${it.order.label} (${it.encoding.label})" }.orEmpty()
        setStatus("Brute-forcing ${"%,d".format(candidates.totalCount)} candidates (${algorithms.joinToString { it.label }})$saltSummary...")
        onCrackWorkerStarted(threadCount)
        appendResult("--- Brute-forcing ${candidates.describe()} against ${algorithms.joinToString { it.label }}$saltSummary using $threadCount thread(s) ---")

        var lastLoggedDecile = -1
        val cancelRequested = AtomicBoolean(false)
        val worker = object : SwingWorker<burp.hashid.crack.CrackResult?, burp.hashid.crack.CrackProgress>() {
            override fun doInBackground() = LocalWordlistCracker.crackBruteForceParallel(
                value, algorithms, candidates,
                threadCount = threadCount,
                onProgress = { progress -> publish(progress) },
                isCancelled = { cancelRequested.get() || isCancelled },
                salt = salt,
            )

            override fun process(chunks: MutableList<burp.hashid.crack.CrackProgress>) {
                if (cancelRequested.get()) return
                val progress = chunks.lastOrNull() ?: return
                lastLoggedDecile = renderCrackProgress(progress, lastLoggedDecile)
            }

            override fun done() {
                onCrackWorkerFinished()
                if (cancelRequested.get() || isCancelled) {
                    appendResult("--- Brute force halted by user ---")
                    setStatus("Halted.")
                    return
                }
                try {
                    val result = get()
                    if (result != null) {
                        appendResult("CRACKED with ${result.algorithm.label}: \"${result.plaintext}\" (candidate #${result.linesScanned})")
                        showRecoveredPassword(result.plaintext)
                    } else {
                        appendResult("--- No match found among ${"%,d".format(candidates.totalCount)} brute-force candidates ---")
                        setStatus("No match found.")
                    }
                } catch (_: CancellationException) {
                    setStatus("Halted.")
                } catch (e: ExecutionException) {
                    reportWorkerFailure("Brute force cracking", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("Brute force cracking", e)
                }
            }
        }
        currentCrackWorker = worker
        currentCrackCancellation = cancelRequested
        tasks.execute(worker)
    }

    /**
     * JWT secret cracking shares the wordlist/progress UI with [runCrack] but a different
     * engine: the key is the candidate and the message is fixed, instead of the other way round,
     * and there's no salt or algorithm auto-detection to do - the header already names one algorithm.
     */
    private fun runCrackJwt(extracted: ExtractedJwt) {
        val jwt = extracted.finding
        if (jwt.algorithm.equals("none", ignoreCase = true) || jwt.signatureIsEmpty) {
            setStatus("This token is unsigned (alg=none) - there is no secret to crack.")
            return
        }
        val algorithm = JwtAlgorithm.fromHeaderAlg(jwt.algorithm)
        if (algorithm == null) {
            setStatus("\"${jwt.algorithm}\" is an asymmetric algorithm - wordlist cracking does not apply here.")
            return
        }
        if (bruteForceEnabledCheck.isSelected) runCrackJwtBruteForce(jwt, algorithm) else runCrackJwtWordlist(jwt, algorithm)
    }

    private fun runCrackJwtWordlist(jwt: JwtFinding, algorithm: JwtAlgorithm) {
        val path = wordlistField.text.trim()
        val file = File(path)
        if (!file.isFile) {
            setStatus("Wordlist not found: $path (see Settings... to get one)")
            return
        }
        ExtensionSettings.setWordlistPath(api, file.absolutePath)
        wordlistField.text = file.absolutePath

        val threadCount = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        clearRecoveredPassword()
        setStatus("Cracking JWT secret against ${file.name} (${algorithm.label})...")
        onCrackWorkerStarted(threadCount)
        appendResult("--- Cracking JWT secret (${algorithm.label}) against ${file.name} (${"%,d".format(file.length())} bytes) using $threadCount thread(s) ---")

        var lastLoggedDecile = -1
        val cancelRequested = AtomicBoolean(false)
        val worker = object : SwingWorker<JwtCrackResult?, burp.hashid.crack.CrackProgress>() {
            override fun doInBackground() = JwtCracker.crackParallel(
                jwt.signingInput, jwt.signatureBytes, listOf(algorithm), file,
                threadCount = threadCount,
                onProgress = { progress -> publish(progress) },
                isCancelled = { cancelRequested.get() || isCancelled },
            )

            override fun process(chunks: MutableList<burp.hashid.crack.CrackProgress>) {
                if (cancelRequested.get()) return
                val progress = chunks.lastOrNull() ?: return
                lastLoggedDecile = renderCrackProgress(progress, lastLoggedDecile)
            }

            override fun done() {
                onCrackWorkerFinished()
                if (cancelRequested.get() || isCancelled) {
                    appendResult("--- Cracking halted by user (wordlist: $path) ---")
                    setStatus("Halted.")
                    return
                }
                try {
                    val result = get()
                    if (result != null) {
                        appendResult(
                            "CRACKED JWT secret with ${result.algorithm.label}: \"${result.secret}\" " +
                                "(word #${result.linesScanned} of ${result.wordlistSource})",
                        )
                        showRecoveredPassword(result.secret)
                    } else {
                        appendResult("--- No match found in $path for JWT secret (${algorithm.label}) ---")
                        setStatus("No match found.")
                    }
                } catch (_: CancellationException) {
                    setStatus("Halted.")
                } catch (e: ExecutionException) {
                    reportWorkerFailure("JWT cracking", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("JWT cracking", e)
                }
            }
        }
        currentCrackWorker = worker
        currentCrackCancellation = cancelRequested
        tasks.execute(worker)
    }

    private fun runCrackJwtBruteForce(jwt: JwtFinding, algorithm: JwtAlgorithm) {
        val candidates = try {
            currentBruteForceCandidates()
        } catch (e: Exception) {
            setStatus("Brute-force settings are invalid: ${e.message}")
            return
        }
        val threadCount = Runtime.getRuntime().availableProcessors().coerceIn(1, 8)
        clearRecoveredPassword()
        setStatus("Brute-forcing JWT secret against ${"%,d".format(candidates.totalCount)} candidates (${algorithm.label})...")
        onCrackWorkerStarted(threadCount)
        appendResult("--- Brute-forcing JWT secret (${algorithm.label}) over ${candidates.describe()} using $threadCount thread(s) ---")

        var lastLoggedDecile = -1
        val cancelRequested = AtomicBoolean(false)
        val worker = object : SwingWorker<JwtCrackResult?, burp.hashid.crack.CrackProgress>() {
            override fun doInBackground() = JwtCracker.crackBruteForceParallel(
                jwt.signingInput, jwt.signatureBytes, listOf(algorithm), candidates,
                threadCount = threadCount,
                onProgress = { progress -> publish(progress) },
                isCancelled = { cancelRequested.get() || isCancelled },
            )

            override fun process(chunks: MutableList<burp.hashid.crack.CrackProgress>) {
                if (cancelRequested.get()) return
                val progress = chunks.lastOrNull() ?: return
                lastLoggedDecile = renderCrackProgress(progress, lastLoggedDecile)
            }

            override fun done() {
                onCrackWorkerFinished()
                if (cancelRequested.get() || isCancelled) {
                    appendResult("--- Brute force halted by user ---")
                    setStatus("Halted.")
                    return
                }
                try {
                    val result = get()
                    if (result != null) {
                        appendResult("CRACKED JWT secret with ${result.algorithm.label}: \"${result.secret}\" (candidate #${result.linesScanned})")
                        showRecoveredPassword(result.secret)
                    } else {
                        appendResult("--- No match found among ${"%,d".format(candidates.totalCount)} brute-force candidates ---")
                        setStatus("No match found.")
                    }
                } catch (_: CancellationException) {
                    setStatus("Halted.")
                } catch (e: ExecutionException) {
                    reportWorkerFailure("JWT brute force", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("JWT brute force", e)
                }
            }
        }
        currentCrackWorker = worker
        currentCrackCancellation = cancelRequested
        tasks.execute(worker)
    }

    private fun haltCrack() {
        val cancellation = currentCrackCancellation ?: return
        if (!cancellation.compareAndSet(false, true)) return
        haltButton.isEnabled = false
        progressStatsLabel.text = "Stopping worker threads..."
        setStatus("Halting...")
        currentCrackWorker?.cancel(true)
    }

    private fun algorithmsFor(target: ExtractedHash): List<CrackAlgorithm> {
        val fromDetection = target.candidates.mapNotNull { CrackAlgorithm.fromDetectedAlgorithmName(it.algorithm) }.distinct()
        if (fromDetection.isNotEmpty()) return fromDetection
        return if (target.value.matches(Regex("^[0-9a-fA-F]+$"))) {
            CrackAlgorithm.candidatesForHexLength(target.value.length)
        } else {
            emptyList()
        }
    }

    private fun runOnlineLookup() {
        val target = selectedDetectedHash()
        if (target == null || !Md5DecryptNetProvider.isValidLookupHash(target.value)) {
            setStatus("Select an analyzed hexadecimal digest before using online lookup.")
            return
        }
        val value = target.value
        val apiKey = ExtensionSettings.getMd5DecryptApiKey(api)
        if (apiKey == null) {
            setStatus("No md5decrypt.net API key saved - add one in Settings...")
            return
        }
        val provider = Md5DecryptNetProvider(api, apiKey)
        val confirmed = JOptionPane.showConfirmDialog(
            this,
            "Send this digest to md5decrypt.net?\n\n$value\n\n" +
                "This discloses the digest and your interest in it to a third party.",
            "Confirm online lookup",
            JOptionPane.OK_CANCEL_OPTION,
            JOptionPane.WARNING_MESSAGE,
        )
        if (confirmed != JOptionPane.OK_OPTION) return

        setStatus("Querying ${provider.name}...")
        lookupButton.isEnabled = false
        val worker = object : SwingWorker<LookupResult, Void>() {
            override fun doInBackground(): LookupResult = provider.lookup(value, null)
            override fun done() {
                refreshLookupButtonVisibility()
                if (isCancelled) return
                try {
                    when (val result = get()) {
                        is LookupResult.Found -> {
                            appendResult("ONLINE MATCH (${result.source}): \"${result.plaintext}\"")
                            showRecoveredPassword(result.plaintext)
                        }
                        is LookupResult.NotFound -> {
                            appendResult("Not found via ${result.source}.")
                            setStatus("No online match.")
                        }
                        is LookupResult.Error -> {
                            appendResult("Lookup error: ${result.message}")
                            setStatus("Lookup failed.")
                        }
                    }
                } catch (_: CancellationException) {
                    setStatus("Lookup cancelled.")
                } catch (e: ExecutionException) {
                    reportWorkerFailure("Online lookup", e.cause ?: e)
                } catch (e: Exception) {
                    reportWorkerFailure("Online lookup", e)
                }
            }
        }
        tasks.execute(worker)
    }

    private fun reportWorkerFailure(operation: String, error: Throwable) {
        api.logging().logToError("$operation failed", error)
        appendResult("$operation failed: ${error.message ?: error.javaClass.simpleName}")
        setStatus("$operation failed; details were written to the extension error log.")
    }

    private fun showRecoveredPassword(plaintext: String) {
        recoveredPasswordField.text = plaintext
        recoveredPasswordRow.isVisible = true
        recoveredPasswordRow.revalidate()
        copyRecoveredPassword(showStatus = false)
    }

    private fun copyRecoveredPassword(showStatus: Boolean) {
        val plaintext = recoveredPasswordField.text
        if (plaintext.isEmpty()) return
        try {
            Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(plaintext), null)
            setStatus(if (showStatus) "Password copied to clipboard." else "Match found; password copied to clipboard.")
        } catch (e: Exception) {
            api.logging().logToError("Could not copy recovered password to the clipboard", e)
            setStatus("Match found, but the clipboard was unavailable.")
        }
    }

    private fun clearRecoveredPassword() {
        recoveredPasswordField.text = ""
        recoveredPasswordRow.isVisible = false
    }

    /** Called when this panel's window closes (context-menu dialogs only; the suite tab's lives for the extension's lifetime). */
    fun cancelRunningTasks() {
        currentCrackCancellation?.set(true)
        currentCrackWorker?.cancel(true)
        currentAnalysisWorker?.cancel(true)
        unsubscribeSettingsChanges()
    }

    private fun appendResult(line: String) {
        val append = Runnable {
            resultsArea.append("\n$line\n")
            resultsArea.caretPosition = resultsArea.document.length
        }
        if (SwingUtilities.isEventDispatchThread()) append.run() else SwingUtilities.invokeLater(append)
    }

    private fun setStatus(text: String) {
        val update = Runnable { statusLabel.text = text }
        if (SwingUtilities.isEventDispatchThread()) update.run() else SwingUtilities.invokeLater(update)
    }
}
