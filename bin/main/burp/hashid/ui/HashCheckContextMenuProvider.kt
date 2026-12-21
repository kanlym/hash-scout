package burp.hashid.ui

import burp.api.montoya.MontoyaApi
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse
import burp.hashid.detect.ValueAnalyzer
import java.awt.Component
import java.awt.Dimension
import java.awt.event.WindowAdapter
import java.awt.event.WindowEvent
import javax.swing.JMenuItem
import javax.swing.WindowConstants

/** Adds Hash Scout to the context menu of any request/response editor selection. */
class HashCheckContextMenuProvider(
    private val api: MontoyaApi,
    private val tasks: BackgroundTaskRegistry,
) : ContextMenuItemsProvider {

    override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
        if (!hasUsableSelection(event)) return emptyList()
        val item = JMenuItem("Inspect with Hash Scout")
        // The byte-array copy and UTF-8 decode below only run once the item is actually clicked,
        // not on every right-click just to decide whether to show it.
        item.addActionListener { extractSelectedText(event)?.let(::showAnalysisDialog) }
        return listOf(item)
    }

    /** Bounds check only, cheap enough to run on every right-click. */
    private fun hasUsableSelection(event: ContextMenuEvent): Boolean {
        val editor = event.messageEditorRequestResponse().orElse(null) ?: return false
        val range = editor.selectionOffsets().orElse(null) ?: return false
        val length = range.endIndexExclusive() - range.startIndexInclusive()
        return length in 1..ValueAnalyzer.MAX_INPUT_CHARS
    }

    private fun extractSelectedText(event: ContextMenuEvent): String? {
        val editor = event.messageEditorRequestResponse().orElse(null) ?: return null
        val range = editor.selectionOffsets().orElse(null) ?: return null
        if (range.endIndexExclusive() <= range.startIndexInclusive()) return null
        if (range.endIndexExclusive() - range.startIndexInclusive() > ValueAnalyzer.MAX_INPUT_CHARS) return null

        val requestResponse = editor.requestResponse()
        val message = if (editor.selectionContext() == MessageEditorHttpRequestResponse.SelectionContext.REQUEST) {
            requestResponse.request()
        } else {
            requestResponse.response() ?: return null
        }

        val selected = message.toByteArray().subArray(range)
        val text = selected.toString()
        return text.ifBlank { null }
    }

    private fun showAnalysisDialog(selection: String) {
        val panel = HashAnalysisPanel(api, selection, tasks, rootSourceLabel = "selected value")
        panel.preferredSize = Dimension(980, 650)
        // Keep the dialog tied to Burp when its window is moved or minimized.
        val dialog = javax.swing.JDialog(api.userInterface().swingUtils().suiteFrame(), "Hash Scout - selected value", false)
        dialog.defaultCloseOperation = WindowConstants.DISPOSE_ON_CLOSE
        dialog.contentPane = panel
        dialog.addWindowListener(object : WindowAdapter() {
            override fun windowClosed(event: WindowEvent) {
                panel.cancelRunningTasks()
            }
        })
        dialog.pack()
        dialog.setLocationRelativeTo(api.userInterface().swingUtils().suiteFrame())
        dialog.isVisible = true
    }
}
