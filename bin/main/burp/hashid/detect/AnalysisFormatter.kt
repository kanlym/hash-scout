package burp.hashid.detect

/** Renders an [AnalysisResult] tree as plain, indented text for display in a read-only text area. */
object AnalysisFormatter {

    fun render(result: AnalysisResult): String {
        val sb = StringBuilder()
        render(result, sb)
        if (sb.isEmpty()) sb.append("No base64, serialized-object, or known hash-digest pattern recognized.")
        return sb.toString()
    }

    /** Sections stay flush left and detail lines indent by one level, however deep the base64 nesting goes. */
    private fun render(result: AnalysisResult, sb: StringBuilder) {
        result.serialized?.let {
            sb.append("[serialized] ").append(it.format.label)
                .append(" (").append(it.confidence).append(") - ").append(it.detail).append('\n')
        }

        if (result.hashCandidates.isNotEmpty()) {
            sb.append("[hash candidates]\n")
            for (c in result.hashCandidates) {
                sb.append("  - ").append(c.algorithm).append(" (").append(c.confidence).append(")")
                if (c.note.isNotBlank()) sb.append(": ").append(c.note)
                sb.append('\n')
            }
        }

        result.composite?.let { composite ->
            sb.append("[composite] split on '").append(displayDelim(composite.delimiter))
                .append("' into ").append(composite.parts.size).append(" fields\n")
            for ((index, part) in composite.parts.withIndex()) {
                sb.append("  field ").append(index + 1).append(": ").append(truncate(part.text, 80))
                if (part.hashCandidates.isNotEmpty()) {
                    sb.append("  -> ").append(part.hashCandidates.joinToString(", ") { it.algorithm })
                }
                sb.append('\n')
            }
        }

        result.base64?.let { b64 ->
            sb.append("[base64 decoded] ").append(b64.decodedBytes.size).append(" bytes\n")
            if (b64.decodedAsText != null) {
                sb.append("  text: ").append(truncate(b64.decodedAsText)).append('\n')
            } else {
                sb.append("  (binary, not valid UTF-8 text)\n")
            }
            render(b64.nested, sb)
        }
    }

    private fun truncate(s: String, max: Int = 400): String =
        if (s.length <= max) s else s.substring(0, max) + "... [truncated, ${s.length} chars total]"

    private fun displayDelim(d: String): String = if (d == " ") "<space>" else if (d == "\t") "<tab>" else d
}
