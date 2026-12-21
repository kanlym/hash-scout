package burp.hashid.ui

import java.util.concurrent.ConcurrentHashMap
import javax.swing.SwingWorker

/** Tracks extension-owned workers so unloading cancels local work instead of orphaning it. */
class BackgroundTaskRegistry {
    private val workers = ConcurrentHashMap.newKeySet<SwingWorker<*, *>>()

    fun execute(worker: SwingWorker<*, *>) {
        workers += worker
        worker.addPropertyChangeListener { event ->
            if (event.propertyName == "state" && event.newValue == SwingWorker.StateValue.DONE) {
                workers -= worker
            }
        }
        worker.execute()
    }

    fun cancelAll() {
        workers.toList().forEach { it.cancel(true) }
        workers.clear()
    }
}
