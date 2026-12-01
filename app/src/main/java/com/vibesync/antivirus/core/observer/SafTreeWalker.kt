package com.vibesync.antivirus.core.observer

import android.content.Context
import android.net.Uri
import com.vibesync.antivirus.BuildConfig
import android.util.Log
import androidx.documentfile.provider.DocumentFile
import java.util.ArrayDeque

/** Bounded SAF traversal remains inside the user-granted trees. Run on IO. */
object SafTreeWalker {
    private const val MAX_DIRECTORY_VISITS = 10_000

    fun files(
        context: Context,
        roots: List<Uri>,
        maxDepth: Int = 10,
        maxFiles: Int = 1_000,
        onFileError: (Uri, Exception) -> Unit = { _, _ -> }
    ): Sequence<DocumentFile> = sequence {
        data class PendingDirectory(val document: DocumentFile, val depth: Int)
        val pending = ArrayDeque<PendingDirectory>()
        val visitedDirectories = HashSet<String>()
        val visitedFiles = HashSet<String>()
        val uniqueRoots = roots.distinctBy { it.toString() }
        var duplicateDirectoryCount = 0
        var duplicateFileCount = 0
        var unreadableFileCount = 0
        var inspectedFiles = 0

        for (uri in uniqueRoots) {
            try {
                DocumentFile.fromTreeUri(context, uri)?.let { pending.addLast(PendingDirectory(it, 0)) }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (BuildConfig.DEBUG) Log.d("ScanDebug", "Unable to open selected SAF root: $uri", error)
            }
        }

        while (pending.isNotEmpty() && inspectedFiles < maxFiles && visitedDirectories.size < MAX_DIRECTORY_VISITS) {
            val (directory, depth) = pending.removeFirst()
            val directoryKey = directory.uri.toString()
            if (depth > maxDepth) continue
            if (!SafDocumentPolicy.shouldTraverse(directory.name)) continue
            if (!visitedDirectories.add(directoryKey)) {
                duplicateDirectoryCount++
                continue
            }
            val children = try {
                if (directory.canRead()) directory.listFiles() else emptyArray()
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.e("ScanDebug", "Unable to enumerate selected SAF directory: " + directoryKey, error)
                emptyArray()
            }

            for (child in children) {
                if (inspectedFiles >= maxFiles) break
                try {
                    val childUri = child.uri
                    when {
                        child.isDirectory -> {
                            if (SafDocumentPolicy.shouldTraverse(child.name) && depth + 1 <= maxDepth) {
                                pending.addLast(PendingDirectory(child, depth + 1))
                            }
                        }
                        child.isFile -> {
                            if (!SafDocumentPolicy.shouldTraverse(child.name)) continue
                            if (!visitedFiles.add(childUri.toString())) {
                                duplicateFileCount++
                            } else {
                                inspectedFiles += 1
                                if (child.canRead()) yield(child)
                                else {
                                    unreadableFileCount++
                                    onFileError(childUri, SecurityException("The selected SAF document is not readable."))
                                }
                            }
                        }
                    }
                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    val failedUri = runCatching { child.uri }.getOrNull()
                    if (failedUri != null) onFileError(failedUri, error)
                    else if (BuildConfig.DEBUG) Log.d("ScanDebug", "Skipping an SAF entry whose URI could not be read.", error)
                }
            }
        }
        if (BuildConfig.DEBUG) {
            Log.d(
                "ScanDebug",
                "saf_inventory roots=${uniqueRoots.size} duplicateRoots=${roots.size - uniqueRoots.size} " +
                    "directories=${visitedDirectories.size} duplicateDirectories=$duplicateDirectoryCount " +
                    "files=${visitedFiles.size} duplicateFiles=$duplicateFileCount unreadable=$unreadableFileCount"
            )
        }
    }
}
