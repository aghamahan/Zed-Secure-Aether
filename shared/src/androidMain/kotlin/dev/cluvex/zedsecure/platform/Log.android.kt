package dev.cluvex.zedsecure.platform

actual fun platformLog(tag: String, message: String) {
    android.util.Log.i(tag, dev.cluvex.zedsecure.core.LogBus.clean(message))
    InAppLog.write('I', tag, message, null, android.os.Process.myPid())
}
