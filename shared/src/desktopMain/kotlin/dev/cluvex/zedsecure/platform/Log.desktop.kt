package dev.cluvex.zedsecure.platform

actual fun platformLog(tag: String, message: String) {
    println("I/$tag: " + dev.cluvex.zedsecure.core.LogBus.clean(message))
    InAppLog.write('I', tag, message, null, ProcessHandle.current().pid().toInt())
}
