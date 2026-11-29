package com.hyperdht

import kotlinx.coroutines.*
import java.io.Closeable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong

/**
 * HyperDHT node — connect to peers, listen for connections, store data.
 *
 * Threading model: ALL native calls execute on a single dedicated thread
 * via loopExecutor.execute(). The uv_run loop yields periodically to let
 * queued tasks run on the same thread. This ensures libuv's single-thread
 * requirement is always met.
 */
class HyperDHT(
    private val options: DhtOptions = DhtOptions(),
) : Closeable {

    private val loopExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "hyperdht-loop").apply { isDaemon = true }
    }
    private val loopDispatcher = loopExecutor.asCoroutineDispatcher()
    private val scope = CoroutineScope(loopDispatcher + SupervisorJob())

    private var loopHandle: Long = 0L
    private var handle: Long = 0L
    private var asyncHandle: Long = 0L
    private var loopJob: Job? = null
    @Volatile private var destroyed = false

    private val cbIdGen = AtomicLong(0)
    private val persistentRefs = ConcurrentHashMap<Long, Any>()

    init {
        // ALL native calls on the loop thread
        runBlocking(loopDispatcher) {
            loopHandle = Native.loopCreate()
            handle = Native.create(
                loopHandle, options.port, options.ephemeral,
                options.usePublicBootstrap, options.connectionKeepAlive,
                options.seed, options.host,
            )
            check(handle != 0L) { "Failed to create HyperDHT instance" }
            asyncHandle = Native.asyncCreate(loopHandle)
            Native.bind(handle, options.port)
        }
    }

    /**
     * Post a task to the loop thread and wake up uv_run immediately.
     * Thread-safe — may be called from any thread (UI, IO, etc.).
     */
    internal fun postToLoop(block: Runnable) {
        if (destroyed) return  // async handle already closed
        loopExecutor.execute(block)
        Native.asyncSend(asyncHandle)
    }

    val port: Int get() = Native.port(handle)

    /**
     * UDP file descriptors backing the DHT's two internal sockets, or -1
     * if not bound (or on Windows).  Intended for `VpnService.protect(int)`
     * on Android — without protecting, a HyperDHT instance created after
     * a VpnService.Builder.establish() gets its UDP sockets steered into
     * the VPN's routing rules and holepunch breaks.
     *
     * For an ephemeral / firewalled node (e.g. a phone client), the
     * outbound socket that actually carries DHT traffic is
     * [clientSocketFd]; protect() that one.  Protecting both is cheap
     * and future-proof if the node ever transitions out of firewalled
     * state (in which case it switches to [serverSocketFd]).
     */
    val clientSocketFd: Int get() = Native.clientSocketFd(handle)
    val serverSocketFd: Int get() = Native.serverSocketFd(handle)

    // --- Lifecycle ---

    fun start(): Job {
        check(loopJob == null) { "Already started" }
        loopJob = scope.launch {
            while (isActive && !destroyed) {
                Native.loopRunOnce(loopHandle)
                // Yield lets other tasks queued on this thread execute
                // (connect, write, etc.) before the next uv_run iteration.
                yield()
                // Flush: tasks executed during yield() may have queued
                // deferred libuv work (e.g. UDX's uv_prepare for packet
                // sends).  A non-blocking run processes those callbacks
                // so the data hits the wire BEFORE the next blocking poll,
                // preventing a full round-trip delay on the echo path.
                Native.loopRunNowait(loopHandle)
            }
        }
        return loopJob!!
    }

    override fun close() {
        if (destroyed) return
        destroyed = true
        runBlocking(loopDispatcher) {
            loopJob?.cancelAndJoin()
            Native.asyncClose(asyncHandle)
            Native.destroy(handle)
            while (Native.loopRunOnce(loopHandle) != 0) {}
            Native.free(handle)
            Native.loopClose(loopHandle)
        }
        loopExecutor.shutdown()
        persistentRefs.clear()
    }

    // --- Helper: run a native call on the loop thread ---

    private suspend fun <T> onLoop(block: () -> T): T =
        withContext(loopDispatcher) { block() }

    // --- State ---

    val isOnline: Boolean get() = Native.isOnline(handle)
    val isDegraded: Boolean get() = Native.isDegraded(handle)
    val isPersistent: Boolean get() = Native.isPersistent(handle)
    val isBootstrapped: Boolean get() = Native.isBootstrapped(handle)
    val isSuspended: Boolean get() = Native.isSuspended(handle)

    val remoteAddress: Address?
        get() {
            val out = arrayOfNulls<String>(2)
            return if (Native.remoteAddress(handle, out))
                Address(out[0]!!, out[1]!!.toInt())
            else null
        }

    val punchStats: PunchStats
        get() = PunchStats(
            consistent = Native.punchStatsConsistent(handle),
            random = Native.punchStatsRandom(handle),
            open = Native.punchStatsOpen(handle),
        )

    val relayStats: RelayStats
        get() = RelayStats(
            attempts = Native.relayStatsAttempts(handle),
            successes = Native.relayStatsSuccesses(handle),
            aborts = Native.relayStatsAborts(handle),
        )

    // --- Events ---

    suspend fun awaitBootstrapped() {
        if (isBootstrapped) return
        val deferred = CompletableDeferred<Unit>()
        val id = cbIdGen.incrementAndGet()
        val cb = Runnable {
            persistentRefs.remove(id)
            deferred.complete(Unit)
        }
        persistentRefs[id] = cb
        onLoop { Native.onBootstrapped(handle, cb) }
        deferred.await()
    }

    fun onNetworkChange(callback: () -> Unit) {
        val id = cbIdGen.incrementAndGet()
        val cb = Runnable { callback() }
        persistentRefs[id] = cb
        loopExecutor.execute { Native.onNetworkChange(handle, cb) }
    }

    // --- Connect ---

    /**
     * Connect to a remote peer and open an encrypted stream.
     *
     * The stream is opened atomically inside the C connect callback,
     * while the connection struct is still valid. This avoids the
     * dangling-pointer crash that occurs when stream_open is called
     * after the callback returns.
     */
    suspend fun connect(remotePublicKey: ByteArray): Stream {
        require(remotePublicKey.size == 32) { "Public key must be 32 bytes" }
        val deferred = CompletableDeferred<Stream>()

        val stream = Stream.createPending(handle, ::postToLoop)
        val onOpen = Runnable { stream.fireOpen() }
        val onData = DataCallback { data -> stream.fireData(data) }
        val onClose = Runnable { stream.fireClose() }
        stream.retainCallbacks(onOpen, onData, onClose)

        val cb = ConnectCallback { error, streamHandle ->
            if (error != 0) deferred.completeExceptionally(DhtException(error))
            else {
                stream.setHandle(streamHandle)
                deferred.complete(stream)
            }
        }

        onLoop {
            val rc = Native.connectAndOpenStream(
                handle, remotePublicKey, onOpen, onData, onClose, cb)
            Errors.checkCall(rc, "connect")
        }

        return deferred.await()
    }

    // --- Server ---

    fun createServer(): Server = Server(Native.serverCreate(handle), handle, ::postToLoop)

    // --- DHT queries ---

    /** Find a peer by public key. Replies arrive on the DHT loop thread. */
    suspend fun findPeer(publicKey: ByteArray, onReply: PeerCallback? = null) {
        require(publicKey.size == 32) { "Public key must be 32 bytes" }
        peerQuery("findPeer", publicKey, onReply, Native::findPeer)
    }

    /** Find a peer by an already-computed target, equivalent to JS hash: false. */
    suspend fun findPeerTarget(target: ByteArray, onReply: PeerCallback? = null) {
        require(target.size == 32) { "Target must be 32 bytes" }
        peerQuery("findPeerTarget", target, onReply, Native::findPeerTarget)
    }

    /** Look up an exact 32-byte topic. Each callback receives one raw LOOKUP reply. */
    suspend fun lookup(target: ByteArray, onReply: PeerCallback? = null) {
        require(target.size == 32) { "Target must be 32 bytes" }
        peerQuery("lookup", target, onReply, Native::lookup)
    }

    private suspend fun peerQuery(
        operation: String,
        key: ByteArray,
        onReply: PeerCallback?,
        submit: (Long, ByteArray, PeerCallback?, DoneCallback?) -> Int,
    ) {
        val deferred = CompletableDeferred<Unit>()
        val done = DoneCallback { error ->
            if (error != 0) deferred.completeExceptionally(
                DhtException(error, "$operation: ${Errors.describeQuery(error)} ($error)"))
            else deferred.complete(Unit)
        }
        onLoop {
            check(!destroyed) { "HyperDHT is closed" }
            Errors.checkCall(submit(handle, key, onReply, done), operation)
        }
        deferred.await()
    }

    /** Withdraw a signed announcement for this exact topic and await completion. */
    suspend fun unannounceTarget(target: ByteArray, keyPair: KeyPair) {
        require(target.size == 32) { "Target must be 32 bytes" }
        require(keyPair.publicKey.size == 32) { "Public key must be 32 bytes" }
        require(keyPair.secretKey.size == 64) { "Secret key must be 64 bytes" }
        val deferred = CompletableDeferred<Unit>()
        val done = DoneCallback { error ->
            if (error != 0) deferred.completeExceptionally(
                DhtException(error, "unannounceTarget: ${Errors.describeQuery(error)} ($error)"))
            else deferred.complete(Unit)
        }
        onLoop {
            check(!destroyed) { "HyperDHT is closed" }
            val rc = Native.unannounceTarget(handle, target, keyPair.publicKey, keyPair.secretKey, done)
            Errors.checkCall(rc, "unannounceTarget")
        }
        deferred.await()
    }

    // --- Storage ---

    suspend fun immutablePut(value: ByteArray) {
        val deferred = CompletableDeferred<Unit>()
        val cb = DoneCallback { error ->
            if (error != 0) deferred.completeExceptionally(
                DhtException(error, "immutablePut: ${Errors.describeQuery(error)} ($error)"))
            else deferred.complete(Unit)
        }
        onLoop {
            val rc = Native.immutablePut(handle, value, cb)
            Errors.checkCall(rc, "immutablePut")
        }
        deferred.await()
    }

    suspend fun immutableGet(target: ByteArray): ByteArray? {
        require(target.size == 32) { "Target must be 32 bytes" }
        val deferred = CompletableDeferred<ByteArray?>()
        var result: ByteArray? = null
        val valCb = ValueCallback { value -> result = value }
        val doneCb = DoneCallback { error ->
            if (error != 0) deferred.completeExceptionally(
                DhtException(error, "immutableGet: ${Errors.describeQuery(error)} ($error)"))
            else deferred.complete(result)
        }
        onLoop {
            val rc = Native.immutableGet(handle, target, valCb, doneCb)
            Errors.checkCall(rc, "immutableGet")
        }
        return deferred.await()
    }

    suspend fun mutablePut(keyPair: KeyPair, value: ByteArray, seq: Long) {
        val deferred = CompletableDeferred<Unit>()
        val cb = DoneCallback { error ->
            if (error != 0) deferred.completeExceptionally(
                DhtException(error, "mutablePut: ${Errors.describeQuery(error)} ($error)"))
            else deferred.complete(Unit)
        }
        onLoop {
            val rc = Native.mutablePut(handle, keyPair.publicKey, keyPair.secretKey,
                value, seq, cb)
            Errors.checkCall(rc, "mutablePut")
        }
        deferred.await()
    }

    // --- Utilities ---

    fun hash(data: ByteArray): ByteArray {
        val out = ByteArray(32)
        Native.hash(data, out)
        return out
    }

    suspend fun addNode(host: String, port: Int) = onLoop {
        val rc = Native.addNode(handle, host, port)
        Errors.checkCall(rc, "addNode")
    }

    suspend fun ping(host: String, port: Int): Boolean {
        val deferred = CompletableDeferred<Boolean>()
        val cb = PingCallback { success -> deferred.complete(success) }
        onLoop {
            val rc = Native.ping(handle, host, port, cb)
            Errors.checkCall(rc, "ping")
        }
        return deferred.await()
    }

    fun suspend() = loopExecutor.execute { Native.suspend(handle) }
    fun resume() = loopExecutor.execute { Native.resume(handle) }
}
