package com.bqmz001.byd13twrpinstaller

import android.content.Context
import android.util.Base64
import android.util.Log
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Arrays

/**
 * 管理本机 ADB RSA 私钥：首次打开生成并持久化到 filesDir，之后每次打开复用同一把（指纹固定不变）；
 * 只有用户主动点「刷新密钥」或导入自定义私钥时才变更。
 * 公钥格式与 AOSP adb 一致：纯 base64(524字节 Montgomery 结构) + '\0'，无 "RSA " 前缀。
 */
class AdbKeyManager(private val context: Context) {
    private val keyFile: File get() = File(context.filesDir, "adb_key.pem")
    private val MODULUS_SIZE = 256

    private var cachedPair: KeyPair? = null

    fun getKeyPair(): KeyPair {
        cachedPair?.let { return it }
        var pair: KeyPair? = null
        if (keyFile.exists()) {
            try {
                pair = parsePemPrivateKey(keyFile.readText())
                Log.i(TAG, "复用已保存的本机 ADB 密钥，指纹=${fingerprintOf(pair)}")
            } catch (e: Exception) {
                // 读回失败不要静默删密钥（可能是文件权限/瞬时 IO 问题），仅在明确损坏时才重建
                Log.w(TAG, "读取已保存密钥失败，将重新生成：${e.message}")
                keyFile.delete()
            }
        }
        if (pair == null) {
            pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            savePrivateKey(pair.private)
            Log.i(TAG, "首次生成本机 ADB 密钥并持久化，指纹=${fingerprintOf(pair)}")
        }
        cachedPair = pair
        return pair
    }

    fun replaceWithPem(pem: String) {
        val pair = parsePemPrivateKey(pem)
        savePrivateKey(pair.private)
        cachedPair = pair
        Log.i(TAG, "已导入自定义 ADB 密钥，指纹=${fingerprintOf(pair)}")
    }

    /** 仅在用户主动点「刷新密钥」时调用：重新生成一把新密钥，需在车机重新授权。 */
    fun resetKey() {
        keyFile.delete()
        cachedPair = null
        getKeyPair()
        Log.i(TAG, "已手动刷新 ADB 密钥，指纹=${fingerprint()}")
    }

    private fun fingerprintOf(pair: KeyPair): String {
        val pub = pair.public as RSAPublicKey
        val n = pub.modulus
        val r32 = BigInteger.ONE.shiftLeft(32)
        val n0inv = r32.subtract(n.mod(r32).modInverse(r32))
        val rr = BigInteger.ONE.shiftLeft(MODULUS_SIZE * 16).mod(n)
        val buf = java.nio.ByteBuffer.allocate(524).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        buf.putInt(MODULUS_SIZE / 4)
        buf.put(toLittleEndianFixed(n0inv, 4))
        buf.put(toLittleEndianFixed(n, MODULUS_SIZE))
        buf.put(toLittleEndianFixed(rr, MODULUS_SIZE))
        buf.put(toLittleEndianFixed(pub.publicExponent, 4))
        return MessageDigest.getInstance("MD5").digest(buf.array())
            .joinToString(":") { "%02X".format(it) }
    }

    private fun savePrivateKey(key: PrivateKey) {
        val b64 = Base64.encodeToString(key.encoded, Base64.NO_WRAP).chunked(64).joinToString("\n")
        // 原子写入：先写临时文件再重命名，避免中途被杀留下半截文件；
        // 不改动权限位（filesDir 本就私有），避免 chmod 导致读不回来。
        val tmp = File(context.filesDir, "adb_key.pem.tmp")
        tmp.writeText("-----BEGIN PRIVATE KEY-----\n$b64\n-----END PRIVATE KEY-----\n")
        if (!tmp.renameTo(keyFile)) {
            tmp.copyTo(keyFile, overwrite = true)
            tmp.delete()
        }
    }

    companion object {
        private const val TAG = "AdbKeyManager"
    }

    /**
     * ADB 协议 AUTH_PUBLIC_KEY 负载为 NUL 结尾的纯 base64（无 "RSA " 前缀），
     * base64 内容为 AOSP android_pubkey_encode 定义的 524 字节 Montgomery 结构：
     *   uint32 modulus_size_words(64) | uint32 n0inv | modulus[256] LE | rr[256] LE | uint32 exponent
     */
    fun publicKeyPayload(): ByteArray {
        val pub = getKeyPair().public as RSAPublicKey
        val n = pub.modulus
        val r32 = BigInteger.ONE.shiftLeft(32)
        val n0inv = r32.subtract(n.mod(r32).modInverse(r32))
        val rr = BigInteger.ONE.shiftLeft(MODULUS_SIZE * 16).mod(n) // (2^2048)^2 mod n
        val buf = java.nio.ByteBuffer.allocate(524).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        buf.putInt(MODULUS_SIZE / 4)
        buf.put(toLittleEndianFixed(n0inv, 4))
        buf.put(toLittleEndianFixed(n, MODULUS_SIZE))
        buf.put(toLittleEndianFixed(rr, MODULUS_SIZE))
        buf.put(toLittleEndianFixed(pub.publicExponent, 4))
        // AOSP send_auth_publickey 发的是纯 base64 + NUL（无 "RSA " 前缀），
        // 否则 adbd 验签时 b64_pton 会在空格处截断导致永远验签失败。
        val text = Base64.encodeToString(buf.array(), Base64.NO_WRAP)
        return (text + "\u0000").toByteArray(Charsets.US_ASCII)
    }

    /** 与车机「允许 USB 调试吗」弹窗完全一致的指纹：MD5(524字节公钥结构)，大写冒号分隔。 */
    fun fingerprint(): String {
        val payload = publicKeyPayload()
        val raw = Base64.decode(
            String(payload, 0, payload.size - 1, Charsets.US_ASCII),
            Base64.NO_WRAP
        )
        return MessageDigest.getInstance("MD5").digest(raw)
            .joinToString(":") { "%02X".format(it) }
    }

    /** AOSP adb 使用 SHA1withRSA 对 20 字节 token 签名。 */
    fun signToken(token: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA1withRSA")
        sig.initSign(getKeyPair().private)
        sig.update(token)
        return sig.sign()
    }

    private fun toLittleEndianFixed(value: BigInteger, length: Int): ByteArray {
        val be = value.toByteArray()
        var start = 0
        while (start < be.size - 1 && be[start] == 0.toByte()) start++
        val raw = be.copyOfRange(start, be.size)
        require(raw.size <= length) { "RSA key component too large" }
        val out = ByteArray(length)
        for (i in raw.indices) out[i] = raw[raw.size - 1 - i]
        return out
    }

    private fun parsePemPrivateKey(pem: String): KeyPair {
        val lines = pem.lines().map { it.trim() }
        val beginIdx = lines.indexOfFirst {
            it == "-----BEGIN PRIVATE KEY-----" || it == "-----BEGIN RSA PRIVATE KEY-----"
        }
        require(beginIdx >= 0) { "未找到 PEM 私钥头（需要 adbkey 私钥，不是 adbkey.pub）" }
        val isPkcs1 = lines[beginIdx] == "-----BEGIN RSA PRIVATE KEY-----"
        val endMarker = if (isPkcs1) "-----END RSA PRIVATE KEY-----" else "-----END PRIVATE KEY-----"
        val endIdx = lines.indexOfFirst { it == endMarker }
        require(endIdx > beginIdx) { "未找到 PEM 私钥尾" }
        val body = lines.subList(beginIdx + 1, endIdx)
            .filter { !it.startsWith("Proc-Type:") && !it.startsWith("DEK-Info:") }
            .joinToString("")
        val der = Base64.decode(body, Base64.NO_WRAP)
        val kf = KeyFactory.getInstance("RSA")
        if (isPkcs1) {
            val spec = parsePkcs1(der)
            val priv = kf.generatePrivate(spec)
            val pub = kf.generatePublic(RSAPublicKeySpec(spec.modulus, spec.publicExponent))
            return KeyPair(pub, priv)
        }
        val priv = kf.generatePrivate(PKCS8EncodedKeySpec(der))
        // 不强转 RSAPrivateCrtKey（不同 provider 返回类型可能不同），直接从 PKCS8 内嵌的 PKCS#1 解析 n/e
        val spec = parsePkcs1(extractPkcs1FromPkcs8(der))
        val pub = kf.generatePublic(RSAPublicKeySpec(spec.modulus, spec.publicExponent))
        return KeyPair(pub, priv)
    }

    /** 从 PKCS#8 PrivateKeyInfo 中取出内嵌的 PKCS#1 RSAPrivateKey DER（OCTET STRING）。 */
    private fun extractPkcs1FromPkcs8(der: ByteArray): ByteArray {
        var pos = 0
        fun readLen(): Int {
            require(pos < der.size) { "ASN.1 越界" }
            val first = der[pos++].toInt() and 0xff
            return if (first < 0x80) first else {
                val n = first and 0x7f
                require(n in 1..4 && pos + n <= der.size) { "ASN.1 长度非法" }
                var v = 0
                repeat(n) { v = (v shl 8) or (der[pos++].toInt() and 0xff) }
                v
            }
        }
        fun skipTlv() {
            require(pos < der.size) { "ASN.1 越界" }
            pos++ // tag
            val len = readLen()
            require(pos + len <= der.size) { "ASN.1 越界" }
            pos += len
        }
        require(der[pos++].toInt() == 0x30) { "PKCS#8 不是 SEQUENCE" }
        readLen()
        skipTlv() // version INTEGER
        skipTlv() // privateKeyAlgorithm SEQUENCE
        require(der[pos++].toInt() == 0x04) { "PKCS#8 privateKey 不是 OCTET STRING" }
        val len = readLen()
        require(pos + len <= der.size) { "PKCS#8 privateKey 越界" }
        return Arrays.copyOfRange(der, pos, pos + len)
    }

    private fun parsePkcs1(der: ByteArray): RSAPrivateCrtKeySpec {
        var pos = 0
        fun readLen(): Int {
            require(pos < der.size) { "ASN.1 越界" }
            val first = der[pos++].toInt() and 0xff
            return when {
                first < 0x80 -> first
                else -> {
                    val n = first and 0x7f
                    require(n in 1..4 && pos + n <= der.size) { "ASN.1 长度非法" }
                    var v = 0
                    repeat(n) { v = (v shl 8) or (der[pos++].toInt() and 0xff) }
                    v
                }
            }
        }
        fun readTag(expected: Int) {
            require(pos < der.size && (der[pos++].toInt() and 0xff) == expected) { "Invalid ASN.1 tag" }
        }
        readTag(0x30)
        val seqLen = readLen()
        require(pos + seqLen <= der.size) { "ASN.1 SEQUENCE 越界" }
        fun readInt(): BigInteger {
            readTag(0x02)
            val len = readLen()
            require(pos + len <= der.size) { "ASN.1 INTEGER 越界" }
            val bytes = Arrays.copyOfRange(der, pos, pos + len)
            pos += len
            return BigInteger(1, bytes)
        }
        readInt() // version
        val n = readInt()
        val e = readInt()
        val d = readInt()
        val p = readInt()
        val q = readInt()
        val dP = readInt()
        val dQ = readInt()
        val qInv = readInt()
        return RSAPrivateCrtKeySpec(n, e, d, p, q, dP, dQ, qInv)
    }
}
