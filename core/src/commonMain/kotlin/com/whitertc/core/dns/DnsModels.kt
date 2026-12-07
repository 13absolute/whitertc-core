package com.whitertc.core.dns

import kotlin.jvm.JvmInline

@JvmInline
value class DnsDomain(val value: String) {
    val normalized: String
        get() = value.trim().trimEnd('.').lowercase()

    val labels: List<String>
        get() = normalized.split('.').filter { it.isNotEmpty() }

    val wireLength: Int
        get() {
            var total = 1 // Root terminator 0x00
            for (label in labels) {
                total += 1 + label.length
            }
            return total
        }

    init {
        val clean = value.trim().trimEnd('.')
        require(clean.isNotEmpty()) { "DNS domain must not be blank" }
        val parts = clean.split('.')
        require(parts.all { it.isNotEmpty() && it.length <= MAX_LABEL_LEN }) {
            "Invalid DNS domain labels: $value"
        }
        require(wireLength <= MAX_WIRE_NAME_LEN) {
            "DNS domain exceeds wire limit ($MAX_WIRE_NAME_LEN): $value"
        }
    }

    companion object {
        const val MAX_LABEL_LEN = 63
        const val MAX_WIRE_NAME_LEN = 255
        const val MAX_PRINTABLE_NAME_LEN = 253
    }
}

enum class DnsRecordType(val wireCode: Int) {
    A(1),
    NS(2),
    NULL(10),
    TXT(16),
    OPT(41);

    companion object {
        fun fromWireCode(code: Int): DnsRecordType? = when (code) {
            1 -> A
            2 -> NS
            10 -> NULL
            16 -> TXT
            41 -> OPT
            else -> null
        }
    }
}

enum class DnsResponseCode(val wireCode: Int) {
    NOERROR(0),
    FORMERR(1),
    SERVFAIL(2),
    NXDOMAIN(3),
    NOTIMP(4),
    REFUSED(5),
    BADVERS(16);

    companion object {
        fun fromWireCode(code: Int): DnsResponseCode? = entries.firstOrNull { it.wireCode == code }
    }
}

enum class DnsLabelProfile {
    /** Fast mode (57 chars per label, minimal dot overhead). */
    STANDARD_57,

    /** Anti-DPI stealth mode inspired by NoizDNS (variable 15..40 char labels). */
    STEALTH_VARIABLE
}

sealed interface DnsQueryDecodeResult {
    data class Valid(
        val queryId: Int,
        val flags: Int,
        val qtype: Int,
        val qclass: Int,
        val rawQuestion: ByteArray,
        val payload: ByteArray,
        val clientEdnsPayloadSize: Int,
        val hasEdnsOpt: Boolean
    ) : DnsQueryDecodeResult

    data class Error(
        val queryId: Int,
        val flags: Int,
        val rawQuestion: ByteArray,
        val rcode: DnsResponseCode,
        val reason: String
    ) : DnsQueryDecodeResult

    data class Malformed(val reason: String) : DnsQueryDecodeResult
}

sealed interface DnsResponseParseResult {
    data class Valid(
        val queryId: Int,
        val rcode: Int,
        val truncated: Boolean,
        val answerCount: Int,
        val ednsPayloadSize: Int,
        val txtPayload: ByteArray,
        val edeCode: Int
    ) : DnsResponseParseResult

    data class Invalid(val reason: String) : DnsResponseParseResult

    companion object {
        const val NO_EDE = -1
        const val EDNS_OPT_EDE = 15
    }
}
