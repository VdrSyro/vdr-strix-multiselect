package org.csploit.strix.data

/**
 * Validation helpers for targets that eventually reach root shell commands or
 * tcpdump BPF expressions. Route arguments are untrusted: only literal IPv4
 * addresses are accepted.
 */
internal object NetworkTarget {
    private val IPV4_REGEX = Regex("""^(?:\d{1,3}\.){3}\d{1,3}$""")

    fun isValidIpv4(value: String): Boolean = canonicalIpv4(value) != null

    /** Return the canonical decimal form of [value], or null when it is not IPv4. */
    fun canonicalIpv4(value: String): String? {
        if (!IPV4_REGEX.matches(value)) return null
        val octets = value.split('.').map { part ->
            part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
        }
        return octets.joinToString(".")
    }

    fun requireIpv4(value: String): String {
        val canonical = canonicalIpv4(value)
        require(canonical != null) { "Invalid IPv4 target: $value" }
        return canonical
    }

    /** Validate, canonicalize, de-duplicate and order a target list numerically. */
    fun normalize(targets: List<String>): List<String> {
        val canonical = targets.map { target ->
            canonicalIpv4(target) ?: throw IllegalArgumentException("Invalid IPv4 target list")
        }
        return canonical.distinct().sortedBy(::ipv4SortKey)
    }

    /** Parse, validate, de-duplicate and deterministically order a target list. */
    fun parseList(value: String?): List<String> {
        if (value.isNullOrBlank()) return emptyList()
        val targets = value.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return normalize(targets)
    }

    private fun ipv4SortKey(value: String): Long = value.split('.').fold(0L) { address, octet ->
        (address shl 8) or octet.toLong()
    }
}
