package com.iamplatform.tenant

import org.springframework.stereotype.Component
import java.util.UUID

/**
 * An IP-only group decides sign-in networks and gives no app access (docs/specs/multi-group-ip-SPEC.md). The console hides IP-only
 * groups from the app pickers, but this is the real rule: the server refuses to put one on an app, whatever calls it.
 */
@Component
class IpOnlyGroupGuard(private val groupClient: GroupClient) {
    fun requireNoneIpOnly(tenantId: UUID, groupIds: List<UUID>) {
        if (groupIds.isEmpty()) return
        val wanted = groupIds.toSet()
        val ipOnly = groupClient.listGroups(tenantId).filter { it.id in wanted && it.kind == "IP_ONLY" }
        if (ipOnly.isNotEmpty()) {
            throw IpGroupConflictException(
                "${ipOnly.joinToString { "'${it.name}'" }} ${if (ipOnly.size == 1) "is an IP-only group" else "are IP-only groups"} and cannot be given app access",
            )
        }
    }
}
