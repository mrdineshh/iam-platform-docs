package com.iamplatform.enforcement

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Keeps service-to-service endpoints (every path under `/internal/`) off the public internet.
 *
 * The public reverse proxy (Caddy) forwards every request for the gateway address to this service and always adds `X-Forwarded-*`
 * headers; a call from another platform service goes straight to the container and carries none. So a request on an internal path that
 * arrives WITH a forwarding header came from outside and is answered 404, as if the route did not exist. Same rule as the tenant and
 * auth services' filters of the same name. It does not help against a direct call to a service port, which must be closed at the
 * firewall (OQ-62).
 */
@Component
class InternalOnlyFilter : OncePerRequestFilter() {

    override fun shouldNotFilter(request: HttpServletRequest): Boolean = !isGuarded(request.requestURI)

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        if (arrivedThroughProxy(request)) {
            response.status = HttpServletResponse.SC_NOT_FOUND
            return
        }
        chain.doFilter(request, response)
    }

    companion object {
        private const val GUARDED_PREFIX = "/internal/"
        private val PROXY_HEADERS = listOf("X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-IP")

        fun isGuarded(uri: String): Boolean = uri.startsWith(GUARDED_PREFIX)

        fun arrivedThroughProxy(request: HttpServletRequest): Boolean = PROXY_HEADERS.any { request.getHeader(it) != null }
    }
}
