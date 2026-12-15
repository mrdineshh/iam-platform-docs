package com.iamplatform.policy

import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import tools.jackson.databind.json.JsonMapper
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** docs/specs/continuous-network-check-SPEC.md: the console's session is re-checked against the network rules on every request. */
class SessionNetworkCheckTest {

    private val client = mock<SessionNetworkClient>()
    private val interceptor = SessionNetworkInterceptor(client, JsonMapper.builder().build(), enabled = true)

    private fun browserRequest(token: String? = "tok", forwardedFor: String? = "49.37.1.2", method: String = "GET") =
        MockHttpServletRequest(method, "/api/v1/admin/users").apply {
            token?.let { addHeader("X-Session-Token", it) }
            forwardedFor?.let { addHeader("X-Forwarded-For", it) }
        }

    @Test
    fun `an allowed network goes through and is remembered briefly, so a page's burst of calls costs one check`() {
        whenever(client.check("tok", "49.37.1.2")).thenReturn(NetworkCheckResult(NetworkCheckOutcome.ALLOWED))

        repeat(3) { assertTrue(interceptor.preHandle(browserRequest(), MockHttpServletResponse(), Any())) }

        verify(client, times(1)).check("tok", "49.37.1.2")
    }

    @Test
    fun `a session used from a network the rules do not allow is refused with a code the console understands`() {
        whenever(client.check("tok", "49.37.1.2")).thenReturn(NetworkCheckResult(NetworkCheckOutcome.DENIED, "source IP not in allowed list"))
        val response = MockHttpServletResponse()

        assertFalse(interceptor.preHandle(browserRequest(), response, Any()))

        assertEquals(401, response.status)
        assertTrue(response.contentAsString.contains(SessionNetworkInterceptor.DENIED_CODE))
    }

    @Test
    fun `a refusal is never remembered`() {
        whenever(client.check("tok", "49.37.1.2")).thenReturn(NetworkCheckResult(NetworkCheckOutcome.DENIED, "x"))
        repeat(2) { interceptor.preHandle(browserRequest(), MockHttpServletResponse(), Any()) }
        verify(client, times(2)).check("tok", "49.37.1.2")
    }

    @Test
    fun `moving to another network is checked again even within the remembered window`() {
        whenever(client.check("tok", "49.37.1.2")).thenReturn(NetworkCheckResult(NetworkCheckOutcome.ALLOWED))
        whenever(client.check("tok", "103.5.6.7")).thenReturn(NetworkCheckResult(NetworkCheckOutcome.DENIED, "x"))

        assertTrue(interceptor.preHandle(browserRequest(), MockHttpServletResponse(), Any()))
        assertFalse(interceptor.preHandle(browserRequest(forwardedFor = "103.5.6.7"), MockHttpServletResponse(), Any()))
    }

    @Test
    fun `when the check cannot be made the request is refused but nothing says the network is wrong`() {
        whenever(client.check(any(), any())).thenReturn(NetworkCheckResult(NetworkCheckOutcome.UNAVAILABLE, "down"))
        val response = MockHttpServletResponse()

        assertFalse(interceptor.preHandle(browserRequest(), response, Any()))

        assertEquals(503, response.status)
        assertTrue(response.contentAsString.contains(SessionNetworkInterceptor.UNAVAILABLE_CODE))
    }

    @Test
    fun `an ended session is left to the endpoint, which answers as it always has`() {
        whenever(client.check(any(), any())).thenReturn(NetworkCheckResult(NetworkCheckOutcome.SESSION_GONE))
        assertTrue(interceptor.preHandle(browserRequest(), MockHttpServletResponse(), Any()))
    }

    @Test
    fun `calls from other platform services, requests without a session and preflights are not checked`() {
        assertTrue(interceptor.preHandle(browserRequest(forwardedFor = null), MockHttpServletResponse(), Any()))
        assertTrue(interceptor.preHandle(browserRequest(token = null), MockHttpServletResponse(), Any()))
        assertTrue(interceptor.preHandle(browserRequest(method = "OPTIONS"), MockHttpServletResponse(), Any()))
        verify(client, never()).check(any(), any())
    }

    @Test
    fun `the client IP is the address the proxy saw, the last hop`() {
        assertEquals("49.37.1.2", SessionNetworkInterceptor.clientIp("10.0.0.9, 49.37.1.2"))
        assertEquals("49.37.1.2", SessionNetworkInterceptor.clientIp("::ffff:49.37.1.2"))
        assertNull(SessionNetworkInterceptor.clientIp(null))
    }
}
