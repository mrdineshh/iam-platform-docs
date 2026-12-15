package com.iamplatform.enforcement

import org.junit.jupiter.api.Test
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class InternalOnlyFilterTest {

    private val filter = InternalOnlyFilter()

    @Test
    fun `an internal path that came through the public proxy is answered 404 and never reaches the controller`() {
        val request = MockHttpServletRequest("POST", "/internal/network-check").apply { addHeader("X-Forwarded-For", "49.37.1.2") }
        val response = MockHttpServletResponse()
        val chain = MockFilterChain()

        filter.doFilter(request, response, chain)

        assertEquals(404, response.status)
        assertNull(chain.request)
    }

    @Test
    fun `an internal path called by another platform service goes through`() {
        val chain = MockFilterChain()
        filter.doFilter(MockHttpServletRequest("POST", "/internal/network-check"), MockHttpServletResponse(), chain)
        assertNotNull(chain.request)
    }

    @Test
    fun `public paths are never touched`() {
        assertFalse(InternalOnlyFilter.isGuarded("/api/v1/enforce"))
        assertFalse(InternalOnlyFilter.isGuarded("/proxy/anything"))
        assertTrue(InternalOnlyFilter.isGuarded("/internal/network-check"))
    }
}
