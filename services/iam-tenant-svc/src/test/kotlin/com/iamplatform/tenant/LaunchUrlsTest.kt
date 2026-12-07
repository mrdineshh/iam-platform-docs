package com.iamplatform.tenant

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import kotlin.test.assertEquals
import kotlin.test.assertNull

class LaunchUrlsTest {

    @Test
    fun `an ordinary https address is kept as typed`() {
        assertEquals("https://mail.google.com/a/grtjewels.com", LaunchUrls.normalize("  https://mail.google.com/a/grtjewels.com  "))
    }

    @Test
    fun `blank or missing clears it`() {
        assertNull(LaunchUrls.normalize(null))
        assertNull(LaunchUrls.normalize(""))
        assertNull(LaunchUrls.normalize("   "))
    }

    @Test
    fun `the email placeholder is allowed, once or several times, in the path or the query`() {
        val url = "https://accounts.google.com/AccountChooser?Email={email}&continue=https%3A%2F%2Fmail.google.com%2Fa%2Fgrtjewels.com"
        assertEquals(url, LaunchUrls.normalize(url))
        assertEquals("https://app.example.com/u/{email}/home?hint={email}", LaunchUrls.normalize("https://app.example.com/u/{email}/home?hint={email}"))
    }

    @Test
    fun `any other placeholder or stray brace is refused`() {
        for (bad in listOf("https://a.example.com/{user}", "https://a.example.com/{{email}}", "https://a.example.com/{email", "https://a.example.com/}")) {
            assertThrows<InvalidLaunchUrlException>(bad) { LaunchUrls.normalize(bad) }
        }
    }

    @Test
    fun `only https is accepted`() {
        for (bad in listOf("http://a.example.com", "javascript:alert(1)", "ftp://a.example.com", "//a.example.com", "a.example.com", "data:text/html,x")) {
            assertThrows<InvalidLaunchUrlException>(bad) { LaunchUrls.normalize(bad) }
        }
    }

    @Test
    fun `spaces and control characters are refused`() {
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https://a.example.com/a b") }
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https://a.example.com/a\nb") }
    }

    @Test
    fun `an address with a user name in front of the host is refused, because it shows one host and goes to another`() {
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https://mail.google.com@evil.example.com/") }
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https://user:pass@a.example.com/") }
    }

    @Test
    fun `a missing host and over-long addresses are refused`() {
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https:///path") }
        assertThrows<InvalidLaunchUrlException> { LaunchUrls.normalize("https://a.example.com/" + "x".repeat(1100)) }
    }
}
