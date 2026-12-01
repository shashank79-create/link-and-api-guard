package com.linkapkguard

import com.linkapkguard.intercept.LinkExtractor
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LinkExtractorTest {
    @Test fun tappedLinkWins() =
        assertEquals("https://a.example/x", LinkExtractor.fromIntentParts("https://a.example/x", "https://b.example", null))

    @Test fun oddCaseSchemeLowered() =
        assertEquals("https://Example.com/Path", LinkExtractor.normalizeScheme("HTTPS://Example.com/Path"))

    @Test fun linkInScamMessage() = assertEquals(
        "http://sbi-kyc-update.xyz/login",
        LinkExtractor.fromText("Dear customer, your SBI KYC expires today! Update now: http://sbi-kyc-update.xyz/login."),
    )

    @Test fun trailingPunctuationAndUnmatchedBracketRemoved() {
        assertEquals("https://a.example/b", LinkExtractor.fromText("(see https://a.example/b)"))
        assertEquals("https://en.wikipedia.org/wiki/Foo_(bar)", LinkExtractor.fromText("https://en.wikipedia.org/wiki/Foo_(bar)!"))
    }

    @Test fun wwwWithoutSchemeGetsHttp() =
        assertEquals("http://www.example.com/x", LinkExtractor.fromText("go to www.example.com/x now"))

    @Test fun sharedTextThenSelectedText() =
        assertEquals("https://c.example", LinkExtractor.fromIntentParts(null, "no link here", "try https://c.example"))

    @Test fun nothingFound() {
        assertNull(LinkExtractor.fromText("hello there"))
        assertNull(LinkExtractor.fromIntentParts(null, null, null))
        assertNull(LinkExtractor.fromText("javascript:alert(1) ftp://x.y"))
    }
}
