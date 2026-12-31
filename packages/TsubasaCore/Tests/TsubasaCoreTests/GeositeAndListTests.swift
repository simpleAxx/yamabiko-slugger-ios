// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import XCTest
@testable import TsubasaCore

final class GeositeAndListTests: XCTestCase {

    // MARK: - Rule value parsing

    func testGeositeRuleRefParsing() {
        let netflix = GeositeRuleRef.parse("Netflix")
        XCTAssertEqual(netflix?.value, "netflix")
        XCTAssertEqual(netflix?.baseKey, "netflix")
        XCTAssertEqual(netflix?.category, "netflix")
        XCTAssertEqual(netflix?.negated, false)

        // Community spelling of NOT(geolocation-cn): data key drops the `!`.
        let notCN = GeositeRuleRef.parse("geolocation-!cn")
        XCTAssertEqual(notCN?.negated, true)
        XCTAssertEqual(notCN?.baseKey, "geolocation-cn")
        XCTAssertEqual(notCN?.category, "geolocation-cn")
        XCTAssertEqual(notCN?.value, "geolocation-!cn")

        let bangCN = GeositeRuleRef.parse("!cn")
        XCTAssertEqual(bangCN?.negated, true)
        XCTAssertEqual(bangCN?.baseKey, "cn")

        let ads = GeositeRuleRef.parse("google@ads")
        XCTAssertEqual(ads?.baseKey, "google@ads")
        XCTAssertEqual(ads?.category, "google")
        XCTAssertEqual(ads?.requiredAttributes, ["ads"])

        let notAds = GeositeRuleRef.parse("google@!ads")
        XCTAssertEqual(notAds?.excludedAttributes, ["ads"])

        XCTAssertNil(GeositeRuleRef.parse(""))
        XCTAssertNil(GeositeRuleRef.parse("a b"))
        XCTAssertNil(GeositeRuleRef.parse("a/b"))
        XCTAssertNil(GeositeRuleRef.parse("https://example.com/list"))
    }

    // MARK: - v2fly parsing & include resolution

    func testParseV2FlyFile() {
        let parsed = GeositeData.parseV2Fly("""
        # comment
        include:streaming @hd @-ads
        domain:netflix.com @hd
        nflxvideo.net
        full:api.netflix.com
        keyword:netflix
        regexp:^odd[1-7]\\.example\\.org$
        domain:example.com # trailing comment
        """)
        XCTAssertEqual(parsed.includes.count, 1)
        XCTAssertEqual(parsed.includes[0].name, "streaming")
        XCTAssertEqual(parsed.includes[0].requiredAttributes, ["hd"])
        XCTAssertEqual(parsed.includes[0].excludedAttributes, ["ads"])
        XCTAssertEqual(parsed.entries.map(\.kind), ["suffix", "suffix", "full", "keyword", "regexp", "suffix"])
        XCTAssertEqual(parsed.entries[0].value, "netflix.com")
        XCTAssertEqual(parsed.entries[0].attributes, ["hd"])
        XCTAssertEqual(parsed.entries[1].value, "nflxvideo.net")
    }

    func testResolveIncludesAttributesAndCycles() async {
        let files: [String: String] = [
            "netflix": """
            include:streaming @hd
            domain:netflix.com
            regexp:^x\\.example$
            """,
            "streaming": """
            include:netflix
            domain:nflxvideo.net @hd
            domain:ads.example.net @ads
            full:api.nflxvideo.net @hd
            full:api.other.net @hd
            """,
        ]
        let ref = GeositeRuleRef.parse("netflix")!
        let data = await GeositeData.resolve(ref: ref) { files[$0] }
        XCTAssertNotNil(data)
        // @hd selective include keeps nflxvideo.net, drops ads.example.net;
        // the include cycle back into netflix terminates. Minimization drops
        // api.nflxvideo.net (covered by the nflxvideo.net suffix).
        XCTAssertEqual(data?.suffixes, ["netflix.com", "nflxvideo.net"])
        XCTAssertEqual(data?.fullDomains, ["api.other.net"])
        XCTAssertEqual(data?.droppedRegexpCount, 1)

        // Missing root file -> nil, so callers keep the previous cache.
        let missing = await GeositeData.resolve(ref: GeositeRuleRef.parse("nope")!) { files[$0] }
        XCTAssertNil(missing)
    }

    func testResolveAttributeFilteredRef() async {
        let files = ["google": "domain:google.com\ndomain:doubleclick.net @ads\n"]
        let ads = await GeositeData.resolve(ref: GeositeRuleRef.parse("google@ads")!) { files[$0] }
        XCTAssertEqual(ads?.name, "google@ads")
        XCTAssertEqual(ads?.suffixes, ["doubleclick.net"])
        let notAds = await GeositeData.resolve(ref: GeositeRuleRef.parse("google@!ads")!) { files[$0] }
        XCTAssertEqual(notAds?.suffixes, ["google.com"])
    }

    func testPlainListFallbackCategory() {
        let ref = GeositeRuleRef.parse("netflix")!
        let data = GeositeData.categoryFromPlainList(ref: ref, text: """
        +.netflix.com
        nflxvideo.net
        DOMAIN-SUFFIX,nflximg.net
        DOMAIN,api.netflix.com
        203.0.113.0/24
        """)
        XCTAssertEqual(data?.suffixes, ["netflix.com", "nflximg.net", "nflxvideo.net"])
        // api.netflix.com is covered by the netflix.com suffix -> minimized away.
        XCTAssertEqual(data?.fullDomains, [])
        // Plain lists carry no attributes, so filtered refs cannot use them.
        XCTAssertNil(GeositeData.categoryFromPlainList(
            ref: GeositeRuleRef.parse("google@ads")!, text: "+.doubleclick.net\n"))
    }

    // MARK: - Minimization, packing, matching

    func testMinimizationAndPackedRoundtrip() {
        let data = GeositeCategoryData(
            name: "cn",
            suffixes: ["example.cn", "sub.example.cn", "deep.sub.example.cn", "other.cn", "example.cn"],
            fullDomains: ["www.example.cn", "exact.other.org"],
            keywords: ["tracker", "ad-tracker", "tracker"]
        ).minimized()
        XCTAssertEqual(data.suffixes, ["example.cn", "other.cn"])
        XCTAssertEqual(data.fullDomains, ["exact.other.org"])
        XCTAssertEqual(data.keywords, ["tracker"])

        let packed = data.packedBase64()
        XCTAssertNotNil(packed)
        let unpacked = GeositeCategoryData.unpack(base64: packed!)
        XCTAssertEqual(unpacked?.name, "cn")
        XCTAssertEqual(unpacked?.suffixes, data.suffixes)
        XCTAssertEqual(unpacked?.fullDomains, data.fullDomains)
        XCTAssertEqual(unpacked?.keywords, data.keywords)

        XCTAssertNil(GeositeCategoryData.unpack(base64: "not-base64!!"))
        XCTAssertNil(GeositeCategoryData.unpack(base64: Data("hello".utf8).base64EncodedString()))
    }

    func testPackedSizeForLargeCategory() {
        let suffixes = (0..<5000).map { "host-\($0).cdn.example.test" }
        let data = GeositeCategoryData(name: "big", suffixes: suffixes).minimized()
        let packed = data.packedBase64()!
        // Front-coding + zlib must keep a 5k-entry category far below the
        // raw text size (~140 KB) so several categories fit the NE budget.
        XCTAssertLessThan(packed.utf8.count, 80_000)
        XCTAssertEqual(GeositeCategoryData.unpack(base64: packed)?.suffixes.count, 5000)
    }

    func testGeositeMatcher() {
        let matcher = GeositeMatcher(data: GeositeCategoryData(
            name: "netflix",
            suffixes: ["netflix.com"],
            fullDomains: ["api.example.net"],
            keywords: ["nflx"]
        ))
        XCTAssertEqual(matcher.match(host: "www.netflix.com"), "suffix:netflix.com")
        XCTAssertEqual(matcher.match(host: "netflix.com"), "suffix:netflix.com")
        XCTAssertEqual(matcher.match(host: "api.example.net"), "full:api.example.net")
        XCTAssertNil(matcher.match(host: "sub.api.example.net"))
        XCTAssertEqual(matcher.match(host: "cdn-nflx-1.example.org"), "keyword:nflx")
        XCTAssertNil(matcher.match(host: "example.org"))
    }

    // MARK: - Engine integration & ordering

    private func packedCategory(_ name: String, _ suffixes: [String]) -> String {
        GeositeCategoryData(name: name, suffixes: suffixes).minimized().packedBase64()!
    }

    func testEngineGeositeOrderingForeignFirst() {
        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(
            rules: [
                // Foreign categories first (proxy), then cn direct, then
                // everything-not-cn proxy, then MATCH. Order is the policy.
                CustomRuleEntry(kind: "geosite", value: "netflix", action: "proxy"),
                CustomRuleEntry(kind: "geosite", value: "cn", action: "direct"),
                CustomRuleEntry(kind: "geosite", value: "geolocation-!cn", action: "proxy"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "direct"),
            ],
            geositePackedBase64: [
                "netflix": packedCategory("netflix", ["netflix.com", "nflxvideo.net"]),
                "cn": packedCategory("cn", ["baidu.com", "example.cn"]),
                "geolocation-cn": packedCategory("geolocation-cn", ["baidu.com", "example.cn"]),
            ]
        ))
        XCTAssertEqual(engine.geositeCategoryCount, 3)
        XCTAssertEqual(engine.matchDomain("www.netflix.com")?.action, "proxy")
        XCTAssertTrue(engine.matchDomain("www.netflix.com")?.by.hasPrefix("geosite:netflix") == true)
        XCTAssertEqual(engine.matchDomain("www.baidu.com")?.action, "direct")
        XCTAssertEqual(engine.matchDomain("foo.example.cn")?.action, "direct")
        // Unknown foreign domain: not in geolocation-cn -> proxy via !cn,
        // beating the MATCH direct fallback.
        XCTAssertEqual(engine.matchDomain("unknown.example.org")?.action, "proxy")
        XCTAssertEqual(engine.matchDomain("unknown.example.org")?.by, "geosite:geolocation-!cn")
        XCTAssertEqual(engine.evaluate(domain: "www.netflix.com").verdict, "proxy")
    }

    func testEngineGeositeVsSuffixPriorityAndMissingData() {
        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "suffix", value: "netflix.com", action: "direct"),
                CustomRuleEntry(kind: "geosite", value: "netflix", action: "proxy"),
                CustomRuleEntry(kind: "geosite", value: "geolocation-!cn", action: "block"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geositePackedBase64: [
                "netflix": packedCategory("netflix", ["netflix.com", "nflxvideo.net"]),
                // geolocation-cn data deliberately missing: the negated rule
                // must fail closed, not block the whole internet.
            ]
        ))
        XCTAssertEqual(engine.matchDomain("www.netflix.com")?.action, "direct") // earlier suffix wins
        XCTAssertEqual(engine.matchDomain("cdn.nflxvideo.net")?.action, "proxy")
        XCTAssertNil(engine.matchDomain("anything.example.org")) // no domain hit; MATCH is below
        XCTAssertEqual(engine.evaluate(domain: "anything.example.org").verdict, "proxy") // MATCH, not block
    }

    func testPayloadCompressedRoundtripWithGeosite() {
        let payload = CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geosite", value: "geolocation-!cn", action: "proxy"),
                CustomRuleEntry(kind: "geosite", value: "netflix", action: "proxy"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "direct"),
            ],
            geositePackedBase64: ["netflix": packedCategory("netflix", ["netflix.com"])]
        )
        let decoded = CustomRulePayload.decodeCompressed(payload.encodeCompressed()!)
        XCTAssertEqual(decoded?.rules.map(\.kind), ["geosite", "geosite", "match"])
        XCTAssertEqual(decoded?.rules.first?.value, "geolocation-!cn")
        XCTAssertEqual(decoded?.geositePackedBase64, payload.geositePackedBase64)
    }

    func testPayloadDecodeLegacyWithoutGeositeField() throws {
        // YMR1 payload as written by an older App build (no geosite in meta).
        let meta = #"{"directCIDRs":[],"domesticDNS":[],"remoteDNS":[],"suppressHTTPS":true,"fakeIPEnabled":true,"fakeIPFilter":[],"geoipCNPackedBase64":""}"#
        let raw = "YMR1\n\(meta)\ns|d|0|example.com"
        let compressed = try (raw.data(using: .utf8)! as NSData).compressed(using: .zlib) as Data
        let decoded = CustomRulePayload.decodeCompressed(compressed.base64EncodedString())
        XCTAssertEqual(decoded?.rules.count, 1)
        XCTAssertEqual(decoded?.rules.first?.value, "example.com")
        XCTAssertEqual(decoded?.geositePackedBase64, [:])
    }

    // MARK: - List URL parsing / expansion / staleness

    func testRuleListParseClassicalAndPlain() {
        let entries = RuleListData.parse("""
        # comment
        payload:
          - 'DOMAIN-SUFFIX,Example.COM,Proxy'
          - DOMAIN,api.example.com
        DOMAIN-KEYWORD,tracker
        IP-CIDR,203.0.113.0/24,Proxy,no-resolve
        IP-CIDR6,2001:db8::/32
        GEOIP,CN,DIRECT,no-resolve
        GEOSITE,netflix,Proxy
        RULE-SET,other,Proxy
        MATCH,Proxy
        +.plain.example.net
        bare.example.org
        198.51.100.0/24
        192.0.2.7
        2001:db8:1::/48
        DOMAIN-SUFFIX,example.com
        """)
        XCTAssertEqual(entries.map { "\($0.kind):\($0.value)" }, [
            "suffix:example.com",
            "domain:api.example.com",
            "keyword:tracker",
            "cidr:203.0.113.0/24",
            "cidr6:2001:db8::/32",
            "geoip:CN",
            "geosite:netflix",
            "suffix:plain.example.net",
            "suffix:bare.example.org",
            "cidr:198.51.100.0/24",
            "cidr:192.0.2.7/32",
            "cidr6:2001:db8:1::/48",
        ])
        XCTAssertEqual(entries[3].noResolve, true)
        XCTAssertEqual(entries[5].noResolve, true)
        // Duplicate DOMAIN-SUFFIX,example.com at the end was deduped.
        XCTAssertEqual(entries.count, 12)
    }

    func testRuleListParseCapAndGarbage() {
        let text = (0..<100).map { "host-\($0).example.test" }.joined(separator: "\n")
        XCTAssertEqual(RuleListData.parse(text, maxEntries: 10).count, 10)
        XCTAssertTrue(RuleListData.parse("<html>404 not found</html>").isEmpty)
        XCTAssertTrue(RuleListData.parse("").isEmpty)
    }

    func testRuleListExpansionOrderingInEngine() {
        // List expanded in place between two suffix rules: first match wins
        // across the splice boundary in both directions.
        let listEntries = RuleListData.parse("+.stream.example.net\n203.0.113.0/24\n")
        var rules = [CustomRuleEntry(kind: "suffix", value: "vip.stream.example.net", action: "direct")]
        rules += RuleListData.expand(listEntries, action: "proxy")
        rules.append(CustomRuleEntry(kind: "suffix", value: "stream.example.net", action: "block"))
        rules.append(CustomRuleEntry(kind: "match", value: "MATCH", action: "direct"))

        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(rules: rules))
        XCTAssertEqual(engine.matchDomain("vip.stream.example.net")?.action, "direct")
        XCTAssertEqual(engine.matchDomain("cdn.stream.example.net")?.action, "proxy")
        let ip = SplitRules.parseIPv4HostOrder("203.0.113.9")!
        XCTAssertEqual(engine.matchIPv4(ip)?.action, "proxy")
    }

    func testStalenessAndStaleURLs() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let fresh = RuleListCacheEntry(fetchedAt: now.timeIntervalSince1970 - 3600, entries: [])
        let stale = RuleListCacheEntry(fetchedAt: now.timeIntervalSince1970 - 25 * 3600, entries: [])
        XCTAssertFalse(fresh.isStale(now: now))
        XCTAssertTrue(stale.isStale(now: now))
        XCTAssertTrue(RuleListCacheEntry(fetchedAt: 0, entries: []).isStale(now: now))

        let cache = ["https://a.test/list": fresh, "https://b.test/list": stale]
        XCTAssertEqual(
            RuleListData.staleURLs(
                listRuleValues: ["https://a.test/list", "https://b.test/list",
                                 "https://c.test/list", "https://b.test/list"],
                cache: cache, now: now),
            ["https://b.test/list", "https://c.test/list"])

        let geo = GeositeData.CacheEntry(packedBase64: "x", fetchedAt: now.timeIntervalSince1970 - 23 * 3600,
                                         source: "v2fly", entryCount: 1)
        XCTAssertFalse(geo.isStale(now: now))
        XCTAssertTrue(GeositeData.CacheEntry(packedBase64: "x", fetchedAt: 0,
                                             source: "v2fly", entryCount: 1).isStale(now: now))
    }

    func testResolveBangIncludeNamesAndManyFiles() async {
        // Real v2fly names carry `!` (`category-ai-!cn`); they must not be
        // dropped, and a graph wider than the old 128-file cap must resolve
        // in full (`cn` is 363 files).
        var files: [String: String] = [
            "root": "include:category-ai-!cn\n" + (0..<200).map { "include:cat-\($0)" }.joined(separator: "\n"),
            "category-ai-!cn": "domain:ai.example.net\n",
        ]
        for i in 0..<200 {
            files["cat-\(i)"] = "domain:site\(i).example.net\n"
        }
        let data = await GeositeData.resolve(ref: GeositeRuleRef.parse("root")!) { files[$0] }
        XCTAssertEqual(data?.suffixes.count, 201)
        XCTAssertTrue(data?.suffixes.contains("ai.example.net") ?? false)
        XCTAssertTrue(GeositeData.isValidCategoryName("category-ai-!cn"))
        XCTAssertFalse(GeositeData.includeURLs(category: "category-ai-!cn").isEmpty)
    }

    func testCategoryFromResolvedFlatFile() {
        // Panel-flattened file: attributes preserved, no include: lines.
        let flat = """
        domain:google.com
        domain:ads.google.com @ads
        full:exact.example.com @ads
        keyword:doubleclick @ads
        regexp:^ad[0-9]+\\.example\\.com$
        """
        let all = GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("google")!, text: flat)
        // Minimized: ads.google.com is covered by the google.com suffix.
        XCTAssertEqual(all?.suffixes, ["google.com"])
        XCTAssertEqual(all?.fullDomains, ["exact.example.com"])
        XCTAssertEqual(all?.keywords, ["doubleclick"])
        XCTAssertEqual(all?.droppedRegexpCount, 1)

        // The rule's own @attr filter applies to the flat file locally.
        let adsOnly = GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("google@ads")!, text: flat)
        XCTAssertEqual(adsOnly?.suffixes, ["ads.google.com"])
        XCTAssertEqual(adsOnly?.name, "google@ads")
        let noAds = GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("google@!ads")!, text: flat)
        XCTAssertEqual(noAds?.suffixes, ["google.com"])
        XCTAssertTrue(noAds?.keywords.isEmpty ?? false)

        // Not actually resolved (include: remains) or empty -> nil, so the
        // caller falls back to client-side include resolution.
        XCTAssertNil(GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("cn")!, text: "include:alibaba\ndomain:x.com\n"))
        XCTAssertNil(GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("cn")!, text: ""))
        XCTAssertNil(GeositeData.categoryFromResolved(
            ref: GeositeRuleRef.parse("google@nope")!, text: flat))
    }

    func testGeositeSourceURLs() {
        let urls = GeositeData.sourceURLs(category: "netflix")
        XCTAssertEqual(urls.map(\.source), ["v2fly", "loyalsoldier"])
        XCTAssertTrue(urls[0].url.absoluteString.hasSuffix("/data/netflix"))
        XCTAssertTrue(urls[1].url.absoluteString.hasSuffix("/release/netflix.txt"))
        XCTAssertTrue(GeositeData.sourceURLs(category: "../etc").isEmpty)
    }
}
