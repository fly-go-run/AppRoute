import XCTest

final class UserRulesTests: XCTestCase {
    func testRegistrableDomain() {
        XCTAssertEqual(UserRules.registrableDomain(of: "api.anthropic.com"), "anthropic.com")
        XCTAssertEqual(UserRules.registrableDomain(of: "anthropic.com"), "anthropic.com")
        XCTAssertEqual(UserRules.registrableDomain(of: "A.B.Example.COM."), "example.com")
        XCTAssertEqual(UserRules.registrableDomain(of: "www.bbc.co.uk"), "bbc.co.uk")
        XCTAssertEqual(UserRules.registrableDomain(of: "szshort.weixin.qq.com"), "qq.com")
        XCTAssertEqual(UserRules.registrableDomain(of: "www.example.com.cn"), "example.com.cn")
        XCTAssertEqual(UserRules.registrableDomain(of: "foo.co.jp"), "foo.co.jp")
        XCTAssertNil(UserRules.registrableDomain(of: "co.uk"), "a public suffix is not a site")
        XCTAssertNil(UserRules.registrableDomain(of: "localhost"))
        XCTAssertNil(UserRules.registrableDomain(of: "142.250.66.4"))
        XCTAssertNil(UserRules.registrableDomain(of: "::1"))
        XCTAssertNil(UserRules.registrableDomain(of: "evil.com,DIRECT"))
        XCTAssertNil(UserRules.registrableDomain(of: ""))
    }

    func testPrivateSuffixesNeverWidenToTheSharedDomain() {
        for host in ["alice.github.io", "my-app.vercel.app", "x.pages.dev", "site.netlify.app", "app.herokuapp.com",
                     "d111.cloudfront.net", "proj.appspot.com", "me.blogspot.com", "a.b.github.io"] {
            XCTAssertNil(UserRules.registrableDomain(of: host), host)
            XCTAssertFalse(UserRules.scopes(for: host).contains(.wholeSite), host)
            XCTAssertEqual(UserRules.value(for: .hostAndSubdomains, host: host), host, "the default stays on the host")
        }
    }

    func testScopesDefaultToTheHostAndOfferTheSiteOnlyWhenSafeAndWider() {
        XCTAssertEqual(UserRules.scopes(for: "api.anthropic.com"), [.hostAndSubdomains, .exactHost, .wholeSite])
        XCTAssertEqual(UserRules.value(for: .hostAndSubdomains, host: "api.anthropic.com"), "api.anthropic.com")
        XCTAssertEqual(UserRules.value(for: .exactHost, host: "API.anthropic.com"), "api.anthropic.com")
        XCTAssertEqual(UserRules.value(for: .wholeSite, host: "api.anthropic.com"), "anthropic.com")
        XCTAssertEqual(UserRules.Scope.hostAndSubdomains.type, .suffix)
        XCTAssertEqual(UserRules.Scope.exactHost.type, .domain)
        XCTAssertEqual(UserRules.Scope.wholeSite.type, .suffix)
        // The host already is the site: nothing wider to offer.
        XCTAssertEqual(UserRules.scopes(for: "anthropic.com"), [.hostAndSubdomains, .exactHost])
        XCTAssertEqual(UserRules.scopes(for: "1.2.3.4"), [])
    }

    func testLineBuilder() {
        XCTAssertEqual(UserRules.line(type: .suffix, domain: "anthropic.com", target: "AI"), "DOMAIN-SUFFIX,anthropic.com,AI")
        XCTAssertEqual(UserRules.line(type: .domain, domain: " Api.Anthropic.com ", target: "DIRECT"), "DOMAIN,api.anthropic.com,DIRECT")
        XCTAssertEqual(UserRules.line(type: .suffix, domain: "ads.example.com", target: "REJECT"), "DOMAIN-SUFFIX,ads.example.com,REJECT")
        XCTAssertNil(UserRules.line(type: .suffix, domain: "a.com,DIRECT", target: "AI"), "a comma would add a field")
        XCTAssertNil(UserRules.line(type: .suffix, domain: "a.com\nMATCH", target: "AI"))
        XCTAssertNil(UserRules.line(type: .suffix, domain: "", target: "AI"))
        XCTAssertNil(UserRules.line(type: .suffix, domain: "a.com", target: "x,y"))
        XCTAssertNil(UserRules.line(type: .suffix, domain: "a.com", target: "AI" + RoutingRules.fallbackSuffix),
                     "the core's hidden fallback groups are not a target")
    }

    func testInsertionGoesFirst() {
        let rules = "# my rules\nGEOSITE,cn,DIRECT\nMATCH,节点选择"
        let line = "DOMAIN-SUFFIX,anthropic.com,AI"
        let inserted = UserRules.inserting(line, into: rules)
        XCTAssertEqual(inserted, line + "\n" + rules)
        XCTAssertEqual(UserRules.inserting(line, into: inserted), inserted, "already first: unchanged")
        XCTAssertEqual(UserRules.inserting(line, into: ""), line + "\n")
        XCTAssertEqual(UserRules.inserting(line, into: "  \n"), line + "\n")
    }

    func testAnEquivalentLineIsReplacedNotLeftBelow() {
        let reject = "DOMAIN-SUFFIX,ads.example.com,REJECT"
        let direct = "DOMAIN-SUFFIX,ads.example.com,DIRECT"
        var rules = "# mine\nMATCH,节点选择"
        rules = UserRules.inserting(reject, into: rules)
        rules = UserRules.inserting(direct, into: rules)
        rules = UserRules.inserting(reject, into: rules)
        XCTAssertEqual(rules.split(separator: "\n").map(String.init), [reject, "# mine", "MATCH,节点选择"],
                       "REJECT, DIRECT, REJECT ends with REJECT first and no stale copies")
        // The same line further down moves up; other types and other values stay.
        let mixed = "DOMAIN,ads.example.com,DIRECT\nDOMAIN-SUFFIX,other.com,DIRECT\n# DOMAIN-SUFFIX,ads.example.com,DIRECT\n" + direct
        let moved = UserRules.inserting(reject, into: mixed).split(separator: "\n").map(String.init)
        XCTAssertEqual(moved, [reject, "DOMAIN,ads.example.com,DIRECT", "DOMAIN-SUFFIX,other.com,DIRECT",
                               "# DOMAIN-SUFFIX,ads.example.com,DIRECT"])
        // Value comparison ignores case.
        XCTAssertEqual(UserRules.inserting(reject, into: "domain-suffix,ADS.example.com,DIRECT\nMATCH,x").split(separator: "\n").count, 2)
    }

    func testNewLineSitsAfterTheGeneratedPolicyBlock() {
        let policy = AppPolicy(match: .bundle(identifier: "com.a", path: "/Applications/A.app"), displayName: "A", action: .direct)
        let user = UserRules.inserting("DOMAIN-SUFFIX,anthropic.com,AI", into: "MATCH,节点选择")
        let lines = RoutingRules.compose(policies: [policy], userRules: user).split(separator: "\n").map(String.init)
        let footer = lines.firstIndex(of: RoutingRules.policyFooter)!
        let added = lines.firstIndex(of: "DOMAIN-SUFFIX,anthropic.com,AI")!
        XCTAssertGreaterThan(added, footer, "never inside the policy block")
        XCTAssertEqual(added, footer + 1, "first of the user's rules")
        XCTAssertLessThan(added, lines.firstIndex(of: "MATCH,节点选择")!)
    }
}
