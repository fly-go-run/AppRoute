import Foundation

/// The short word a custom rule's row says for its match type (MW1): `域名后缀`, not `DOMAIN-SUFFIX`. The raw line stays in the
/// row's tooltip and the edit sheet; a type this list does not know is shown as written.
enum RuleTypeWord {
    static func word(for type: String) -> String {
        switch type.uppercased() {
        case "DOMAIN": return String(localized: "域名")
        case "DOMAIN-SUFFIX": return String(localized: "域名后缀")
        case "DOMAIN-KEYWORD": return String(localized: "关键词")
        case "DOMAIN-REGEX": return String(localized: "域名正则")
        case "DOMAIN-WILDCARD": return String(localized: "域名通配")
        case "GEOSITE": return String(localized: "域名集")
        case "IP-CIDR", "IP-CIDR6": return String(localized: "IP 段")
        case "IP-SUFFIX": return String(localized: "IP 后缀")
        case "IP-ASN": return "ASN"
        case "GEOIP": return String(localized: "地区")
        case "SRC-IP-CIDR": return String(localized: "来源 IP 段")
        case "SRC-IP-SUFFIX": return String(localized: "来源 IP 后缀")
        case "SRC-IP-ASN": return String(localized: "来源 ASN")
        case "SRC-GEOIP": return String(localized: "来源地区")
        case "SRC-PORT": return String(localized: "来源端口")
        case "DST-PORT": return String(localized: "端口")
        case "PROCESS-NAME": return String(localized: "进程名")
        case "PROCESS-PATH": return String(localized: "进程路径")
        case "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD": return String(localized: "进程通配")
        case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX": return String(localized: "进程正则")
        case "NETWORK": return String(localized: "协议")
        case "IN-USER": return String(localized: "入站用户")
        case "IN-PORT": return String(localized: "入站端口")
        case "IN-NAME": return String(localized: "入站名称")
        case "IN-TYPE": return String(localized: "入站类型")
        case "AND", "OR", "NOT": return String(localized: "组合")
        case "RULE-SET": return String(localized: "规则集|one", defaultValue: "规则集")
        case "SUB-RULE": return String(localized: "子规则")
        case "MATCH": return String(localized: "其他流量")
        // A line the page cannot split into a type (`rawRuleType`'s fallback).
        case "RAW": return String(localized: "文本")
        default: return type
        }
    }
}
