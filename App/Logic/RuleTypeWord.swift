import Foundation

/// The short word a custom rule's row says for its match type (MW1): `域名后缀`, not `DOMAIN-SUFFIX`. The raw line stays in the
/// row's tooltip and the edit sheet; a type this list does not know is shown as written.
enum RuleTypeWord {
    static func word(for type: String) -> String {
        switch type.uppercased() {
        case "DOMAIN": return "域名"
        case "DOMAIN-SUFFIX": return "域名后缀"
        case "DOMAIN-KEYWORD": return "关键词"
        case "DOMAIN-REGEX": return "域名正则"
        case "DOMAIN-WILDCARD": return "域名通配"
        case "GEOSITE": return "域名集"
        case "IP-CIDR", "IP-CIDR6": return "IP 段"
        case "IP-SUFFIX": return "IP 后缀"
        case "IP-ASN": return "ASN"
        case "GEOIP": return "地区"
        case "SRC-IP-CIDR": return "来源 IP 段"
        case "SRC-IP-SUFFIX": return "来源 IP 后缀"
        case "SRC-IP-ASN": return "来源 ASN"
        case "SRC-GEOIP": return "来源地区"
        case "SRC-PORT": return "来源端口"
        case "DST-PORT": return "端口"
        case "PROCESS-NAME": return "进程名"
        case "PROCESS-PATH": return "进程路径"
        case "PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD": return "进程通配"
        case "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX": return "进程正则"
        case "NETWORK": return "协议"
        case "IN-USER": return "入站用户"
        case "IN-PORT": return "入站端口"
        case "IN-NAME": return "入站名称"
        case "IN-TYPE": return "入站类型"
        case "AND", "OR", "NOT": return "组合"
        case "RULE-SET": return "规则集"
        case "SUB-RULE": return "子规则"
        case "MATCH": return "其他流量"
        // A line the page cannot split into a type (`rawRuleType`'s fallback).
        case "RAW": return "文本"
        default: return type
        }
    }
}
